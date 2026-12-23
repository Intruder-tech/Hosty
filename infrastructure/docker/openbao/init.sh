#!/bin/sh
# Seeds the local OpenBao dev server (in-memory: runs on every stack start).
# Creates the core-api policy and AppRole, stores the credentials core-api
# reads, and writes the AppRole role id and secret id for core-api to the
# shared volume. Values travel on stdin, never as command arguments.
# Local development only: production secrets are written by an operator.
set -eu
: "${CP_APP_PASSWORD:?}" "${MFA_ENCRYPTION_KEY:?}" "${TENANT_PROVISIONER_PASSWORD:?}" "${VALKEY_PASSWORD:?}"

bao auth list -format=json | grep -q '"approle/"' || bao auth enable approle >/dev/null

# Read-only access to core-api's own secrets; create and read tenant
# database credentials (written once per tenant, check-and-set); nothing
# else. No delete, no metadata, no other paths.
bao policy write core-api - >/dev/null <<'POLICY'
path "secret/data/core-api/*" {
  capabilities = ["read"]
}
path "secret/data/tenants/*" {
  capabilities = ["create", "update", "read"]
}
POLICY

bao write auth/approle/role/core-api \
  token_policies=core-api token_type=service token_ttl=1h token_max_ttl=4h \
  secret_id_ttl=0 secret_id_num_uses=0 >/dev/null

printf '%s' "$CP_APP_PASSWORD" | bao kv put -mount=secret core-api/control-plane-db password=- >/dev/null
printf '%s' "$MFA_ENCRYPTION_KEY" | bao kv put -mount=secret core-api/mfa key=- >/dev/null
printf '%s' "$TENANT_PROVISIONER_PASSWORD" | bao kv put -mount=secret core-api/tenant-provisioner password=- >/dev/null
printf '%s' "$VALKEY_PASSWORD" | bao kv put -mount=secret core-api/valkey password=- >/dev/null

# Replace (not overwrite) the files: they are read-only after a previous run.
rm -f /approle/role_id /approle/secret_id
umask 077
bao read -field=role_id auth/approle/role/core-api/role-id > /approle/role_id
bao write -f -field=secret_id auth/approle/role/core-api/secret-id > /approle/secret_id
# core-api runs as another uid and mounts the volume read-only.
chmod 0444 /approle/role_id /approle/secret_id
echo "openbao seeded: policy core-api, approle core-api, 4 secrets"
