#!/bin/sh
# Tenant provisioning role for the local cluster (unit 1.8). Runs on an empty
# data volume like 01-control-plane.sh; it is idempotent, so it can also be
# run once against an existing volume:
#   docker compose -f infrastructure/docker/compose.yaml exec postgres \
#     sh /docker-entrypoint-initdb.d/02-tenant-provisioner.sh
#
# tenant_provisioner has CREATEDB and CREATEROLE, never SUPERUSER. Since
# PostgreSQL 16 it can administer only the roles it creates (the tenant
# roles), and it cannot connect to control_plane.
set -eu
: "${TENANT_PROVISIONER_PASSWORD:?}"

psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname postgres \
  -v prov_pw="$TENANT_PROVISIONER_PASSWORD" <<'SQL'
SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tenant_provisioner') AS create_role \gset
\if :create_role
CREATE ROLE tenant_provisioner LOGIN CREATEDB CREATEROLE PASSWORD :'prov_pw';
\else
ALTER ROLE tenant_provisioner LOGIN CREATEDB CREATEROLE PASSWORD :'prov_pw';
\endif
-- Tenant runtime roles must reach only their own database: close the
-- maintenance and template databases to PUBLIC.
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT ON DATABASE template1 FROM PUBLIC;
GRANT CONNECT ON DATABASE postgres TO tenant_provisioner;
SQL
