# Database

Status: **Approved** model (ADR-003), **Proposed** details. No schema exists yet.

## Topology

| Plane | Database | Contents |
|-------|----------|----------|
| Control plane | One PostgreSQL DB (`control_plane`) | Organizations metadata, provisioning state, DB server assignments, migration status per tenant, subscriptions/entitlements, module availability, platform admins, platform policies, the platform audit log (hash chain, unit 1.6), audit anchors |
| Data plane | One PostgreSQL DB per organization | All organization business data: users/memberships, workforce, AI employees, workflows, conversations, knowledge + pgvector embeddings, healthcare module tables, tenant audit log, usage events |

Control plane must not hold customer business records beyond what billing and routing require.

## Server placement

- Shared tier: many tenant DBs on a shared PostgreSQL cluster.
- Dedicated tier: tenant DB on its own cluster (enterprise).
- `tenant_databases` in the control plane (unit 1.8) maps org → cluster → database name. Shared-to-dedicated migration = dump/restore or logical replication, then routing switch under maintenance lock (Phase 2+ design).

## Credentials and routing

- Each tenant DB has its own login role with privileges limited to that database. No shared superuser at runtime.
- Credentials stored in the secret store, fetched by core-api on demand, cached in memory with TTL, rotatable.
- Control plane (unit 1.7): with a secret store configured, the runtime URL carries no password. The pool reads `core-api/control-plane-db` (field `password`) for every new connection, so rotating it means `ALTER ROLE cp_app PASSWORD ...` followed by a new secret version, with no restart. Existing connections are unaffected.
- Tenant connection routing (validated, unit 1.9): `tenancy.Router` hands out connections for an authenticated organization-realm principal only. The organization id comes from the principal, and the database, role and secret path are derived from it, never from the request or from the stored secret.
  - One `pgxpool` per tenant, signed in as the tenant's runtime role: at most 5 connections by default, never above the role's limit of 20. At most 100 pools (least recently used closed beyond that); pools idle for 10 minutes are closed by a sweep every minute.
  - Sessions: `statement_timeout` 5 s, `idle_in_transaction_session_timeout` 60 s, 5 s connect timeout.
  - Every new connection reads `tenant_identity` and must find the organization id, its own database name and its own role, or it is refused (`ErrIdentityMismatch`).
  - Only `active` organizations on the router's cluster are served. Status is trusted for 15 s, then checked again, so a suspension stops new acquisitions within that time and closes the pool.
  - The password is read from `tenants/<id>/db` for every new connection. A store outage falls back to the last value read; a revoked or missing secret fails closed.
  - Pooler choice (in-process `pgxpool` only vs PgBouncer) is still **Pending**, driven by expected tenant count per cluster.
- Tenant resolution: authenticated principal → membership → organization id → `tenant_databases` lookup. Request-supplied tenant ids are only hints that must match (organization membership comes in Phase 2).

## Migrations

- **Validated (unit 1.2):** migration sets are embedded in the core-api binary from `services/core-api/migrations/<set>/` (Go `embed` cannot read outside the module, so this replaces the `database/` directory from the proposed layout). Control-plane set: `migrations/controlplane/`. Tenant set: `migrations/tenant/` (unit 1.8).
- Plain, explicit, **forward-only** SQL files (`NNNNN_description.sql`, `-- +goose Up` only; no Down sections). Never edit a pushed migration; destructive changes need an approved expand/contract plan.
- Tool: `pressly/goose` v3 Provider API (ADR-013), run by `core-api migrate` with a PostgreSQL session advisory lock, which waits up to 60 s. Concurrent migrators apply each version exactly once (tested). Version history is kept in `goose_db_version`, which the runtime role cannot modify (tested).
- Privileges: migrations `GRANT` table rights explicitly to group roles (`cp_app_rw`); no `ALTER DEFAULT PRIVILEGES`.
- Tenant migrations (validated, unit 1.8): set `migrations/tenant/`, applied by the provisioner to each tenant database with the same function, as the tenant's owner role. The control plane records per-tenant version and status (`pending`, `running`, `succeeded`, `failed`) in `tenant_databases`. Each migration runs in its own transaction, so a failure leaves the previous version and status `failed`. The migration sweep (validated, unit 2.2b) brings existing tenants up to date. The provisioning worker, after provisioning pending organizations, upgrades every active organization on its cluster whose recorded version is below the newest migration it ships (`Provisioner.Upgrade`). Each upgrade runs under the same per-organization advisory lock, as the tenant's owner role, and checks `tenant_identity` afterwards. Success records the new version and audits `tenancy.migration.succeeded` (from and to version). A failure records status `failed`, the version reached (each migration is its own transaction) and a sanitized message, and audits `tenancy.migration.failed`; the sweep retries it after 10 minutes, so a broken migration is not retried on every pass. An upgrade cut off by a shutdown is left `pending` and retried at once. The organization stays `active` throughout. The router refuses a tenant whose recorded version is older than the binary needs (`RouterOptions.MinMigration`), so code never runs against an older schema. A deploy that adds a tenant migration therefore makes each tenant briefly unavailable (503) until its upgrade completes. Tenant migrations grant only to `current_database() || '_app'` (dynamic SQL), never to `PUBLIC`.

## Control-plane roles (validated locally, unit 1.2)

| Role | Login | Purpose |
|------|-------|---------|
| `cp_migrator` | yes | Owns `control_plane`; used only by `core-api migrate` (`CORE_API_CONTROL_PLANE_MIGRATION_DATABASE_URL`) |
| `cp_app_rw` | no | Group role receiving per-table grants from migrations |
| `cp_app` | yes | Runtime role used by the server (`CORE_API_CONTROL_PLANE_DATABASE_URL`); member of `cp_app_rw`; no DDL, no DELETE on `organizations` |

`PUBLIC` has no rights on the database or `public` schema. Bootstrap: `infrastructure/docker/postgres/init/01-control-plane.sh` (local) — production bootstrap is part of hosting decision D-5.

## Control-plane schema

| Version | Table | Notes |
|---------|-------|-------|
| 00001 | `organizations` | `id uuid` (UUIDv7, `uuidv7()` from PostgreSQL 18), `slug` (unique, DNS-label format), `display_name` (1–200 chars), `status` (`provisioning`, `active`, `suspended`, `deprovisioning`, `deleted`, `failed`), `created_at`, `updated_at`. Runtime grants: SELECT, INSERT, UPDATE. Schema only; first used by unit 1.8 |
| 00002 | `platform_admins` | `id` (UUIDv7), `email` (unique, lowercase, 3–254 chars), `password_hash` (must be Argon2id PHC), `status` (`active`, `disabled`), `last_login_at`, timestamps. Runtime grants: SELECT, and UPDATE on `password_hash`, `last_login_at`, `updated_at` only |
| 00002 | `platform_admin_sessions` | `id` (UUIDv7), `admin_id` → `platform_admins`, `token_hash` (unique, 32-byte SHA-256), `aal` (1 or 2), `created_at`, `last_seen_at`, `idle_expires_at` (≤ `expires_at`), `expires_at`, `revoked_at`, `client_ip` (inet), `user_agent` (≤ 512 chars). Partial index on active sessions per admin. Runtime grants: SELECT, INSERT, and UPDATE on `last_seen_at`, `idle_expires_at`, `revoked_at` only |
| 00003 | `platform_admin_totp` | `admin_id` (PK) → `platform_admins`, `secret_ciphertext` (AES-256-GCM: version byte, nonce, ciphertext and tag; 30–128 bytes), `confirmed_at` (NULL while pending), `last_used_step` (replay marker), `failed_attempts` (≥ 0), timestamps. Trigger `platform_admin_totp_guard` forbids changing a confirmed secret or `confirmed_at`, and moving `last_used_step` backwards (`42501`). Runtime grants: SELECT, INSERT, and UPDATE on `secret_ciphertext`, `confirmed_at`, `last_used_step`, `failed_attempts`, `updated_at`; no DELETE |
| 00003 | `platform_admin_recovery_codes` | `id` (UUIDv7), `admin_id` → `platform_admins`, `code_hash` (32-byte HMAC-SHA-256; unique per admin), `created_at`, `used_at`, `revoked_at`. Trigger `platform_admin_recovery_codes_guard` forbids clearing or changing `used_at`/`revoked_at` once set. Runtime grants: SELECT, INSERT, and UPDATE on `used_at`, `revoked_at`; no DELETE |
| 00004 | `platform_admin_webauthn_users` | PK (`rp_id`, `admin_id` → `platform_admins`), `handle` (random 32-byte WebAuthn user handle, unique per RP), `created_at`. Runtime grants: SELECT, INSERT |
| 00004 | `platform_admin_passkeys` | `id` (UUIDv7), `admin_id` → `platform_admins`, `rp_id`, `credential_id` (unique per RP), `public_key` (COSE), `backup_eligible`, `record` (jsonb go-webauthn credential: counter, flags, transports, attestation), `name` (1–64), `created_at`, `last_used_at`, `revoked_at`. Trigger `platform_admin_passkeys_guard` forbids any change to a revoked passkey. Runtime grants: SELECT, INSERT, and UPDATE on `record`, `last_used_at`, `revoked_at`; no DELETE. Key material columns are immutable for the runtime role |
| 00004 | `platform_admin_webauthn_ceremonies` | `session_id` (PK → `platform_admin_sessions`, ON DELETE CASCADE), `kind` (`registration`/`assertion`), `data` (jsonb challenge state), `name` (registration only), `expires_at`. One in-progress ceremony per session, consumed by DELETE … RETURNING. Runtime grants: SELECT, INSERT, DELETE, and UPDATE on `kind`, `data`, `name`, `expires_at` |
| 00005 | `platform_audit_log` | Append-only hash chain (ADR-015). `seq` (PK, from 1), `occurred_at` (database clock), `actor_type` (`platform_admin`/`anonymous`/`operator`/`system`), `actor_id`, `action` (`a.b[.c[.d]]`), `outcome` (`success`/`failure`/`denied`), `target_type`, `target_id`, `request_id`, `ip`, `details` (the exact canonical JSON text that was hashed, ≤ 4 KiB), `prev_hash`, `hash` (SHA-256, unique). Trigger `platform_audit_log_append` refuses an insert that does not extend the head (`40001`) and advances the head; `platform_audit_log_immutable` and `platform_audit_log_no_truncate` refuse UPDATE, DELETE and TRUNCATE for every role, the owner included (`42501`). Runtime grants: SELECT, INSERT |
| 00006 | `tenant_databases` | One row per organization (`organization_id` PK → `organizations`): `cluster`, `database_name`, `owner_role`, `app_role`, `secret_path`, `migration_version`, `migration_status`, `attempts`, `last_error` (≤ 500), `provisioned_at`, timestamps. A check constraint ties every name to the organization id (`t_<id without hyphens>`, `…_owner`, `…_app`, `tenants/<id>/db`), so no write can point an organization at another tenant's database (tested). Runtime grants: SELECT, INSERT, and UPDATE on the status columns only; no DELETE. Also index `organizations_status_idx` |
| 00007 | `tenant_audit_anchors` | PK (`organization_id` → `organizations`, `seq` > 0), `hash` (32 bytes), `recorded_at`. Anchors of the tenant audit chains (unit 2.5). Triggers refuse UPDATE, DELETE and TRUNCATE (`42501`). Runtime grants: SELECT, INSERT |
| 00008 | `org_sessions` | Organization sessions (unit 2.2c). `id` (UUIDv7), `organization_id` → `organizations`, `user_id` (the account's id in the tenant database; no foreign key across databases), `token_hash` (unique, 32-byte SHA-256), `aal` (1 or 2), `created_at`, `last_seen_at`, `idle_expires_at` (≤ `expires_at`), `expires_at`, `revoked_at`, `client_ip`, `user_agent` (≤ 512 chars). Partial index on live sessions per organization and user. Runtime grants: SELECT, INSERT, and UPDATE on `last_seen_at`, `idle_expires_at`, `revoked_at` only |
| 00005 | `platform_audit_head` | One row (`id` = 1): last `seq` and `hash` (0 and a zero hash when empty). Changed only by the append trigger (SECURITY DEFINER); DELETE and TRUNCATE refused. `platform_audit_lock_head()` (SECURITY DEFINER, executable by `cp_app_rw` only) locks it and returns it with `clock_timestamp()`, which serializes appends. Runtime grants: SELECT |

## Tenant databases (validated, unit 1.8)

| Object | Created by | Properties |
|--------|------------|------------|
| `tenant_provisioner` | Environment bootstrap (`02-tenant-provisioner.sh` locally) | LOGIN, CREATEDB, CREATEROLE, not a superuser. Administers only the roles it creates (PostgreSQL ≥ 16). Password in the secret store (`core-api/tenant-provisioner`). Used only by provisioning |
| `t_<id>_owner` | Provisioner | NOLOGIN, no attributes, no memberships. Owns the tenant database and every tenant object. The provisioner holds it with SET (not INHERIT) and acts as it explicitly |
| `t_<id>_app` | Provisioner | Tenant runtime role: LOGIN, no attributes, no memberships, `CONNECTION LIMIT 20`, SCRAM-SHA-256 verifier only. The 256-bit random password is kept in the secret store at `tenants/<id>/db` (fields `username`, `password`, `database`, `cluster`) |
| `t_<id>` | Provisioner | Created from `template0` and owned by `t_<id>_owner`. CONNECT for the runtime role and the provisioner only; `PUBLIC` has no rights on the database or on schema `public`; the runtime role has USAGE on `public` plus the table grants of tenant migrations |

Tenant set (`migrations/tenant/`):

| Version | Table | Notes |
|---------|-------|-------|
| 00001 | `tenant_identity` | One row: the organization id, derived from the database name. Triggers refuse UPDATE, DELETE and TRUNCATE for every role (`42501`). Runtime grant: SELECT. Connection routing (unit 1.9) checks it on every new connection |
| 00002 | `audit_log`, `audit_head` | The organization's audit chain (unit 2.5): the same columns, triggers and lock function (`audit_lock_head()`) as the platform chain, actor types plus `org_user`. The head starts at the organization's genesis hash. Runtime grants: SELECT, INSERT on the log, SELECT on the head, EXECUTE on the lock function |
| 00003 | `users` | Organization accounts (unit 2.2c). `id` (UUIDv7), `email` (unique, lowercase, 3–254 chars), `password_hash` (Argon2id PHC), `status` (`active`, `disabled`), `last_login_at`, timestamps. Runtime grants: SELECT, and UPDATE on `password_hash`, `last_login_at`, `updated_at` only |
| 00004 | `user_totp`, `user_recovery_codes` | Organization MFA (unit 2.2d): the same columns, guard triggers (`user_totp_guard`, `user_recovery_codes_guard`) and runtime grants as the platform-admin factors (control-plane 00003), keyed by `user_id` → `users`. No DELETE for the runtime role |
| 00005 | `branches`, `departments`, `memberships` | Organization structure (unit 2.3). `branches`: `id`, `name` (1–200, no control characters, unique case-insensitively), `status` (`active`, `archived`), timestamps. `departments`: the same plus `branch_id` → `branches` (required), name unique per branch, `UNIQUE (id, branch_id)`. `memberships`: `user_id` (PK → `users`, one per account), `role` (`owner`, `admin`, `branch_admin`, `department_manager`, `employee`, `customer`), `branch_id`, `department_id`; `(department_id, branch_id)` → `departments (id, branch_id)` so a department membership names its own branch; a check ties the scope to the role. Runtime grants: SELECT only |
| 00006 | `invitations`, `accept_invitation()` | Invitations (unit 2.4a). `id`, `email` (lowercase, 3–254, no spaces or control characters), `role` and `branch_id`/`department_id` with the same scope rules as memberships, `token_hash` (32 bytes, unique), `issued_by_type` (`platform_admin`, `org_user`), `issued_by`, `created_at`, `expires_at`, `accepted_at` + `accepted_user_id` (set together), `revoked_at` (never with `accepted_at`). Trigger `invitations_guard` freezes accepted and revoked invitations and what any invitation grants. `accept_invitation(token_hash, password_hash)` is SECURITY DEFINER (search path pinned): it consumes a pending, unexpired invitation and inserts the account and membership. Runtime grants: SELECT, INSERT, UPDATE (`revoked_at`); EXECUTE on `accept_invitation` |
| 00007 | `admin_set_membership()`, `admin_set_user_status()`, `admin_reset_mfa()` | Member administration (unit 2.6a). SECURITY DEFINER functions (search path pinned) that set a member's role and scope, set an account's status, and delete the account's authenticator while revoking its unused recovery codes. The first two lock the owners' memberships and refuse (SQLSTATE `HT001`) a change that would leave no active owner (tested). Runtime grants: EXECUTE on the three functions only; the runtime role still cannot update `users` status or `memberships`, or delete factors |

The bootstrap also revokes CONNECT on `postgres` and `template1` from `PUBLIC`, so tenant runtime roles reach only their own database (checked on the live stack).

## Connection pool (validated, unit 1.2)

`pgxpool` per database. Settings: `CORE_API_DB_MAX_CONNS` (default 10), `MinConns` 0, lifetime 30 m, idle 5 m, health check 1 m, connect timeout 5 s. Session settings: `statement_timeout` (`CORE_API_DB_STATEMENT_TIMEOUT`, default 5 s, verified to cancel long queries), `idle_in_transaction_session_timeout` 60 s, `application_name`. The pool connects lazily: the service starts without a database and `/readyz` reports `control_plane_db: fail` until it is reachable. Outside `local`/`ci`, `sslmode=verify-full` or `verify-ca` is mandatory (startup fails otherwise). Connection URLs are never logged or included in errors.

## Lifecycle operations (implementation Phases 1–2, 9)

Provisioning · suspension (revoke login role, block routing) · controlled export · backup/restore (per-tenant `pg_dump` + cluster PITR; Pending policy) · retention and deletion (crypto-shred where feasible, documented deletion proof) · shared-to-dedicated migration.

## Conventions (Proposed)

- Primary keys: UUIDv7 (time-ordered).
- Money: `bigint` minor units + ISO 4217 currency column. Never float.
- Timestamps: `timestamptz`, stored UTC.
- Every table carries `created_at`; mutable tables carry `updated_at`; soft delete only where retention policy requires.
- Uniqueness and booking consistency enforced with DB constraints (e.g. exclusion constraints on time ranges), not only in application code.
