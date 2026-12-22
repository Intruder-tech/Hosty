# Database

Status: **Approved** model (ADR-003), **Proposed** details. No schema exists yet.

## Topology

| Plane | Database | Contents |
|-------|----------|----------|
| Control plane | One PostgreSQL DB (`control_plane`) | Organizations metadata, provisioning state, DB server assignments, migration status per tenant, subscriptions/entitlements, module availability, platform admins, platform policies, audit anchors |
| Data plane | One PostgreSQL DB per organization | All organization business data: users/memberships, workforce, AI employees, workflows, conversations, knowledge + pgvector embeddings, healthcare module tables, tenant audit log, usage events |

Control plane must not hold customer business records beyond what billing and routing require.

## Server placement

- Shared tier: many tenant DBs on a shared PostgreSQL cluster.
- Dedicated tier: tenant DB on its own cluster (enterprise).
- `tenant_db_assignments` in the control plane maps org → cluster → database name. Shared-to-dedicated migration = dump/restore or logical replication, then routing switch under maintenance lock (Phase 2+ design).

## Credentials and routing

- Each tenant DB has its own login role with privileges limited to that database. No shared superuser at runtime.
- Credentials stored in the secret store, fetched by core-api on demand, cached in memory with TTL, rotatable.
- Connection pools keyed by tenant; bounded per tenant and globally. Idle pools evicted. Pooler choice (in-process `pgxpool` only vs PgBouncer) is **Pending**, driven by expected tenant count per cluster.
- Tenant resolution: authenticated principal → membership → organization id → assignment lookup. Request-supplied tenant ids are only hints that must match.

## Migrations

- Two migration sets: `database/control-plane/` and `database/tenant-migrations/`. Plain, explicit, forward-only SQL files with version numbers; destructive changes need an approved expand/contract plan.
- Tenant migrator iterates tenants, records per-tenant version and status (`pending`, `running`, `succeeded`, `failed`) in the control plane, uses an advisory lock per tenant, and never leaves a tenant half-migrated without status.
- Tool choice: ADR-013 (Pending).

## Lifecycle operations (implementation Phases 1–2, 9)

Provisioning · suspension (revoke login role, block routing) · controlled export · backup/restore (per-tenant `pg_dump` + cluster PITR; Pending policy) · retention and deletion (crypto-shred where feasible, documented deletion proof) · shared-to-dedicated migration.

## Conventions (Proposed)

- Primary keys: UUIDv7 (time-ordered).
- Money: `bigint` minor units + ISO 4217 currency column. Never float.
- Timestamps: `timestamptz`, stored UTC.
- Every table carries `created_at`; mutable tables carry `updated_at`; soft delete only where retention policy requires.
- Uniqueness and booking consistency enforced with DB constraints (e.g. exclusion constraints on time ranges), not only in application code.
