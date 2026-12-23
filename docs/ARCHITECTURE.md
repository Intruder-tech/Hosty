# Architecture

Status legend used across docs: **Approved** = binding requirement · **Proposed** = recommended, not yet validated · **Validated** = implemented and verified · **Pending** = decision open · **Limitation** · **Blocker**.

Current state: **nothing implemented**. This document is the target architecture (Approved where it restates ADR-001..010, Proposed otherwise).

## 1. Assessment of current repository (Phase 0)

- Repository was empty except `.claude/settings.local.json` (local tooling config, git-ignored).
- No existing code, dependencies, contracts or technical debt.
- Local toolchain detected: Go 1.26.5, Node.js 24.13.0, npm 11.6.2, Python 3.14.2 (`py` launcher; `python` alias not on PATH), Git 2.52.
- **Not installed at Phase 0:** Docker, PostgreSQL. Resolved in Phase 1: Docker Engine runs in WSL2 (ADR-017); PostgreSQL runs as a container.
- Repository lives in a OneDrive-synced folder (Risk, see ADR-016).

## 2. System context

```text
            Internet (patients, staff, admins, provider webhooks)
                               │
                     Edge proxy (Caddy/Traefik) — TLS, coarse rate limits
                               │
   ┌───────────────┬───────────┴───────────┬────────────────────┐
   │ Web apps      │ core-api (Go, Chi)    │ Webhook ingress    │
   │ (Next.js x4)  │ modular monolith      │ (part of core-api  │
   │               │                       │  comm domain)      │
   └───────────────┴───────────┬───────────┴────────────────────┘
                               │ authenticated internal calls / events
     ┌──────────────┬──────────┴─────────┬──────────────────────┐
     │ ai-runtime   │ workflow-worker    │ communication-worker │
     │ (Python)     │ (Go, Temporal)     │ (Go)                 │
     └──────┬───────┴─────────┬──────────┴──────────┬───────────┘
            │                 │                     │
   Control-plane PostgreSQL   Tenant PostgreSQL DBs (one per org)
   Valkey (limits/cache)      Object storage (S3-compatible)
   Secret store (OpenBao)     External: model providers, WhatsApp, SMS, voice, payments
```

## 3. Core backend (`services/core-api`) — Approved shape, Proposed internals

Go modular monolith. One deployable, internal packages per domain with explicit interfaces:

| Domain | Owns |
|--------|------|
| identity | Accounts, credentials, sessions, MFA, passkeys, service identities, API tokens |
| authz | Roles, permissions, policies, decision API (default deny) |
| tenancy | Organization lifecycle, tenant DB provisioning, connection routing, migration status |
| org | Organizations, branches, departments |
| workforce | Human employees, AI employee records, assignments |
| aiemployee | AI employee config, versions, autonomy level, budgets, lifecycle |
| modules | Module registry, enablement per tenant |
| workflow | Definitions, versions, publication, execution records |
| comms | Channels, webhooks, conversations, consent |
| knowledge | Documents, chunks, embeddings metadata, access scopes |
| billing | Plans, entitlements, usage events, ledger, invoices |
| audit | Tamper-evident audit trail |
| notify | Notifications |
| admin | Platform-admin operations |

Rules:

- Domains communicate only through exported service interfaces or domain events; no cross-domain table access.
- No import cycles (enforced in CI later, e.g. with a dependency linter).
- Tenant context is derived server-side from the authenticated principal, never from request body/header alone.
- Every state-changing endpoint accepts an idempotency key.

## 4. Execution workloads (independently deployed)

| Service | Language | Why separate |
|---------|----------|--------------|
| ai-runtime | Python (FastAPI) | Model SDK ecosystem, different scaling, failure isolation from core |
| workflow-worker | Go (Temporal SDK) | Long-running durable execution |
| communication-worker | Go | Provider I/O, retries, rate limits, dead letters |

Workers hold **no standing tenant authority**: they act with short-lived, scoped credentials issued by core-api per task.

## 5. Multi-tenancy

See `DATABASE.md`. Control plane = platform metadata only. Data plane = one PostgreSQL database per organization, on shared servers initially, dedicated servers for enterprise. Isolation also applies to cache keys, queues, object-storage prefixes, vector retrieval, logs, AI memory and background jobs.

## 6. Introduction schedule for infrastructure

Components are added only when their phase needs them:

| Component | Introduced |
|-----------|-----------|
| PostgreSQL | Phase 1 (unit 1.2) |
| Valkey | Phase 1, unit 1.10: shared token buckets for rate limits (`internal/ratelimit`, ADR-022); cache uses later |
| OpenBao | Phase 1, unit 1.7: control-plane credentials and the MFA key (ADR-020); tenant database credentials since unit 1.8. Dev mode locally; production topology pending |
| OPA | Only if ADR-014 in-process engine proves insufficient |
| pgvector | Phase 3 |
| Temporal | Phase 5 |
| NATS JetStream | When an async event need is demonstrated |
| Object storage | First feature storing files (Phase 3 knowledge) |
| OpenTelemetry/Prometheus/Grafana/Loki | Basic metrics + logs in Phase 1; full stack Phase 9 |

## 7. Data residency (Approved requirement, Pending validation)

India-first hosting. Residency must be validated across the full processing chain: hosting, backups, AI providers, communication providers, payment providers, observability, support tooling. An Indian region alone does not guarantee residency.
