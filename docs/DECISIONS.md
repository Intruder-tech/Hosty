# Architecture Decision Records

Status values: **Approved** (binding; change requires explicit owner approval), **Proposed** (recommended, awaiting approval), **Superseded**, **Rejected**.

## Approved decisions (from the Master Development Directive)

| ID | Decision | Status | Consequences |
|----|----------|--------|--------------|
| ADR-001 | **Product:** AI Business Operating System with a deployable AI workforce. Not a chatbot, not an n8n wrapper, not a healthcare-only app. | Approved | Core platform stays industry-independent; healthcare ships as a module. |
| ADR-002 | **Intelligence:** Central orchestration with independently configurable AI employees. | Approved | One orchestration engine; each AI employee has its own identity, config, budgets, permissions and memory. |
| ADR-003 | **Multi-tenancy:** Adaptive runtime with a dedicated PostgreSQL database per organization. | Approved | Control plane + per-tenant data plane; shared DB servers initially, dedicated servers for enterprise. |
| ADR-004 | **Communication:** Platform-managed communication integrations. | Approved | Platform owns provider adapters, webhook verification, routing and consent; tenants configure, not build. |
| ADR-005 | **Automation:** Hybrid visual and AI-generated Workflow Studio. | Approved | Versioned workflow schema; visual editor and AI generation produce the same validated artifact. |
| ADR-006 | **Industry extensions:** Controlled module ecosystem. | Approved | Module SDK + manifest contract; no open marketplace in MVP. |
| ADR-007 | **Security:** Centralized, platform-controlled security governance. | Approved | Only platform administrators change enforcement; organizations assign roles within platform policy. |
| ADR-008 | **Dashboard:** Adaptive, modular, customizable workspaces. | Approved | Widget/layout system; mandatory security indicators cannot be removed. |
| ADR-009 | **Monetization:** Subscription + usage-based hybrid billing. | Approved | Usage metering separated from an auditable ledger; integer minor units. |
| ADR-010 | **Development:** Evolutionary hybrid architecture: modular core first, independently deployed execution workloads. | Approved | Go modular monolith (`core-api`) + separately deployed workers (AI runtime, workflow, communication). |

## Proposed decisions (awaiting approval)

| ID | Decision | Status | Rationale |
|----|----------|--------|-----------|
| ADR-011 | Structured monorepo per directive §6, created incrementally (directories appear only when their phase starts). | Proposed | Avoids empty scaffolding presented as progress. |
| ADR-012 | Go workspace (`go.work`) for Go services; pnpm workspaces for TypeScript apps/packages; Python services managed with `uv`. | Proposed | Each is the standard tool for its ecosystem; validate before Phase 1 unit 1.1 and Phase 3. |
| ADR-013 | Explicit SQL migrations driven by a Go migration library (candidates: `pressly/goose`, `golang-migrate/migrate`, `jackc/tern`). Selection made in Phase 1 unit 1.2 after evaluating per-tenant execution and locking support. | Implemented (unit 1.2: `pressly/goose` v3.30.2 Provider API + Postgres session locker); owner approval pending | Must run the same versioned set against N tenant databases with status tracking. goose chosen for its per-database Provider API, embedded FS support and built-in advisory-lock locker. |
| ADR-014 | Authorization behind a Go `Authorizer` interface; first implementation in-process RBAC/ABAC with default-deny, OPA evaluated as a later implementation. | Proposed | Keeps policy enforcement centralized without introducing OPA before it is needed. |
| ADR-015 | Tamper-evident audit log via per-tenant hash chain (each entry stores the hash of the previous entry) plus periodic anchoring in the control plane. | Proposed | Detects modification or deletion without external dependencies. |
| ADR-016 | Move the repository out of the OneDrive-synced folder before Phase 1. | Proposed | OneDrive sync can corrupt `.git`, lock files and `node_modules`; sync is not a backup for git. |
| ADR-017 | Local containers run on Docker Engine (Ubuntu `docker.io` + `docker-compose-v2` packages) inside WSL2, not Docker Desktop. Compose files stay engine-agnostic. | Approved (owner delegated the Docker choice, 2026-12-22) | No Windows admin install, reboot or Docker Desktop licence terms; requires WSL `instanceIdleTimeout=-1` so the engine keeps running. |
| ADR-019 | Identity is built in-house on vetted libraries (`golang.org/x/crypto` Argon2id now; TOTP and WebAuthn libraries in unit 1.4) with server-side sessions in the control plane, not an external identity server. | Approved (owner, 2026-12-22, decision D-4) | One fewer service to run, secure and keep India-resident; sessions, tenant context and audit stay in one place. Revisit if enterprise SSO (SAML/OIDC federation) needs outgrow it. |
| ADR-020 | Secrets come from OpenBao (KV v2, AppRole login) through a `secrets.Store` interface, called over its HTTP API with the Go standard library; no OpenBao/Vault client library. Required in staging and production; local Compose runs `openbao/openbao:2.7.4` in dev mode. | Proposed (implemented in unit 1.7) | The API surface used is small (login, KV read/write) and was verified against a live server; avoids a large dependency tree. The interface leaves room for an approved equivalent. |
| ADR-021 | Tenant databases are provisioned by a dedicated non-superuser role (CREATEDB, CREATEROLE). Each tenant gets a NOLOGIN owner role and a LOGIN runtime role with no attributes, named after the organization id; the runtime password lives only in the secret store and PostgreSQL receives a SCRAM verifier. | Proposed (implemented in unit 1.8) | Meets "no shared superuser at runtime" (ADR-003). Since PostgreSQL 16 a CREATEROLE role administers only the roles it creates. Deterministic names allow a database constraint that prevents cross-tenant repointing. |
| ADR-022 | Rate limits are token buckets in Valkey, updated by one Lua script that uses Valkey's clock, through the official `valkey-go` client. Each rule declares its failure mode: fail closed (authentication, provisioning, spend) or fall back to a per-instance bucket (low-risk routes). Valkey runs with `noeviction`; keys are hashed. | Proposed (implemented in unit 1.10) | Atomic across instances without clock agreement; memory pressure cannot silently reset limits; no personal data in Valkey. |
| ADR-018 | Go toolchain pinned per module with the `toolchain` directive (currently `go1.26.12`) and the matching `golang` image tag; bumped whenever `govulncheck` reports a fixed stdlib vulnerability. | Approved (security fix, 2026-12-22) | Local, CI and container builds use the same patched standard library. |

## Change procedure

1. Add a new row with status **Proposed** and a rationale.
2. Obtain explicit approval from the product owner.
3. Change status to **Approved** and record the date in `progress.md`.
4. Approved decisions ADR-001 to ADR-010 are never edited in place; changes require a new superseding ADR.
