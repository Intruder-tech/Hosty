# Roadmap

Dependency-aware plan. Each unit is independently testable and follows the loop in `CLAUDE.md`. Unit lists for later phases are provisional and are refined at the start of each phase.

## Dependency graph (phases)

```text
P0 Foundation
 └─ P1 Core backend ──┬─ P2 Administration ──┬─ P3 AI runtime ──┬─ P4 Communication ─┐
                      │                      │                  └─ P5 Workflow Studio ┤
                      │                      └──────────────────────────────────────── P6 Healthcare
                      └─ P8 Billing (entitlement primitives can start after P2)        │
                                                         P7 Adaptive workspaces ◄──────┘
                                                         P9 Hardening ◄── all
                                                         P10 Controlled launch ◄── P9
```

## Phase 0 — Repository and architecture foundation

Docs structure, ADRs, threat model, roadmap, CLAUDE.md, progress.md, docs check script. **Status: see `progress.md`.**

## Phase 1 — Core backend foundation

| Unit | Scope | Depends on | Acceptance (summary) |
|------|-------|-----------|----------------------|
| 1.1 | `services/core-api` skeleton: Go module, Chi router, validated env config, `slog` JSON logging, request id, body size limits, server timeouts, graceful shutdown, `/healthz` `/readyz`, unit tests, GitHub Actions CI (vet, test, govulncheck, docs check) | P0 | `go test ./...` passes; invalid config fails startup with clear error; health endpoints tested; CI green |
| 1.2 | Local PostgreSQL via Compose; control-plane DB connection (`pgx`), migration tool selection (ADR-013), first control-plane migration, readiness check on DB | 1.1, Docker/Postgres available | Migrations apply and re-run idempotently; readiness fails when DB is down |
| 1.3 | Platform-admin identity: accounts, Argon2id hashing, session create/validate/revoke, login rate limit (in-process first) | 1.2 | Auth tests incl. wrong password, revoked session, timing-safe compare |
| 1.4a | MFA: TOTP enrollment/verify mandatory for privileged identities; recovery codes; operator reset | 1.3 | Privileged login impossible without MFA (tested) |
| 1.4b | WebAuthn passkeys as a phishing-resistant second factor | 1.4a | Passkey registration and assertion tested; counter/replay checks |
| 1.5 | Authorization core: `Authorizer` interface, default-deny RBAC/ABAC evaluator, middleware, permission catalog | 1.3 | Table-driven allow/deny tests; unknown action denied |
| 1.6 | Tamper-evident audit log (ADR-015) | 1.2 | Tampering with any entry detected by verifier test |
| 1.7 | Secret store integration (OpenBao dev mode locally) behind a `SecretStore` interface | 1.2 | No credentials in config files; rotation path tested |
| 1.8 | Tenant provisioning: create org → create DB + login role → store credentials → run tenant migrations → record status | 1.5, 1.6, 1.7 | Provisioning idempotent; failure leaves recorded status; no shared runtime superuser |
| 1.9 | Tenant connection routing + pool management; tenant-isolation test harness | 1.8 | Cross-tenant access attempts fail in automated tests |
| 1.10 | Distributed rate limiting with Valkey (token bucket, fail-closed policy per endpoint class) | 1.1 | Atomicity under concurrency tested; fail-closed verified with Valkey down |

## Phase 2 — Administration

Org identities (owner/admin/branch/department/employee/customer), memberships, invitations, permission assignment within platform policy, step-up auth for privileged actions, platform admin API, org suspension, break-glass access, OpenAPI contracts + generated client.

Provisional units (drafted at the end of Phase 1, refined as each starts):

| Unit | Scope | Depends on | Acceptance (summary) |
|------|-------|-----------|----------------------|
| 2.1 | OpenAPI 3.1 contract for the existing platform API, checked against the router in tests | P1 | Every mounted route documented, none undocumented; contract validated |
| 2.2a | Failure lockouts shared through Valkey (platform admins first) | 1.10 | Lockouts hold across instances and restarts; fail closed |
| 2.2b | Tenant migration sweep: upgrade existing tenant databases to the shipped schema; routing refuses outdated tenants | 1.8, 1.9 | Upgrades recorded and audited; failures retried later; outdated tenants never served |
| 2.2c | Organization accounts in the tenant database (Argon2id), password sign-in naming the organization, org sessions in the control plane (ADR-019). Done | 2.2a, 2.2b, 2.5 | Sign-in reaches only its organization's database; cross-organization session use refused |
| 2.2d | Organization MFA (TOTP, recovery codes). Done | 2.2c | Same guarantees as platform-admin MFA, per organization |
| 2.3 | Memberships and organization roles (owner, admin, branch, department, employee, customer); org-realm principals and authorization. Done | 2.2 | Table-driven allow/deny per role; principal's organization comes from the session only |
| 2.4a | First owner of a new organization and invitation acceptance (single-use, expiring). Done | 2.3 | Token reuse, expiry and cross-organization use refused; audited |
| 2.4b | Invitations by organization members within their role, revocation and listing. Done | 2.4a | Cannot invite above one's own role or outside one's scope; audited |
| 2.5 | Tenant audit chain (deferred from 1.8), anchored in the control plane. Done before 2.2c, so organization sign-in is audited in its own chain | 2.2b | Tampering detected; anchors verified |
| 2.6a | Member administration: assign roles and scopes within the role ceiling, disable and enable accounts (revoking sessions), reset a member's second factor. Done | 2.4b | Cannot assign above the assigner or outside their scope; the organization keeps an active owner |
| 2.6b | Custom roles bounded by the catalog. Deferred until business modules add delegable actions: the catalog now holds only reads and administrative actions, which a custom role cannot carry safely | 2.6a | Cannot grant beyond the catalog or above the assigner |
| 2.7a | Step-up re-verification for privileged organization actions (inviting, member administration). Done | 2.6a | Privileged actions refused without a second factor from the last 15 minutes |
| 2.7b | Step-up re-verification for privileged platform actions. Done | 2.7a | Same, for platform admins |
| 2.8 | Organization suspension and reactivation. Done | 2.3 | Suspended: routing stops, sessions revoked, audited |
| 2.9 | Break-glass access: time-boxed, approved, audited | 2.7 | No standing access; expiry enforced; every use audited |
| 2.10 | Generated TypeScript client from the contract | 2.1 | Client builds and matches the contract in CI |

## Phase 3 — AI runtime

`ai-runtime` service, provider adapters, model profiles and region-aware routing, AI employee identities and lifecycle, tool registry + authorization gateway, action pipeline, metering, knowledge ingestion + pgvector retrieval with scope filters, memory isolation, evaluation suite (incl. prompt-injection cases).

## Phase 4 — Communication

Gateway, web chat first, then healthcare-relevant channel (WhatsApp/SMS/voice per provider decision), signed webhooks, dedup, normalization, consent, conversation identity, human takeover, delivery tracking, dead letters.

## Phase 5 — Workflow Studio

Definition schema + validator, Temporal integration, execution budgets, approval gates, simulation, publish/rollback, React Flow editor, AI generation into drafts.

## Phase 6 — Healthcare

Module manifest + migrations, clinics/branches, doctors and availability, patients + consent, appointment engine with exclusion constraints, waiting lists, reminders, AI receptionist with clinical-safety policy, receptionist workspace.

## Phase 7 — Adaptive workspaces

Four Next.js apps on real contracts, widget/layout system, branding, mandatory security indicators, mobile + desktop validation.

## Phase 8 — Billing

Usage events, entitlements, plans, credit balances, double-entry ledger, invoices, payment provider integration, reconciliation, spend ceilings.

## Phase 9 — Production hardening

Pentest/independent security review, tenant-isolation test campaign, load tests to set limits, failure and restore drills, dependency audit, compliance review.

## Phase 10 — Controlled launch

Staging validation, runbooks, deployment docs, launch approval.
