# Progress

Single-page progress tracker. **Updated at the end of every logical unit and every phase** as a mandatory step of the development loop (see `CLAUDE.md` → "Progress tracking"). Detailed per-capability status: `docs/IMPLEMENTATION_STATUS.md`.

Last updated: 2026-12-22 · Current phase: **Phase 1 in progress** · Next: **unit 1.4 (MFA: TOTP, passkeys)**

## Phase overview

| Phase | Name | Status | Completed | Commit |
|-------|------|--------|-----------|--------|
| 0 | Repository and architecture foundation | Complete (pushed) | 2026-12-22 | `15f8fd4` |
| 1 | Core backend foundation | In progress (approved 2026-12-22) | — | per unit, see `git log` |
| 2 | Administration | Not started | — | — |
| 3 | AI runtime | Not started | — | — |
| 4 | Communication | Not started | — | — |
| 5 | Workflow Studio | Not started | — | — |
| 6 | Healthcare | Not started | — | — |
| 7 | Adaptive workspaces | Not started | — | — |
| 8 | Billing | Not started | — | — |
| 9 | Production hardening | Not started | — | — |
| 10 | Controlled launch | Not started | — | — |

Status values: Not started · In progress · Complete (local) · Complete (pushed) · Blocked.

## Current phase units

Phase 1 units (from `docs/ROADMAP.md`):

| Unit | Scope | Status |
|------|-------|--------|
| 1.1 | core-api skeleton, config, logging, health, CI, Docker image + Compose | Complete (pushed) |
| 1.2 | PostgreSQL + control-plane migrations | Complete (pushed) |
| 1.3 | Platform-admin authentication + sessions | Complete (pushed) |
| 1.4 | MFA (TOTP, passkeys) | Next |
| 1.5 | Authorization core (default deny) | Not started |
| 1.6 | Tamper-evident audit log | Not started |
| 1.7 | Secret store integration | Not started |
| 1.8 | Tenant provisioning | Not started |
| 1.9 | Tenant routing + isolation tests | Not started |
| 1.10 | Distributed rate limiting | Not started |

## Blockers

| # | Blocker | Affects | Needed from |
|---|---------|---------|-------------|
| — | None open | — | — |

Resolved: B-1 remote authorized (`https://github.com/Intruder-tech/Hosty.git`, `main`) · B-2 Docker Engine installed in WSL2 (ADR-017).

## Open decisions

| # | Decision | Needed by |
|---|----------|-----------|
| D-1 | Approve proposed ADR-011..016 (`docs/DECISIONS.md`) | Unit 1.1 |
| D-2 | Move repo out of OneDrive (ADR-016) | Before unit 1.1 (recommended) |
| D-3 | Confirm migration tool: goose v3 implemented in unit 1.2 (ADR-013) | Owner review |
| D-5 | Production hosting provider and India region | Phase 2 (before staging) |
| D-6 | AI model providers approved per data class and region | Phase 3 |
| D-7 | Communication providers (WhatsApp Cloud API vs BSP, SMS with DLT, voice) | Phase 4 |
| D-8 | n8n commercial licensing (only if exposed to customers) | Phase 5 |
| D-9 | Payment provider, GST invoicing, plans and prices | Phase 8 |
| D-10 | Legal/compliance review (DPDP Act and Rules, CERT-In, telemedicine, ABDM) | Before any real patient data |
| D-11 | Product name; software license (proprietary assumed) | Before public release |

Resolved: D-4 identity built in-house on vetted libraries (owner, 2026-12-22; ADR-019).

## Log

### 2026-12-22 — Phase 0

- Inspected workspace: empty except `.claude/settings.local.json`; no git repo; Go 1.26.5, Node 24.13.0, Python 3.14.2, Git 2.52; no Docker or PostgreSQL.
- Created `docs/` (15 documents), root `CLAUDE.md`, `README.md`, `progress.md`, `.gitignore`, `.gitattributes`, `scripts/check-docs.mjs`.
- Recorded ADR-001..010 (approved) and ADR-011..016 (proposed).
- Initialized git repository on branch `main`; committed locally. Push not performed (no authorized remote).

### 2026-12-22 — Phase 1 start, unit 1.1

- Owner authorized remote `https://github.com/Intruder-tech/Hosty.git` (public repository); Phase 0 commit `15f8fd4` pushed to `main`.
- Docker (delegated to engineering): Docker Engine 29.1.3 + Compose 2.40.3 installed in WSL2 Ubuntu 26.04; `.wslconfig` `instanceIdleTimeout=-1` added (ADR-017).
- Unit 1.1: `services/core-api` (Go, chi v5.5.0) with validated env config, JSON `slog` logging, server-generated request ids, security headers, body cap, server timeouts, panic recovery, RFC 9457 errors, `/healthz` and `/readyz`, graceful shutdown with readiness draining; Dockerfile (distroless, non-root), Compose file, `go.work`, `.env.example`, GitHub Actions CI.
- Security fix: `govulncheck` found stdlib vulnerabilities in Go 1.26.5 (GO-2026-7049/7051/7052, fixed in 1.26.12); toolchain pinned to `go1.26.12` (ADR-018). Rescan: no vulnerabilities.
- Verified: `go vet`, `go test` (Windows) and `go test -race` (Linux container) pass; container healthy; `/healthz`, `/readyz`, 404 problem response and security headers confirmed from Windows via `curl`; SIGTERM shutdown logged `shutdown complete`; invalid config exits with code 2 and lists every error.

### 2026-12-22 — Unit 1.2

- PostgreSQL 18.7 (Compose) with role separation: `cp_migrator` (schema owner, migrate only), `cp_app` (runtime, member of group role `cp_app_rw`), no PUBLIC rights. Passwords from git-ignored `infrastructure/docker/.env`.
- `pgxpool` with bounded connections, 5 s statement timeout, idle-in-transaction timeout, lazy connect; `/readyz` check `control_plane_db`. TLS verification is mandatory for database URLs outside local/ci.
- goose v3 migrations embedded in the binary, `core-api migrate` command with advisory lock; first migration `00001_create_organizations` (UUIDv7 keys, constraints, SELECT/INSERT/UPDATE grant only).
- Compose: `postgres` → `core-api-migrate` (one-shot) → `core-api`. CI: integration tests against a PostgreSQL service; full Compose stack job checks `/readyz`.
- Verified: 15 integration tests pass on Windows and with `-race` on Linux (idempotent re-run; 4 concurrent migrators apply each version once; runtime role denied DELETE, DDL, DROP and `goose_db_version` writes; constraints and UUIDv7 enforced; statement timeout cancels queries; readiness 503 when DB down, 200 when up). Live stack from an empty volume: bootstrap, migrate, healthy; stop/start postgres flips `/readyz` 200 → 503 → 200; re-running migrate applies 0. govulncheck clean. Test databases and roles cleaned up.
- Fixes during the loop: `.dockerignore` omitted `migrations/` (image build failed); docs-check secret rule now ignores `${VAR}` placeholders and `_test.go` fixtures, and still catches a real DB URL (negative test).

### 2026-12-22 — Unit 1.3

- Owner approved D-4: identity built in-house on vetted libraries (ADR-019). Added `golang.org/x/crypto` v0.62.0 (Argon2id).
- Migration `00002`: `platform_admins` and `platform_admin_sessions` with column-level runtime grants (the runtime role cannot create, enable, rename or delete admins, or extend a session's absolute expiry).
- `internal/identity`: Argon2id hashing (bounded concurrency, safe-parameter check, rehash on login), in-process login throttling (fails closed when full), server-side sessions (SHA-256 of a 256-bit token, 30 min sliding idle, 12 h absolute, database time), routes `POST /platform/v1/auth/login`, `GET /platform/v1/auth/session`, `POST /platform/v1/auth/logout`, `POST /platform/v1/auth/logout-all` with a `__Host-` cookie, `no-store` and a JSON-only, same-origin guard on state-changing requests. CLI `core-api admin create|set-password|disable|enable` (schema owner, password from stdin; password change and status change revoke sessions). New config `CORE_API_ADMIN_SESSION_IDLE_TIMEOUT`, `CORE_API_ADMIN_SESSION_MAX_AGE`.
- Verified: unit tests and 10 identity integration tests pass on Windows and with `-race` on Linux (cookie attributes, only token hash stored, identical failures for wrong password, unknown and disabled accounts, CSRF and body validation, logout and logout-all, idle and absolute expiry plus sliding, revocation on password change and disable, throttling `429`, rehash, runtime role denied 7 administrative statements). A mutation that drops the revocation filter fails 2 tests. Live Compose stack: migrate applied version 2, CLI create (duplicate and weak password exit 2), login `200`, session, wrong password `401`, cross-site logout `403`, logout `204` then `401`, DB holds only 32-byte hashes, disabled account `401`, no password or token in logs. govulncheck clean. Test databases and roles cleaned up.
- Fix during the loop: routes first used `/v1/platform/...`; moved to the documented `/platform/v1/...` base path (`docs/API.md`).
