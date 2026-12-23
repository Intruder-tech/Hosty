# Progress

Single-page progress tracker. **Updated at the end of every logical unit and every phase** as a mandatory step of the development loop (see `CLAUDE.md` → "Progress tracking"). Detailed per-capability status: `docs/IMPLEMENTATION_STATUS.md`.

Last updated: 2026-12-24 · Current phase: **Phase 2 (Administration)** · Next: **unit 2.9 (break-glass access)**

## Phase overview

| Phase | Name | Status | Completed | Commit |
|-------|------|--------|-----------|--------|
| 0 | Repository and architecture foundation | Complete (pushed) | 2026-12-22 | `15f8fd4` |
| 1 | Core backend foundation | Complete (pushed) | 2026-12-23 | per unit, see `git log` (last: unit 1.10) |
| 2 | Administration | In progress | — | — |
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

Phase 2 units (provisional, from `docs/ROADMAP.md`; refined as each starts):

| Unit | Scope | Status |
|------|-------|--------|
| 2.1 | OpenAPI contract for the platform API, checked against the router | Complete (pushed) |
| 2.2a | Failure lockouts shared through Valkey | Complete (pushed) |
| 2.2b | Tenant migration sweep | Complete (pushed) |
| 2.2c | Organization accounts, sign-in and sessions | Complete (pushed) |
| 2.2d | Organization MFA | Complete (pushed) |
| 2.3 | Memberships, organization roles, org-realm authorization | Complete (pushed) |
| 2.4a | First owner and invitation acceptance | Complete (pushed) |
| 2.4b | Invitations by organization members, revocation, listing | Complete (pushed) |
| 2.5 | Tenant audit chain (done before 2.2c) | Complete (pushed) |
| 2.6a | Member administration (roles, disable/enable, MFA reset) | Complete (pushed) |
| 2.6b | Custom roles bounded by the catalog | Deferred (needs module actions) |
| 2.7a | Recent second factor for privileged organization actions | Complete (pushed) |
| 2.7b | Recent second factor for privileged platform actions | Complete (pushed; CI green) |
| 2.8 | Organization suspension and reactivation | Complete (pushed) |
| 2.9 | Break-glass access | Next |
| 2.10 | Generated TypeScript client | Not started |

Phase 1 units (complete): 1.1 skeleton · 1.2 PostgreSQL + migrations · 1.3 platform-admin auth · 1.4a TOTP MFA · 1.4b passkeys · 1.5 authorization · 1.6 audit log · 1.7 secret store · 1.8 tenant provisioning · 1.9 tenant routing · 1.10 rate limiting. All pushed.

## Blockers

| # | Blocker | Affects | Needed from |
|---|---------|---------|-------------|
| — | None open | — | — |

Resolved: B-1 remote authorized (`https://github.com/Intruder-tech/Hosty.git`, `main`) · B-2 Docker Engine installed in WSL2 (ADR-017).

## Open decisions

| # | Decision | Needed by |
|---|----------|-----------|
| D-1 | Approve proposed ADR-011..016 and ADR-020..022 (`docs/DECISIONS.md`) | Unit 1.1 |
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

### 2026-12-23 — Unit 1.4a

- Split unit 1.4 into 1.4a (TOTP, recovery codes, mandatory MFA) and 1.4b (passkeys), following the smallest-complete-unit rule; 1.4a alone meets the roadmap exit criterion "privileged login impossible without MFA".
- Migration `00003`: `platform_admin_totp` (sealed secret, replay marker, persistent failure count) and `platform_admin_recovery_codes` (HMAC hashes). The runtime role gets no DELETE. Triggers block replacing a confirmed secret, rewinding the replay marker and restoring used codes.
- `internal/identity`: RFC 6238 TOTP on the standard library (no new dependency), AES-256-GCM sealing with HKDF subkeys from `CORE_API_MFA_ENCRYPTION_KEY` (required by the server; Compose passes it only to `core-api`), 10 single-use recovery codes. Password login now yields a 10-minute `aal` 1 session that can only enroll or verify; success rotates to a new `aal` 2 token. `RequireMFA` middleware for privileged routes; `logout-all` needs `aal` 2. Throttling: 5 failures per admin per 15 min (in-process) plus a persistent lockout after 10 consecutive TOTP failures. Routes under `/platform/v1/auth/mfa/`. CLI `core-api admin reset-mfa`.
- Verified: unit tests (RFC vectors, seal/open tampering, keyed hashes, config key validation, server refuses to start without the key) and 19 identity integration tests pass on Windows and with `-race` on Linux. Mutants that drop the aal 2 gate, the replay check, the lockout check or single use of recovery codes are each caught. Live Compose stack: migrate applied version 3; `aal` 1 `logout-all` `403`; enrollment, wrong code `401`, confirm `200` with 10 codes, pending token revoked; replayed code `401`; recovery code `200` (9 left) and its reuse `401`; `logout-all` at `aal` 2 `204`; DB holds a 49-byte ciphertext without the secret; `reset-mfa` revokes sessions and allows re-enrollment; no password, secret, code or token in logs. govulncheck clean.
- Fixes during the loop: `TestRunFailsOnBusyPort` would have passed for the wrong reason (missing MFA key) and now asserts the listen error; added the recovery-code trigger after finding that the runtime role could clear `used_at`. Added the missing unit 1.3 row to `docs/IMPLEMENTATION_STATUS.md`.
- Local environment: appended `MFA_ENCRYPTION_KEY` to the git-ignored `infrastructure/docker/.env`. The e2e runs left disabled `e2e-*@hosty.example` admins in the local dev database only.

### 2026-12-23 — Unit 1.4b

- Added `github.com/go-webauthn/webauthn` v0.18.2 (ADR-019: vetted library for WebAuthn); govulncheck clean including its dependencies.
- Migration `00004`: `platform_admin_webauthn_users` (random user handle per admin and RP), `platform_admin_passkeys` (credential id, COSE public key and backup flag as immutable columns; rewritable jsonb record; soft revocation guarded by a trigger) and `platform_admin_webauthn_ceremonies` (server-side challenge state per session, consumed once). The runtime role gets no DELETE on passkeys.
- `internal/identity`: passkeys as a phishing-resistant second factor, optional via `CORE_API_WEBAUTHN_RP_ID` and `CORE_API_WEBAUTHN_ORIGINS` (validated: https origins on the RP domain; http only for localhost in local/ci). Registration needs `aal` 2 plus a current TOTP code; assertion steps an `aal` 1 session up to `aal` 2 like TOTP. User verification required, attestation `none`, 5-minute single-use challenges, clone detection by signature counter, at most 10 passkeys, list and revoke. `admin reset-mfa` also deletes passkeys. Compose sets local defaults (`localhost`, `http://localhost:3000`).
- Verified: unit tests and 10 passkey integration tests (software ES256 authenticator) pass on Windows and with `-race` on Linux; 79 tests in total, none skipped. Mutants that drop the TOTP step-up, clone check, user-verification requirement (registration and login), passkey limit, single-use and expiry of ceremonies, the admin scope of revocation, duplicate-credential detection, counter write-back or the immutable-column override are each caught. Two survivors were reviewed: the concurrent-revocation guard is reachable only in a race, and the revoke route's `aal` 2 group is backed by the service check. Live Compose stack with an independent stdlib client (hand-encoded CBOR): migrate applied version 4. Results: wrong TOTP `401`; registration `201`; foreign origin `401`; assertion `200` at `aal` 2 with the pending token revoked; stale counter `401`; revoke at `aal` 1 `403`, at `aal` 2 `204`; assertion after revoke `409`; `reset-mfa` removed the passkey; no password in logs.
- Fixes during the loop: the step-up cookie is now set before the factor-status lookup, so a lookup failure cannot lose the rotated token. Ceremonies cascade on session deletion. Logged library diagnostics are truncated to 256 bytes, because they can echo client-supplied values.

### 2026-12-23 — Unit 1.5

- New package `internal/authz`, following the proposed ADR-014 (no new dependency, no migration). Its `Authorizer` interface has an in-process default-deny RBAC/ABAC `Evaluator`. The permission catalog (`<realm>.<resource>.<verb>`, minimum AAL per action) and roles are code, validated at startup: unknown, cross-realm and duplicate grants and wildcards are rejected. Decision order: known action, valid principal, realm, tenant (org realm), AAL, granting role whose attribute conditions all hold.
- `Enforcer.Require` middleware answers `401`, `404`, `403 forbidden` (reason logged) or `503`, and fails closed on lookup or decision errors. `identity.PlatformPrincipal` builds the principal from the session. Initial policy: role `platform_admin` (every platform admin) holds `platform.authz_catalog.read` and `platform.organizations.{read,create,suspend}`, all at `aal` 2. Routes `GET /platform/v1/authz/me` and `GET /platform/v1/authz/catalog`.
- Verified: 30 table-driven allow/deny cases, including an unknown action denied, cross-tenant denied, realm crossing denied and conditions with missing attributes. Also passing: policy validation cases, a randomized check of 50,000 requests against the allow invariants, middleware tests (fail closed on authorizer and resource errors; denials logged with reason), and an integration test through the real session. All pass on Windows and with `-race` on Linux. 11 of 12 mutants were killed; the survivor (skipping roles of another realm) is redundant with policy validation and is kept as defense in depth. Live stack: `/authz/me` at `aal` 2 returns the role and 4 actions, at `aal` 1 `403`, `/catalog` unauthenticated `401`. govulncheck clean.
- ADR-014 remains Proposed (D-1); this unit implements it as written.

### 2026-12-23 — Unit 1.6

- Migration `00005`: `platform_audit_log` (append-only SHA-256 hash chain) and `platform_audit_head`. Triggers refuse inserts that do not extend the head and refuse UPDATE, DELETE and TRUNCATE for every role while enabled. The runtime role has SELECT and INSERT only; the head moves only through the SECURITY DEFINER append trigger. No new dependency.
- New package `internal/audit`: versioned, length-prefixed entry encoding; `Append` inside the caller's transaction, serialized on the head and timestamped by the database; `Verify` with external anchors; an hourly `audit anchor` log line; routes `GET /platform/v1/audit/entries` and `/head` behind `aal` 2 and the new `platform.audit_log.read` action. CLI `core-api audit verify [-anchor seq:hash]`.
- Events recorded:
  - Logins: password accepted, and failures (unknown accounts included, with no account id).
  - TOTP enrollment start; MFA verified with the factor (same transaction as the step-up, fails closed); MFA failures.
  - Recovery-code regeneration; passkey registration and revocation (same transaction).
  - Logout and logout-all; every `core-api admin` command (actor `operator`, same transaction); authorization denials.
- Verified: unit and integration tests pass on Windows and with `-race` on Linux, none skipped. Each tampering case is detected:
  - a change to any column of any of 5 entries (14 variants, including reformatted details JSON);
  - deleting any entry;
  - swapping two entries;
  - a forged append;
  - a rewound head;
  - a forgery with a correct own hash.
- Anchors detect a truncated tail and a fully recomputed chain. The runtime role and the owner (triggers on) cannot alter entries. 40 concurrent appends form one valid chain. Mutation testing: 3 first-round survivors were the sequence-gap check, the link check (no test covered a self-consistent forgery) and the genesis-anchor check; tests were added and all 18 mutants are killed. Live Compose stack:
  - migrate applied version 5;
  - the audit API answered `401` unauthenticated, `403` at `aal` 1 and `200` at `aal` 2;
  - 4 entries (operator create, password accepted, enrollment started, MFA verified), with no email, password, secret or token in them or in the logs;
  - `audit verify` OK, also with the real anchor; a wrong anchor gives FAILED and exit 1;
  - the startup anchor line was logged.
- govulncheck clean. ADR-015 remains Proposed (D-1); this unit implements it for the platform chain.

### 2026-12-23 — Unit 1.7

- New package `internal/secrets`: a `Store` interface (versioned reads, check-and-set writes) with an OpenBao implementation that calls the KV v2 and AppRole HTTP API with the standard library, so there is no new Go dependency (ADR-020, Proposed). An in-memory store is used for tests. The API shapes were taken from a live OpenBao 2.7.4, not from memory.
- Config: `CORE_API_SECRET_STORE=openbao` plus the address, mount and AppRole role-id and secret-id files. With a store, a password in the database URL and `CORE_API_MFA_ENCRYPTION_KEY` are refused. Staging and production require the store, with https. core-api reads the MFA key and the database password at startup and fails closed. The pool reads the password for every new connection, so a rotation needs no restart. `audit verify` uses the store too.
- Compose: `openbao` (dev mode) and the one-shot `openbao-init` (policy, AppRole, secrets from `.env`). core-api's environment now holds no credential; new `.env` key `OPENBAO_DEV_ROOT_TOKEN`. CI runs an OpenBao service for the integration test and checks on the Compose stack that credentials come from the store.
- Verified: unit, integration (real OpenBao and PostgreSQL) and rotation tests pass on Windows and with `-race` on Linux. Mutation testing: 2 survivors in the first round (the missing-field fail-closed rule and the destroyed-version check); tests were added and all 19 mutants are killed. Live stack:
  - core-api starts with credentials from OpenBao; its container environment holds no password, key or token;
  - the database password was rotated and rotated back with no restart: the old password was refused, the new one worked and readiness stayed `ok`;
  - `audit verify` returned OK using the password from the store;
  - the MFA sign-in flow works with the key from the store;
  - no secrets in any core-api, migrate or init log.
- govulncheck clean. Fixed during verification: `openbao-init` failed on a second start because its earlier output files were read-only (it now replaces them).
- Remaining (documented in SECURITY.md): `migrate` and `admin` still take the schema-owner URL from the environment (moves with unit 1.8); MFA key rotation needs a keyring.

### 2026-12-23 — Unit 1.8

- Control-plane migration `00006` (`tenant_databases`, with a constraint deriving every database, role and secret name from the organization id) and the first tenant migration set (`00001` `tenant_identity`, immutable).
- New package `internal/tenancy`, following ADR-021 (Proposed). It provisions through a non-superuser `tenant_provisioner` role (CREATEDB, CREATEROLE) in idempotent steps:
  1. owner role (NOLOGIN);
  2. runtime credentials, generated once and stored with check-and-set at `tenants/<id>/db`;
  3. runtime role, created with a SCRAM verifier computed in core-api;
  4. database from `template0`, with CONNECT only for its own roles;
  5. schema privileges and the tenant migrations, applied as the owner;
  6. verification of the tenant identity and of a runtime login.
- Runs are serialized per organization by an advisory lock. Failures are recorded with step, SQLSTATE and redaction. Interrupted runs stay pending and the worker (on wake, at start, every 30 s) resumes them.
- API: `GET/POST /platform/v1/organizations`, `GET /{id}` and `POST /{id}/provision` (retry), behind `aal` 2 and `platform.organizations.{read,create}`, all audited. Config `CORE_API_TENANT_CLUSTER_URL` (password from the store; requires the store). New local bootstrap `02-tenant-provisioner.sh`, which also closes `postgres`/`template1` to PUBLIC. The OpenBao policy gains `tenants/*` (create, update, read). New `.env` key `TENANT_PROVISIONER_PASSWORD`.
- Verified: 16 tenancy tests plus config tests pass on Windows and with `-race` on Linux, together with the rest of the suite. Mutation testing: 6 first-round survivors (schema revoke, role attribute and membership check, database owner check, check-and-set on credentials, identity verification, refusal of suspended organizations); tests added, all killed. 2 redundant checks remain as defense in depth (20 of 22 killed). Live Compose stack:
  - migration 6 applied;
  - provisioner role `f|t|t` (not superuser);
  - create answers 401, 403 at `aal` 1, 202 at `aal` 2; 409 on a duplicate slug;
  - the worker provisioned the organization within 2 polls;
  - the tenant role reads its identity, and is refused on `control_plane`, `postgres` and DDL;
  - audit entries created and succeeded; `audit verify` OK; no secrets in logs.
- govulncheck clean.
- Correction to unit 1.7: moving the `migrate`/`admin` operator credential into the store needs a separate operator identity, so it waits for the deployment topology (D-5) rather than this unit.
- Known limits (SECURITY.md): core-api holds the provisioner credential (a separate provisioning worker is planned with D-5); suspension, deprovisioning and tenant audit chains are Phase 2.

### 2026-12-23 — Unit 1.9

- New `tenancy.Router`, the only path from core-api to tenant data:
  - it takes the authenticated organization-realm principal; database, role and secret path are derived from the organization id;
  - one bounded `pgxpool` per tenant, as its runtime role (default 5 connections, capped by the role's limit of 20), at most 100 pools with LRU and idle eviction;
  - session `statement_timeout` 5 s and `idle_in_transaction_session_timeout` 60 s;
  - `tenant_identity` checked on every new connection;
  - only `active` organizations on the router's cluster are served, with status re-checked after 15 s (a suspension closes the pool);
  - the password is read from `tenants/<id>/db` for each new connection, falling back to the last value read only on a store outage;
  - one opener per tenant, with waiters sharing its result.
- Wired into core-api startup when a tenant cluster is configured. Its first consumers are the organization-realm routes in Phase 2.
- Tenant-isolation harness (`TestRouterRoutesEachPrincipalToItsOwnDatabase`): 19 escape attempts per tenant (cross-database queries, role switching, catalog and server-file access, programs, extensions, DDL, identity changes, terminating the other tenant's backends). All are refused with 42501 or 0A000.
- Verified:
  - 14 router tests; full suite on Windows (no skips) and with `-race` on Linux; govulncheck clean;
  - mutation testing: 20 of 20 killed after 3 tests were added for survivors, and 1 equivalent mutant removed as dead code;
  - live stack: core-api starts with the router, readiness ok, no error or warning logs.
- Known limit (SECURITY.md): tenants can list other tenants' database and role names in the shared catalogs (derived from organization ids, no customer data).
- Housekeeping: a mutation run killed by the host for low memory left `router.go` mutated and left test databases behind. Both were restored or removed before verification, and the mutation script now uses a 120 s test timeout.

### 2026-12-23 — Unit 1.10 and Phase 1 complete

- New `internal/ratelimit`, following ADR-022 (Proposed):
  - token buckets in Valkey 9.2.2 through `valkey-go` v1.0.81, one atomic Lua script on Valkey's clock;
  - hashed keys with expiry;
  - a failure policy per rule: fail closed, or a per-instance fallback;
  - lazy connection with background redial and a 250 ms decision timeout;
  - HTTP middleware returning 429 with `Retry-After`, or 503 when it fails closed.
- Rules (provisional thresholds), keyed by IPv4 address or IPv6 /64:
  - `api` on all platform routes (fail local);
  - `auth` on `/platform/v1/auth/*` (fail closed);
  - `org-create` on organization creation and retry (fail closed).
- Config `CORE_API_VALKEY_ADDR` and `CORE_API_VALKEY_TLS`: required, with TLS, in staging and production. The password comes from the store (`core-api/valkey`).
- Compose `valkey` service: password in a tmpfs config file, no persistence, `noeviction`, non-root, read-only, host port 6380 (6379 is used by a native service in WSL here). New `.env` key `VALKEY_PASSWORD`; the OpenBao seed now writes 4 secrets. CI starts a password-protected Valkey for integration tests. The compose-stack job now checks the 429 and the fail-closed 503 with Valkey stopped.
- Verified:
  - 17 rate-limit tests plus config and startup tests; the full suite passes on Windows (`-p 1`: the host was low on memory) and with `-race` on Linux; govulncheck clean;
  - mutation testing: 20/20 killed after 2 tests were added;
  - live stack: auth 20×401 then 429 (`Retry-After: 3`); with Valkey stopped, auth 503, `authz/me` 401 and readiness 200; recovery after restart; no secrets in logs.
- Known limits (SECURITY.md): identity failure lockouts are still per instance (unit 2.2); a Valkey restart refills buckets; no `RateLimit-*` headers yet; thresholds come from load tests later.
- Housekeeping: the host ran out of memory twice (a killed background run; the WSL VM restarted). The stack was brought back up and OpenBao re-seeded. The race and test scripts now run one package at a time.
- **Phase 1 complete:** all 11 units validated and pushed. Phase 2 units were drafted in `docs/ROADMAP.md` (provisional). Next: unit 2.1.

### 2026-12-23 — Unit 2.1 OpenAPI contract

- `packages/contracts/openapi/platform.yaml`: OpenAPI 3.1.1 contract for every route core-api serves (25 operations), with shared problem, rate-limit and session definitions, and the required permission per operation (`x-required-permission`).
- `internal/app`: route wiring moved from `Run` into `newPlatform` (no behavior change), so tests build the real router.
- New contract tests fail when the router and the contract drift:
  - mounted and documented routes are compared both ways;
  - operations sent without a session must answer 401 exactly where the contract requires the session, with a documented status;
  - documented permissions must be in the catalog.
- CI: the `docs` job lints the contract with Redocly CLI 2.98.0 (`recommended-strict`).
- Verified: 6 of 7 drift mutants killed (the survivor is equivalent: the enforcer answers 401 without a principal); lint exits 1 on a broken document; full suite passes.
- Limit: response bodies are documented but not yet checked against handlers (with the generated client, unit 2.10).

### 2026-12-23 — Unit 2.2a Shared failure lockouts

- Unit 2.2 split into 2.2a (shared lockouts), 2.2b (organization accounts, sign-in and sessions) and 2.2c (organization MFA); ROADMAP updated.
- `internal/ratelimit`: new `Lockout` with `Blocked`, `Fail` and `Reset`. Valkey keeps fixed-window counts (`INCR` + `PEXPIRE NX`) under hashed `lo:` keys. A lockout never falls back to a per-instance count; without Valkey (local and ci) it uses an in-process store that fails closed when full.
- `internal/identity`: the 3 platform-admin lockouts now go through the shared limiter; `FailureLimiter` removed. If a lockout cannot be checked, or a failure cannot be counted, the answer is 503 with `Retry-After: 1`, never 401.
- CI Compose step: lock an account, restart core-api, the lockout still holds.
- Contract fix: passkey routes document 404 when passkeys are not configured.
- Verified:
  - 13 new tests; full suite passes on Windows;
  - mutation testing: 24/24 killed after 3 tests were added;
  - local negative control: the pre-change image loses the lockout on restart.
- Environment: the Windows host's commit memory is nearly exhausted (about 900 MB free of 65 GB). The WSL VM crashed on every local race test and image build, so Linux `-race` and the live restart check rely on CI for this unit.

### 2026-12-24 — Unit 2.2b Tenant migration sweep

- Unit 2.2a CI run 51405389734 green, including Linux `-race` and the live check that a lockout survives a restart.
- Organization accounts need the tenant set's second migration, and DATABASE.md deferred the sweep until then, so it became its own unit. Accounts are now 2.2c and organization MFA 2.2d (ROADMAP updated).
- `migrate.Latest` gives the newest version in a set. When `Up` fails, it now reports the version the database reached.
- `tenancy`:
  - `Provisioner.Upgrade`: same advisory lock, runs as the owner role, identity checked afterwards;
  - the worker sweep (`Store.Outdated`) upgrades active tenants on its cluster that are behind;
  - outcomes are recorded and audited (`tenancy.migration.succeeded` / `failed`); a failure is retried after 10 minutes, an interruption at once;
  - `RouterOptions.MinMigration` refuses tenants on an older schema; core-api sets it to the shipped version.
- Verified: 7 new integration tests plus a unit test; full suite passes; mutation testing 17/18 killed after 2 tests were added (1 equivalent).

### 2026-12-24 — Unit 2.5 Tenant audit chain (ahead of 2.2c)

- Unit 2.2b CI run 51408258908 green (core-api with `-race`, docs, compose stack).
- Unit 2.5 was done before 2.2c, so organization sign-in can be audited in the organization's own chain. The order change is recorded in ROADMAP.
- Each tenant database now holds its organization's audit chain (tenant migration 00002). It has the same design as the platform chain, and its genesis hash is bound to the organization id. The 2.2b sweep upgrades existing tenants to it.
- Every minute, core-api verifies 50 active chains from their last anchor and anchors each head in the control plane (`tenant_audit_anchors`, migration 00007, append-only). A broken chain is logged and recorded in the platform audit log. `core-api audit verify -org` runs a full verification.
- Verified: 11 new integration tests and 4 unit tests; full suite passes; mutation testing 19/20 killed (the survivor only affects performance).

### 2026-12-24 — Unit 2.2c Organization accounts, sign-in and sessions

- Unit 2.5 is green in CI (run 51415380982). The compose lockout check needed two fixes after a Valkey restart: wait until failures are counted again, then expect the probe's own lockout key.
- Organization accounts live in each tenant database (tenant migration 00003); sessions live in the control plane (migration 00008).
- Sign-in names the organization by slug. Later requests take the organization from the session, which reaches only that organization's database. Suspending an organization ends its sessions.
- Sign-in uses the same rules as platform-admin sign-in: Argon2id with a shared hasher, failures that look alike, and shared lockouts that fail closed. Sign-ins, failures and sign-outs are recorded in the organization's own audit chain, and a sign-in that cannot be recorded fails.
- Fixed in passing: a User-Agent with invalid UTF-8 made sign-in fail (both realms).
- Verified: 10 new integration tests, a unit test and 2 config cases; full suite passes; mutation testing 20/22 killed (2 equivalent); govulncheck clean.

### 2026-12-24 — Unit 2.2d Organization MFA

- Unit 2.2c is green in CI (run 51418611598).
- MFA is now mandatory for organization accounts. The password opens a 10-minute session that can only enroll or verify a second factor. TOTP and recovery codes follow the platform-admin rules and live in the organization's database (tenant migration 00004).
- Factors are bound to their organization: they use their own subkeys of the MFA key, and the organization id is part of the sealed secret and the recovery-code hash.
- The step-up spans two databases. The control-plane session change commits only after the tenant transaction (factor and audit record) has committed, so no full session exists without its record.
- Verified: 8 new integration tests and a unit test; full suite passes; mutation testing 23/24 killed (1 equivalent); govulncheck clean.

### 2026-12-24 — Unit 2.3 Organization roles and authorization

- Unit 2.2d is green in CI (run 51423031455).
- Each organization now has branches, departments and one membership per account (tenant migration 00005). The six roles (owner, admin, branch admin, department manager, employee, customer) and their scopes are part of the platform policy.
- Organization routes build the principal from the session and the membership row only. Lists authorize every row, so each role sees only its scope. Denials go to the organization's own audit chain.
- New read API: `/org/v1/authz/{me,catalog}`, `/org/v1/branches`, `/org/v1/departments`, `/org/v1/members`.
- Deferred, with reasons in SECURITY.md: revoking sessions when an account is disabled, and the organization-admin MFA reset (both need account administration, units 2.6 and 2.7).
- Verified: table-driven policy test, 4 integration tests; full suite passes; mutation testing 12/12 killed; govulncheck clean.

### 2026-12-24 — Unit 2.4a First owner and invitation acceptance

- Unit 2.3 is green in CI (run 51425773385).
- Unit 2.4 is split in two. 2.4a covers the first owner and accepting invitations; 2.4b covers invitations issued by organization members (ROADMAP updated).
- An account can now be created only by accepting an invitation (tenant migration 00006). A database function creates the account and its membership, so the runtime role still cannot insert accounts itself.
- A platform admin can invite an organization's first owner, and only while it has none. The token is returned once, because email delivery arrives in Phase 4.
- Accepting an invitation opens a password-only session, so the new owner enrolls MFA at once.
- Found and fixed during testing: acceptance skipped the minimum password length.
- Verified: 8 tests, full suite passes, mutation testing 13/14 killed (1 equivalent), govulncheck clean.
- Follow-up: CI run 51429218789 found a deadlock. Concurrent owner invitations each held a control-plane transaction while the tenant router needed a control-plane connection, and CI's pool is small. Fixed by taking the tenant connection first. The test helper now uses a 4-connection control-plane pool, as on CI.

### 2026-12-24 — Unit 2.4b Invitations by organization members

- The 2.4a fix is green in CI (run 51431161267).
- Members can invite people within their own scope: owners and admins anywhere, branch admins in their branch, department managers in their department. They can only invite roles below their own; owners can invite any role.
- Invitations can be listed per scope and revoked under the same rules. Refusals are recorded in the organization's audit chain.
- Verified: table-driven policy test, 2 integration tests, full suite passes, mutation testing 13/13 killed, govulncheck clean.
- Follow-up: CI run 51432514102 failed in test setup. Test packages running in parallel grant on the same database and can collide ("tuple concurrently updated"); the test helper now retries that error. Not a product defect.

### 2026-12-24 — Unit 2.6a Member administration

- Unit 2.6 is split in two: 2.6a covers member administration, 2.6b custom roles (ROADMAP updated).
- Organization members can now change a member's role and scope, disable and enable accounts, and reset a member's second factor. Each is allowed only within the caller's scope, only below the caller's own role, and never on their own account.
- The organization always keeps an active owner; the database functions enforce this.
- Disabling an account and resetting its factor end the member's sessions. This resolves the two gaps deferred from 2.2c and 2.2d.
- Verified: 2 integration tests, policy test, full suite, mutation testing 16/18 killed (2 survivors are redundant by design), govulncheck clean.
- Follow-up: CI run 51435625114 passed the core-api and docs jobs, but the compose-stack job failed. After the Valkey restart, a stale connection returned EOF once more and a sign-in failed closed (503) in the lockout step. A failed-closed attempt is not counted, so the step now retries it. Not a product defect.
- Follow-up: CI run 51436458565 failed in `TestLoginLockoutIsSharedAcrossInstances`. Under `-race`, with test packages in parallel, one Valkey round trip took longer than the limiter's 250 ms call timeout. The shared-store tests now use a 5 s timeout through `Limiter.WithCallTimeout`; servers keep 250 ms. Not a product defect.

### 2026-12-24 — Unit 2.7a Recent second factor for privileged organization actions

- Unit 2.6b (custom roles) is deferred: today's organization catalog has only reads and administrative actions, and a custom role cannot carry an administrative action safely, because the role ceiling cannot rank it. Custom roles become useful once business modules add actions.
- Unit 2.7 is split: 2.7a covers the organization realm, 2.7b the platform realm.
- Inviting people and administering members now need a second factor proved within the last 15 minutes. Without one, the response tells the client to verify again; verifying replaces the session, and the request then succeeds.
- Verified: unit and integration tests, full suite, mutation testing 12/13 killed (1 equivalent), govulncheck clean.

### 2026-12-24 — Unit 2.7b Recent second factor for privileged platform actions

- Creating organizations, suspending them and inviting a first owner now need a platform admin's second factor proved within the last 15 minutes, as for privileged organization actions.
- Fix found while doing this: `/authz/me` dropped held actions when the second factor was no longer recent. It now lists them in both realms.
- Committed at the owner's request without local test runs, because host memory was exhausted. CI run 51441710619 passed all three jobs, including the new test.

### 2026-12-24 — Unit 2.8 Organization suspension and reactivation

- Platform admins can suspend an active organization and reactivate it, giving an optional reason. Both need a recent second factor.
- Suspension revokes all members' sessions, refuses sign-in and stops routing to the organization's database. It takes effect at once on the instance that served the request and within 15 seconds on others.
- Both changes are recorded in the platform audit log. After reactivation, members sign in again.
- Verified: 4 new tests, full suite, mutation testing 13/13 killed, govulncheck clean.
