# Implementation Status

Ground truth of what exists. Never mark anything Validated without passing tests and a verified commit. High-level phase tracking lives in `/progress.md`.

Legend: **Not started** · **In progress** · **Implemented** (code exists, not fully verified) · **Validated** (tests + review + commit) · **Blocked**.

## Phase 0 deliverables

| Item | Status | Evidence |
|------|--------|----------|
| Repository inspection and architecture assessment | Validated | `ARCHITECTURE.md` §1 |
| Documentation structure (15 docs) | Validated | `node scripts/check-docs.mjs` |
| Ten approved decisions recorded | Validated | `DECISIONS.md` ADR-001..010 |
| Unresolved decisions identified | Validated | `progress.md` → Open decisions |
| Roadmap | Validated | `ROADMAP.md` |
| Threat model + acceptance criteria | Validated | `THREAT_MODEL.md`, `CLAUDE.md` Definition of Done |
| CLAUDE.md development rules | Validated | `/CLAUDE.md` |
| progress.md | Validated | `/progress.md` |
| Git repository + local commit | Validated | `git log` |
| Remote push | Validated | `15f8fd4` on `origin/main` |

## Phase 1 units

| Unit | Status | Evidence |
|------|--------|----------|
| 1.1 core-api skeleton, CI, Docker | Validated | `go test` / `go test -race` pass; govulncheck clean; container healthy; endpoints verified with curl; CI run 51111979134 green |
| 1.2 PostgreSQL + control-plane migrations | Validated | 15 integration tests (Windows + Linux race); live stack from empty volume; readiness flips with DB state |
| 1.3 Platform-admin authentication + sessions | Validated | 10 identity integration tests (Windows + Linux race); mutation check; live-stack login/logout/revocation; CI run 51129032741 green |
| 1.4a MFA: TOTP, recovery codes, mandatory step-up | Validated | 7 TOTP/crypto unit tests (RFC 4226/6238 vectors) and 9 MFA integration tests (Windows + Linux race); 4 mutants killed; live-stack enrollment/verify/replay/recovery/reset with no secrets in logs |
| 1.4b Passkeys (WebAuthn) | Validated | 4 unit tests, config validation test and 10 passkey integration tests with a software authenticator (Windows + Linux race); 11 mutants killed; live-stack registration/assertion/clone/revocation with an independent stdlib client; govulncheck clean |
| 1.6 Tamper-evident audit log | Validated | 6 audit unit tests and 12 audit integration tests (78 tampering subtests): tampering with every column of every entry, deletion, swapping, forged appends, a rewound head and a self-consistent forgery are all detected; anchors catch truncation and full recomputation. Also 3 identity audit tests (events, fail-closed step-up, audit API) and an authz denial-recording test, on Windows and with `-race` on Linux. 18 of 18 mutants killed after adding tests for the 3 first-round survivors. Live: migration 5, `audit verify` OK, a wrong anchor fails with exit 1, no secrets in entries or logs |
| 1.10 Distributed rate limiting | Validated | 8 unit tests (rules, in-process bucket incl. clock step back and key bound, hashed keys, IPv6 /64 keying, failure policies, middleware 429/503, Retry-After) and 9 Valkey integration tests. They cover: atomicity (exactly 25 of 200 concurrent requests across two instances); server-clock refill capped at the burst; burst of one; hashed keys with expiry; fail closed on outage then recovery, when unresponsive (within the 250 ms timeout), when unreachable at startup then connecting, on a wrong password and out of memory. Config and startup tests too. Full suite passes on Windows and with `-race` on Linux. Mutation testing 20/20 killed after 2 tests were added. Live stack: auth 20×401 then 429 with `Retry-After: 3`; Valkey stopped gives auth 503 while other routes and readiness work; recovery on restart; no secrets in logs. govulncheck clean |
| 1.9 Tenant routing + isolation tests | Validated | 14 router tests (13 integration) against PostgreSQL. They cover: option validation; principal checks; routing to its own database as its runtime role; the isolation harness (19 escape attempts per tenant refused with 42501/0A000); refusal of unknown, provisioning, suspended and other-cluster organizations; identity checked on every new connection; status TTL; LRU, idle and per-tenant connection bounds; one pool under 20 concurrent requests; credential rotation, outage fallback and denial; eviction during acquisition; role parameter in the cluster URL ignored; waiters outliving a cancelled opener and sharing a failed open. Full suite passes on Windows and with `-race` on Linux. Mutation testing 20/20 killed. Live stack: starts with the router, readiness ok. govulncheck clean |
| 1.8 Tenant provisioning | Validated | 4 unit tests (names, validation, SCRAM verifier against the RFC 7677 vector, error redaction) and 12 integration tests against PostgreSQL with a non-superuser provisioner. They cover: isolated tenant (attributes, grants, SCRAM-only storage, runtime role confined); idempotent re-runs; recorded failures (store outage, broken migration) that resume; interrupted runs resumed by the worker; one run under concurrency; no cross-tenant connections; no repointing; tampered leftovers refused; check-and-set credentials; identity verification; suspended organizations left alone; the organizations API. All pass on Windows and with `-race` on Linux. Mutation testing: 20 of 22 mutants killed after adding tests for 6 survivors; the 2 left are redundant defense in depth (names re-check behind the constraint, format check of the self-generated verifier). Live stack: 401/403/202 on create, 409 on duplicate slug, the worker provisioned in about 1 s, tenant login reads its identity, the tenant role is refused on `control_plane`, `postgres` and DDL, the audit entries are present and `audit verify` OK, no secrets in logs. govulncheck clean |
| 1.7 Secret store integration (OpenBao) | Validated | 10 client unit tests against a fake OpenBao (versions, check-and-set, token reuse, renewal, a revoked token replaced once, login rejection, path validation, no redirects, response cap, outage fallback) and 1 integration test against a real OpenBao 2.7.4 (AppRole, policy denials, soft delete, re-login after token expiry). Also `TestPasswordRotation` (pool with a rotated password; outage falls back, denial fails closed), 2 app credential tests and secret-store config validation. All pass on Windows and with `-race` on Linux. 19 of 19 mutants killed after adding tests for 2 survivors. Live stack: core-api environment holds no credential, password rotation without restart (old password refused, readiness `ok`), MFA sign-in and `audit verify` with store credentials, no secrets in logs. govulncheck clean |
| 1.5 Authorization core (default deny) | Validated | 8 authz unit tests (30 table cases, policy validation, 50,000-request randomized invariant check, middleware fail-closed cases) and 1 integration test via the session principal (Windows + Linux race); 11 of 12 mutants killed (the survivor is redundant defense in depth); live `/platform/v1/authz/me` and `/catalog` |

## Phase 2 units

| Unit | Status | Evidence |
|------|--------|----------|
| 2.2b Tenant migration sweep | Validated | `migrate.Latest` gives the newest version of a set. `Provisioner.Upgrade` and the worker sweep bring active tenants on the cluster up to it as the owner role, under the per-organization lock, and check identity afterwards. Outcomes are recorded and audited. A failed upgrade waits 10 minutes before a retry; an interrupted one is pending and retried at once. `RouterOptions.MinMigration` refuses outdated tenants. 7 integration tests against PostgreSQL: upgrade with owner-owned objects and exact runtime grants, router before and after, no-op without audit; partial failure recorded (version reached, sanitized SQLSTATE), routing refused, retry delay, fixed by the sweep; suspended, unprovisioned, unknown, malformed and other-cluster organizations left alone; 8 concurrent upgrades applied and audited once; interruption left pending; identity rewritten by a migration refused; negative `MinMigration` refused. Plus a `Latest` unit test. Mutation testing 17/18 killed after 2 tests were added; the survivor is equivalent (an empty versus NULL error, both shown as ""). Full suite passes on Windows; Linux `-race` and the compose stack passed in CI run 51408258908 |
| 2.5 Tenant audit chain (run before 2.2c) | Validated | Tenant migration 00002 (chain per tenant database, genesis bound to the organization) and control-plane migration 00007 (`tenant_audit_anchors`, append-only). `audit.Chain` generalizes the chain (platform chain unchanged); `VerifyFrom` verifies from an anchor, bounded per pass. `Router.AnchorAudit`, `RunAnchors` (every minute, 50 organizations), `VerifyAudit` and `core-api audit verify -org`. 11 new integration tests against PostgreSQL: append-only and grants as the runtime role, genesis matches the Go definition; anchoring, idempotence across instances, no pools opened, pool reuse; edited, removed, truncated and rewritten chains detected and recorded once; copied chain refused; fork detected; batches wrap around and skip suspended organizations; identity checked on one-off connections; 200 concurrent appends never flagged; backlog anchored over passes, with tampering beyond the bound found later; the `-org` command path with credentials from the secret store. Plus 4 unit tests (genesis binding, actor types per chain, the seq-0 anchor guard, the `-org` configuration check). Mutation testing 19/20 killed; the survivor only changes whether an open pool is reused. Linux `-race` and the compose stack passed in CI run 51415380982, after two fixes to the compose lockout check (a probe for counted failures after the Valkey restart, and its own lockout key) |
| 2.2c Organization accounts, sign-in and sessions | Validated | Tenant migration 00003 (`users`) and control-plane migration 00008 (`org_sessions`). `identity.OrgService`: sign-in naming the organization by slug, `Authenticate` (active organizations only), logout, and the routes `POST /org/v1/auth/login`, `GET /org/v1/auth/session`, `POST /org/v1/auth/logout`. `Router.AcquireForSignIn`. Config `CORE_API_ORG_SESSION_IDLE_TIMEOUT` and `CORE_API_ORG_SESSION_MAX_AGE`. Contract entries (security scheme `orgSession`). New test helper `internal/tenanttest` (control plane plus provisioned tenants). 10 integration tests against PostgreSQL: same email in two organizations, each session bound to its own database and chain; principal fields; token stored hashed; admin and organization tokens refused across realms; failures alike for unknown, invalid, disabled and suspended cases, with the reasons recorded only for known organizations; lockouts per organization and email, per address, and cleared by a success; uncounted failures answer 503; suspension, idle expiry, expiry and logout end sessions; a sign-in that cannot be audited leaves no session; the runtime role cannot create or change accounts; weak hashes rehashed; HTTP body, cookie attributes, 400/401/403/415 and logout. Plus a unit test for the User-Agent clip (also fixes platform-admin sign-in with an invalid UTF-8 User-Agent) and 2 config cases. Mutation testing 20/22 killed after a test was added; the 2 survivors are equivalent (the `expires_at` filter is implied by the idle one under the table's CHECK; the token shape check only saves a query). Full suite passes; govulncheck clean |
| 2.2a Shared failure lockouts | Validated | `ratelimit.Lockout`: fixed-window failure counts in Valkey (atomic `INCR` + `PEXPIRE NX`, hashed keys), failing closed, with an in-process store for local and ci. `identity` uses it for its 3 lockouts, replacing the per-instance `FailureLimiter`. 7 lockout unit tests and 3 Valkey integration tests: shared across instances with 100 concurrent failures counted exactly; fixed window that expires; outage fails closed; out-of-memory refusal reported. 3 identity integration tests: lockout shared by two service instances and cleared by a success on either; sign-in 503 without the store; uncounted failures (password, TOTP, passkey) answer 503, not 401. Mutation testing 24/24 killed after 3 tests were added. Contract: 404 documented for passkey routes when passkeys are not configured. Full suite passes on Windows. Linux `-race` and the live check that a lockout survives a core-api restart passed in CI run 51405389734 (the local WSL VM crashed on builds: host memory exhausted). Local negative control: the pre-change image loses the lockout on restart |
| 2.1 OpenAPI contract for the platform API | Validated | `packages/contracts/openapi/platform.yaml` (OpenAPI 3.1.1, 25 operations). 3 contract tests build the real router through the new `newPlatform`:<br>- route set equals the contract;<br>- each operation sent without a session gets 401 exactly where the contract requires the session, and only documented statuses;<br>- documented permissions are platform catalog actions.<br>Mutation check: 6 of 7 drift mutants killed (renamed path, wrongly public or secured operation, unknown permission, undocumented status, unmounted routes). The survivor, authz routes without session middleware, is equivalent: the enforcer answers 401 without a principal. Redocly `recommended-strict` lint passes and exits 1 on a broken document. Full suite passes |

## Platform capabilities

| Capability | Status |
|-----------|--------|
| core-api service (HTTP skeleton, health, middleware) | Validated (unit 1.1) |
| Local container stack (Docker Engine in WSL2, Compose) | Validated (unit 1.1) |
| CI (docs, vet, race + integration tests, govulncheck, Compose stack test) | Validated for unit 1.1 (run 51111979134); unit 1.2 jobs verified after push |
| Control-plane DB, roles, pool, migrations | Validated (unit 1.2) |
| Authentication (platform admins: Argon2id, sessions, revocation, throttling) | Validated (unit 1.3) |
| MFA: TOTP + recovery codes, mandatory for platform admins | Validated (unit 1.4a) |
| Passkeys (WebAuthn) as second factor for platform admins | Validated (unit 1.4b) |
| Authorization engine (catalog, RBAC/ABAC evaluator, middleware) | Validated (unit 1.5); org-realm roles Phase 2 |
| Secret store (OpenBao: control-plane DB password, MFA key; required in staging/production) | Validated (unit 1.7) |
| Tenant provisioning (database, roles, credentials, migrations, status) | Validated (unit 1.8) |
| Tenant connection routing (per-tenant pools, identity check, status cache, eviction) | Validated (unit 1.9); first consumer: organization sign-in (unit 2.2c) |
| Organization accounts and sessions (password sign-in) | Validated (unit 2.2c); organization MFA unit 2.2d |
| Audit log | Validated (unit 1.6, platform chain; unit 2.5, tenant chains anchored in the control plane). First tenant-chain writer: organization sign-in (unit 2.2c) |
| Rate limiting (shared token buckets, fail-closed classes) | Validated (unit 1.10); thresholds provisional |
| Shared failure lockouts (platform-admin sign-in and second factors) | Validated (unit 2.2a) |
| Administration workspaces | Not started |
| AI runtime | Not started |
| Communication gateway | Not started |
| Workflow Studio | Not started |
| Healthcare module | Not started |
| Frontend workspaces | Not started |
| Billing | Not started |
| Observability | Not started |

## Known limitations

- Only the core-api HTTP skeleton and control-plane database layer exist; everything else beyond ADR-001..010, 017, 018 is Proposed.
- `go test -race` needs cgo, unavailable on the Windows host; it runs in CI and in the Linux container instead.
- WSL VM is capped at 4 GB RAM + 2 GB swap (`.wslconfig`); heavy parallel builds may need more.
- Repository is inside a OneDrive-synced folder (ADR-016).
