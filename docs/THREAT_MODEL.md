# Threat Model

Status: **Initial** (Phase 0). Method: trust boundaries + STRIDE. Revisit at the start of every phase and when a boundary is added. Mitigations are **planned** unless marked Validated.

## Assets (highest value first)

1. Patient and customer personal/health data (tenant DBs).
2. Tenant DB credentials and platform secrets.
3. Platform-admin identities and sessions.
4. Financial ledger and payment flows.
5. AI employee permissions and tool access.
6. Audit trail integrity.
7. Provider accounts (WhatsApp, SMS, model providers) — cost and reputation exposure.

## Trust boundaries

| # | Boundary | Main threats | Planned mitigations |
|---|----------|--------------|---------------------|
| B1 | Internet → edge/core-api | Credential stuffing, DoS, injection, session theft | Rate limits on auth (shared through Valkey, fail closed, unit 1.10), Argon2id, MFA, secure cookies, input validation, body size caps, timeouts |
| B2 | Org user → org resources | IDOR, cross-tenant access, privilege escalation | Tenant derived from principal, resource-level authz, default deny, tenant-isolation tests per endpoint |
| B3 | Org identity → platform-admin functions | Direct API calls to platform routes, modified frontend | Separate realm, separate routes and origin, server-side realm check, MFA, audit |
| B4 | core-api → tenant DBs | Wrong-tenant routing, shared credentials, SQL injection | Per-tenant DB roles, routing from control plane, parameterized queries only, pool keyed by tenant. Validated in units 1.8 and 1.9: names derived from the organization id under a database constraint; identity checked on every connection; isolation harness |
| B5 | core-api → workers | Workers acting beyond task scope | Short-lived scoped task credentials, workers have no standing DB access to other tenants |
| B6 | AI runtime → model providers | Data leaving approved region, provider fallback leak | Region/sensitivity-aware routing, fallback restricted to approved providers, redaction |
| B7 | Model output → tools | Prompt injection, indirect instructions, unauthorized actions | Action pipeline (`AI_ENGINE.md`), schema validation, authorization independent of model, human approval for high risk |
| B8 | Provider webhooks → comms | Forged/replayed events, flooding | Signature verification, timestamp window, dedup store, per-provider limits |
| B9 | Payment webhooks → billing | Forged payment confirmation, double credit | Signature verification, idempotency, reconciliation |
| B10 | Modules → core | Malicious or buggy module reading other data | MVP: internal modules only; later signing, sandboxing, permission declarations |
| B11 | n8n → platform APIs | Over-privileged automation | Restricted scoped tokens, rate limits, no DB access |
| B12 | Platform admin → tenant data | Insider misuse | Break-glass with purpose, approval, time limit, audit |
| B13 | Services → logs/observability | Sensitive data in logs, logs exported abroad | Log redaction rules, residency check of observability backend |
| B14 | Developer machine / CI → repo | Secret leakage, supply-chain compromise | Git-ignored env files, secret scanning, pinned dependencies, `govulncheck`/audit, minimal CI permissions |

## STRIDE summary

| Category | Top risk | Primary control |
|----------|----------|-----------------|
| Spoofing | Forged tenant id / webhook | Server-side tenant derivation; signed webhooks |
| Tampering | Audit or ledger modification | Hash-chained audit, append-only ledger |
| Repudiation | Disputed AI or admin action | Audit with principal, AI employee id, approval id, idempotency key |
| Information disclosure | Cross-tenant leakage (DB, cache, vector, logs) | Per-tenant DB, tenant-prefixed keys, scoped retrieval, log redaction |
| Denial of service | AI cost exhaustion, message floods | Multi-dimensional limits, budgets, circuit breakers |
| Elevation of privilege | Org admin → platform; AI employee self-escalation | Separate realm; permissions immutable by AI; default deny |
| Spoofing (platform admin) | Stolen admin password | Mandatory TOTP (unit 1.4a): password-only sessions reach only MFA routes; lockout after 10 failures; replay rejected. Passkeys (unit 1.4b) add a phishing-resistant option bound to the configured origins. Residual: trust on first use before enrollment (see `SECURITY.md`) |
| Spoofing (organization account) | Stolen password; a session or factor of one organization used in another | Mandatory TOTP (unit 2.2d) with the platform-admin rules; password-only sessions reach only MFA routes. The organization comes from the session; sessions end when the organization is suspended; factors are sealed and hashed with the organization id (units 2.2c, 2.2d, tested) |
| Elevation of privilege (organization roles) | A scoped role (branch, department, employee, customer) reading beyond its scope; a role taken from the request | Role and scope come only from the membership row in the session's organization database; every row is authorized with the evaluator; default deny for no membership or unknown roles; table-driven policy test over every role, action and scope (unit 2.3, tested) |
| Spoofing / elevation (invitations) | Guessed, reused, expired or re-addressed invitation tokens; the runtime role creating accounts; a platform admin keeping a way into an organization | 256-bit tokens stored as SHA-256, single use, 72-hour expiry, per-address lockout; accounts only through `accept_invitation` (runtime role cannot insert accounts or memberships); owner invitations by the platform only while the organization has no owner, recorded in both chains (unit 2.4a, tested); members invite only within their scope and below their own role, refusals recorded (unit 2.4b, tested); members administer accounts only within their scope and below their own role, never their own, and the organization always keeps an active owner (unit 2.6a, tested); privileged organization actions need a second factor from the last 15 minutes, so a stolen idle session cannot invite or administer members (unit 2.7a, tested); a compromised or abusive organization can be suspended at once: sessions revoked, sign-in and routing stopped, audited (unit 2.8, tested) |

## Healthcare-specific risks

- AI giving clinical advice → hard policy + escalation + evaluation tests.
- Double booking → DB exclusion constraints.
- Wrong-patient disclosure over messaging → identity verification before disclosure; minimal content in notifications.

## Acceptance criteria for security work

Each unit touching a boundary above must include tests proving: unauthorized → denied, cross-tenant → denied, malformed input → rejected without side effects, and limiter/backend failure → fails closed where required.
