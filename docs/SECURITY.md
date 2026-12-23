# Security

Status: **Approved requirements** — nothing implemented. Threat analysis in `THREAT_MODEL.md`.

## Principles

1. Default deny. Every request is unauthorized until a policy decision allows it.
2. Backend authorization only. Frontend visibility never substitutes for a server check.
3. Tenant context comes from the authenticated principal and is re-validated on every request.
4. Platform governance is centralized: organization admins assign roles inside platform policy, never change enforcement.
5. Least privilege for humans, AI employees and services; short-lived credentials.
6. Untrusted input includes model output, retrieved documents, inbound messages and webhook bodies.
7. Fail closed for security-critical and financially sensitive operations.

## Identity classes

Platform administrator · Organization owner · Organization administrator · Branch administrator · Department manager · Human employee · AI employee · Customer · Internal service identity.

Platform administrator identities live in a separate realm (separate login surface, separate session cookie scope, mandatory phishing-resistant MFA). Proposed: platform admin app served on a separate origin.

## Platform-admin authentication (validated, unit 1.3)

Built in-house on vetted libraries (ADR-019).

- **Passwords:** Argon2id (`golang.org/x/crypto/argon2`, RFC 9106) with m=64 MiB, t=3, p=2, 16-byte salt, PHC string format. Stored parameters outside safe bounds are rejected, so a corrupted row cannot force unbounded memory use. At most 4 hashes run at once (bounded memory under a login flood). A hash with outdated parameters is upgraded at the next successful login.
- **Password policy:** 15–256 characters (the NIST SP 800-63B minimum for single-factor use, kept even though MFA is now mandatory). No composition rules.
- **Account enumeration:** unknown, disabled and wrong-password logins return the same `401` and do the same Argon2id work (a dummy hash is verified for unknown accounts).
- **Throttling (in-process, until unit 1.10):** 5 failures per email and 20 per client IP within 15 minutes, then `429`. When the key table is full (10,000 keys) new keys are blocked, so the limiter fails closed. The client IP is the TCP peer; forwarded headers are ignored until a trusted-proxy setting exists.
- **Sessions:** 256-bit random token. Only its SHA-256 is stored. Idle timeout 30 minutes, which each request extends; absolute lifetime 12 hours (`CORE_API_ADMIN_SESSION_IDLE_TIMEOUT`, `CORE_API_ADMIN_SESSION_MAX_AGE`). Expiry uses database time. Every login creates a new token, so a planted session id cannot be reused (fixation). Each session records its assurance level (`aal` 1 = password, 2 = MFA). A password-only session lasts at most 10 minutes and can only enroll or verify a second factor (unit 1.4a).
- **Revocation:** logout, logout-all, password change and disabling an account revoke sessions immediately; sessions of disabled accounts are rejected even if not revoked.
- **Least privilege:** the runtime role can read admins and create, extend and revoke sessions. It cannot create, enable, rename or delete admins, delete sessions, or change a session's owner or absolute expiry (tested). Accounts are managed with `core-api admin` as the schema owner; passwords come from stdin, never from flags.
- **Logging:** logs record admin and session ids and a failure reason, never the email, password or token (checked on the live stack).

## Platform-admin MFA (validated, unit 1.4a)

MFA is mandatory: every privileged route requires an `aal` 2 session (`RequireMFA`). Only login, session, logout and the MFA routes accept `aal` 1.

- **TOTP:** RFC 6238 with HMAC-SHA-1, 6 digits and 30-second steps (the settings every authenticator app supports), with ±1 step of clock skew. Implemented on the Go standard library (`crypto/hmac`) and checked against the RFC 4226 and RFC 6238 test vectors; no third-party library needed (ADR-019). Secrets are 160 bits. All steps in the window are compared in constant time.
- **Replay:** the highest accepted time step is stored, and a code for that step or an earlier one is rejected, also across sessions. A database trigger stops the marker from moving backwards.
- **Brute force:** 5 failures per admin within 15 minutes give `429` (in-process until unit 1.10). Independently, TOTP locks after 10 consecutive failures; NIST SP 800-63B allows at most 100. The count is stored in the database and reserved before each check, so restarts and parallel requests cannot exceed it. A recovery code or an operator reset unlocks it.
- **Step-up:** a successful second factor replaces the session with a new `aal` 2 token and revokes the old one in the same transaction, so a token captured before MFA is useless afterwards. `last_login_at` records completed (MFA) sign-ins only.
- **Secrets at rest:** TOTP secrets are sealed with AES-256-GCM. The key is derived with HKDF-SHA-256 from `CORE_API_MFA_ENCRYPTION_KEY`, a 32-byte key that core-api requires to start. The admin id is authenticated data, so a sealed secret cannot be moved to another admin. The master key moves to the secret store in unit 1.7. Changing it invalidates all enrolled factors (recover with `admin reset-mfa`).
- **Recovery codes:** 10 codes of 80 bits each, shown once. Only HMAC-SHA-256 hashes are stored, keyed by a second HKDF subkey and bound to the admin, so a database copy alone cannot be used to test guesses. Each code works once (a trigger forbids restoring a used or revoked code). Regenerating codes requires an `aal` 2 session plus a current TOTP code.
- **Enrollment:** possible only while no authenticator is confirmed. A confirmed secret cannot be replaced through the API or by the runtime role (trigger). A lost authenticator is handled by `core-api admin reset-mfa` (schema owner), which deletes the factors and revokes all sessions.
- **Least privilege:** the runtime role cannot delete factors, replace a confirmed secret, rewind the replay marker, rewrite or restore recovery codes, or raise a session's `aal` (tested).
- **Known gap (trust on first use):** whoever holds the password before the admin enrolls can enroll their own authenticator. Mitigation: create an admin only when they are ready to enroll immediately, and check enrollment with `GET /session` (`mfa_enrolled`). The audit log (unit 1.6) will make such an enrollment visible.
- **Passkeys (unit 1.4b):** WebAuthn via `github.com/go-webauthn/webauthn` (ADR-019) as a phishing-resistant alternative second factor; the password is still required. The relying party is `CORE_API_WEBAUTHN_RP_ID` with the exact origins in `CORE_API_WEBAUTHN_ORIGINS`. Config validation requires https origins on the RP ID's domain (http only for `localhost` in `local`/`ci`), and passkeys stay off when unset. Every ceremony requires user verification (PIN or biometric) and asks for no attestation. Registration needs an `aal` 2 session plus a current TOTP code, so a stolen session alone cannot add a persistent factor. TOTP therefore stays the base factor, and the trust-on-first-use gap above is unchanged. Challenges live server-side, bound to the session, for 5 minutes and are consumed by the first answer. The credential id, public key and backup-eligibility flag are immutable columns; the rewritable record (signature counter, flags) never overrides them, so the runtime role cannot swap in its own key (tested). A signature counter that does not advance is treated as a possible clone: the assertion is refused and logged as a warning. At most 10 active passkeys per admin; revocation is soft and permanent (trigger). `admin reset-mfa` also deletes passkeys. Failure reasons are logged (truncated) for diagnosis; clients get only `passkey verification failed`.

## Authorization (validated, unit 1.5)

`internal/authz` is the single decision point (ADR-014, still Proposed: an in-process implementation behind a Go `Authorizer` interface, so OPA can replace it later).

- **Model:** a permission catalog of actions named `<realm>.<resource>.<verb>`, each with a minimum authenticator assurance level, and roles that grant catalog actions. A grant can carry attribute conditions (ABAC), such as "resource `assignee_id` equals principal `id`". There are no wildcards and no explicit denies: every permission is an explicit grant. Policy is code (`authz.DefaultPolicy`), so changing it is a reviewed change, and it is validated at startup. Unknown actions, cross-realm grants, duplicates and malformed names make the server refuse to start (ADR-007).
- **Decision order (default deny):** known action, then a valid principal, then a realm match (platform identities never act in the org realm and vice versa), then tenant match in the org realm (the resource's org must equal the principal's), then the minimum AAL, then a granting role whose conditions all hold. A missing or empty attribute fails a condition. Tested with a table of 30 cases, a randomized check of 50,000 requests against these invariants, and mutation testing.
- **Inputs:** the principal is built only from server-side identity state (`identity.PlatformPrincipal` maps the session). The resource's org and attributes come from stored data loaded by the route, never from the request.
- **Enforcement:** `Enforcer.Require(action, loadResource)` middleware: `401` without a principal, `404` for a missing resource, `403 forbidden` on deny (reason logged with principal, org and resource ids), `503` if the resource lookup or the decision fails. An authorizer error always denies.
- **Current policy:** every platform admin holds `platform_admin`, which grants all four platform actions; all of them require `aal` 2. Org-realm actions and roles arrive with org identities in Phase 2; finer platform roles arrive with platform administration.

## Required controls (implementation phase)

| Control | Phase |
|---------|-------|
| Password hashing (Argon2id), session lifecycle, revocation | 1 (done, unit 1.3) |
| Mandatory MFA for privileged identities (TOTP first, passkeys/WebAuthn) | 1 (done: TOTP unit 1.4a, passkeys unit 1.4b) |
| RBAC + ABAC, resource-level checks, default deny | 1 (core done, unit 1.5; org roles in Phase 2) |
| Scoped API tokens, short-lived service credentials | 1 |
| Tenant-scoped DB credentials via secret store | 1 |
| Tamper-evident audit trail (ADR-015) | 1 |
| Distributed rate limiting (see below) | 1 |
| Privileged action re-verification (step-up auth) | 2 |
| AI action pipeline (`AI_ENGINE.md`) | 3 |
| Signed webhook verification, replay protection | 4 |
| Module signing and sandboxing | Later (post-MVP) |
| Independent security review, pentest | 9 |

## Rate limiting (Approved requirement, thresholds Pending)

Dimensions: global, IP/network risk, auth attempts, organization, user, API credential, endpoint, AI employee, model consumption, tool invocations, workflow executions, concurrent jobs, channels, storage/compute, financial expenditure.

Mechanism: atomic counters / token buckets in Valkey (Lua scripts for atomicity). Per-endpoint failure mode documented: auth, payments, AI spend, outbound messages **fail closed** when the limiter backend is unavailable; read-only low-risk endpoints may degrade to a local in-process limiter. Backpressure, bounded retries with jitter, circuit breakers, timeouts and concurrency caps on every outbound dependency.

Production thresholds will be set from load tests and provider limits; none are invented here.

## Secrets

- No secrets in git, ever. `.env` files are git-ignored; only `.env.example` with placeholder names is committed.
- Production secrets live in OpenBao (or an approved equivalent). Tenant DB credentials are per-tenant and rotatable.
- Logs must never contain secrets, tokens, patient data or full prompt contents.

## Platform admin access to tenant data

Purpose-limited, time-boxed, explicitly approved, fully audited "break-glass" access. No standing access.

## Compliance (Pending validation — legal review required before real patient data)

To validate with qualified counsel: Digital Personal Data Protection Act 2023 and its Rules; CERT-In directions (incident reporting, log retention); Telemedicine Practice Guidelines; applicable state Clinical Establishments rules; ABDM requirements if integrating ABHA; TRAI DLT rules for commercial SMS; Meta WhatsApp Business policies. This list is a starting point, not legal advice.
