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
- **Password policy:** 15–256 characters (NIST SP 800-63B minimum for single-factor use; MFA arrives in unit 1.4). No composition rules.
- **Account enumeration:** unknown, disabled and wrong-password logins return the same `401` and do the same Argon2id work (a dummy hash is verified for unknown accounts).
- **Throttling (in-process, until unit 1.10):** 5 failures per email and 20 per client IP within 15 minutes, then `429`. When the key table is full (10,000 keys) new keys are blocked, so the limiter fails closed. The client IP is the TCP peer; forwarded headers are ignored until a trusted-proxy setting exists.
- **Sessions:** 256-bit random token. Only its SHA-256 is stored. Idle timeout 30 minutes, which each request extends; absolute lifetime 12 hours (`CORE_API_ADMIN_SESSION_IDLE_TIMEOUT`, `CORE_API_ADMIN_SESSION_MAX_AGE`). Expiry uses database time. Every login creates a new token, so a planted session id cannot be reused (fixation). Each session records its assurance level (`aal` 1 = password, 2 = MFA).
- **Revocation:** logout, logout-all, password change and disabling an account revoke sessions immediately; sessions of disabled accounts are rejected even if not revoked.
- **Least privilege:** the runtime role can read admins and create, extend and revoke sessions. It cannot create, enable, rename or delete admins, delete sessions, or change a session's owner or absolute expiry (tested). Accounts are managed with `core-api admin` as the schema owner; passwords come from stdin, never from flags.
- **Logging:** logs record admin and session ids and a failure reason, never the email, password or token (checked on the live stack).

## Required controls (implementation phase)

| Control | Phase |
|---------|-------|
| Password hashing (Argon2id), session lifecycle, revocation | 1 (done, unit 1.3) |
| Mandatory MFA for privileged identities (TOTP first, passkeys/WebAuthn) | 1 |
| RBAC + ABAC, resource-level checks, default deny | 1 |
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
