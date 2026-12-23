# API

Status: **Proposed** conventions. No endpoints exist yet.

## Contract-first

- OpenAPI 3.1 documents live in `packages/contracts/openapi/` (created in Phase 1).
- Go server types and the TypeScript client (`packages/api-client`) are generated from or validated against the contract. Generator choice is Pending (candidates: `oapi-codegen` for Go, `openapi-typescript` for TS).
- CI fails when implementation and contract drift.

## Conventions

| Topic | Rule |
|-------|------|
| Base path | `/v1/...` for organization APIs; `/platform/v1/...` for platform-admin APIs, served only to the platform realm |
| Auth | Session cookie (HttpOnly, Secure, SameSite) for browsers; bearer scoped tokens for API clients; mTLS or signed short-lived tokens for internal services |
| Tenant | Derived from principal. Org-scoped routes `/v1/orgs/{orgId}/...` validate `orgId` against principal memberships |
| Idempotency | `Idempotency-Key` header required on state-changing POSTs; stored per tenant with response replay |
| Errors | RFC 9457 `application/problem+json`; no stack traces or internal ids leaked |
| Pagination | Cursor-based |
| Limits | Request body size caps, timeouts, rate-limit headers (`RateLimit-*`) |
| Versioning | Additive changes within `v1`; breaking changes require new version |

## Health endpoints (Phase 1 unit 1.1)

- `GET /healthz` — liveness, no dependency checks.
- `GET /readyz` — readiness, checks required dependencies once they exist.

## Endpoint registry

| Endpoint | Status | Notes |
|----------|--------|-------|
| `GET /healthz` | Validated (unit 1.1) | `200 {"status":"ok"}`; no dependency checks |
| `POST /platform/v1/auth/login` | Validated (units 1.3, 1.4a) | Body `{"email","password"}` (unknown fields, trailing data → `400`). `200` returns `{"admin":{"id","email","mfa_enrolled"},"session":{"id","aal","mfa_required","expires_at"}}` and sets cookie `__Host-hosty_admin_session` (`Secure; HttpOnly; SameSite=Strict; Path=/`, no `Domain`, `Max-Age` = absolute lifetime). The session is password-only (`aal` 1, at most 10 minutes) and only completes MFA: enroll if `mfa_enrolled` is false, otherwise verify. Wrong password, unknown account and disabled account all return the same `401`. `429` with `Retry-After` when throttled |
| `GET /platform/v1/auth/session` | Validated (units 1.3, 1.4a) | Current admin and session (any `aal`); slides the idle expiry. `401` (and cookie cleared) when missing, revoked or expired |
| `POST /platform/v1/auth/logout` | Validated (unit 1.3) | Revokes the current session (any `aal`); `204`, cookie cleared |
| `POST /platform/v1/auth/logout-all` | Validated (units 1.3, 1.4a) | Requires `aal` 2. Revokes every session of the current admin; `204` |
| `POST /platform/v1/auth/mfa/totp/enrollment` | Validated (unit 1.4a) | Only while no authenticator is confirmed. `200 {"secret","otpauth_uri"}` (base32 secret, SHA-1, 6 digits, 30 s); a repeat call replaces the pending secret. `409` when an authenticator is already confirmed (replace it with `core-api admin reset-mfa`) |
| `POST /platform/v1/auth/mfa/totp/enrollment/confirm` | Validated (unit 1.4a) | Body `{"code"}`. Confirms the pending secret and replaces the session with a new `aal` 2 session (new cookie; the old token stops working). `200` adds `"recovery_codes"` (10 codes, shown once). `409` without a pending enrollment |
| `POST /platform/v1/auth/mfa/totp/verify` | Validated (unit 1.4a) | Body `{"code"}`. Steps the session up to `aal` 2 (new cookie). Each time step is accepted once. `403` when locked after 10 consecutive failures |
| `POST /platform/v1/auth/mfa/recovery-codes/verify` | Validated (unit 1.4a) | Body `{"code"}` (case, spaces and hyphens ignored). Consumes the code, unlocks TOTP and steps up to `aal` 2; `200` adds `"recovery_codes_remaining"` |
| `POST /platform/v1/auth/mfa/recovery-codes` | Validated (unit 1.4a) | Requires `aal` 2 and body `{"code"}` with a current TOTP code. Revokes unused codes and returns 10 new ones: `200 {"recovery_codes"}` |
| `GET /readyz` | Validated (units 1.1, 1.2) | Checks: `control_plane_db` (pool ping). `200` when all checks pass; `503 {"status":"fail","checks":{name:"fail"}}` on failure or `{"status":"draining"}` during shutdown. Check errors are logged, never returned |

Platform auth routes (unit 1.3) also send `Cache-Control: no-store`, and every non-GET request must be `Content-Type: application/json` (`415` otherwise) and must not carry `Sec-Fetch-Site: cross-site` or `same-site` (`403`). JSON content types force a CORS preflight, which core-api never approves, so cross-origin scripts cannot call these routes; `SameSite=Strict` stops cross-site form posts.

MFA routes (unit 1.4a) return `401 invalid verification code` for a wrong, malformed or replayed code. The session stays valid and the cookie is kept. `429` with `Retry-After` after 5 failures within 15 minutes per admin. A privileged route reached with an `aal` 1 session returns `403 multi-factor authentication required`; other modules protect their routes with `identity.Service.RequireMFA`.

Behaviour common to all routes (validated in unit 1.1): server-generated `X-Request-Id` (client value ignored); security headers (`nosniff`, `X-Frame-Options: DENY`, `no-referrer`, `no-store`, restrictive CSP); body cap `CORE_API_MAX_BODY_BYTES` → `413`; unknown route `404` and wrong method `405` as `application/problem+json` with `request_id`; panics → `500` problem without internal detail.
