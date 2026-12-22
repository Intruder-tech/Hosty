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
| `POST /platform/v1/auth/login` | Validated (unit 1.3) | Body `{"email","password"}` (unknown fields, trailing data → `400`). `200` returns `{"admin":{"id","email"},"session":{"id","aal","expires_at"}}` and sets cookie `__Host-hosty_admin_session` (`Secure; HttpOnly; SameSite=Strict; Path=/`, no `Domain`, `Max-Age` = absolute lifetime). Wrong password, unknown account and disabled account all return the same `401`. `429` with `Retry-After` when throttled |
| `GET /platform/v1/auth/session` | Validated (unit 1.3) | Current admin and session; slides the idle expiry. `401` (and cookie cleared) when missing, revoked or expired |
| `POST /platform/v1/auth/logout` | Validated (unit 1.3) | Revokes the current session; `204`, cookie cleared |
| `POST /platform/v1/auth/logout-all` | Validated (unit 1.3) | Revokes every session of the current admin; `204` |
| `GET /readyz` | Validated (units 1.1, 1.2) | Checks: `control_plane_db` (pool ping). `200` when all checks pass; `503 {"status":"fail","checks":{name:"fail"}}` on failure or `{"status":"draining"}` during shutdown. Check errors are logged, never returned |

Platform auth routes (unit 1.3) also send `Cache-Control: no-store`, and every non-GET request must be `Content-Type: application/json` (`415` otherwise) and must not carry `Sec-Fetch-Site: cross-site` or `same-site` (`403`). JSON content types force a CORS preflight, which core-api never approves, so cross-origin scripts cannot call these routes; `SameSite=Strict` stops cross-site form posts.

Behaviour common to all routes (validated in unit 1.1): server-generated `X-Request-Id` (client value ignored); security headers (`nosniff`, `X-Frame-Options: DENY`, `no-referrer`, `no-store`, restrictive CSP); body cap `CORE_API_MAX_BODY_BYTES` → `413`; unknown route `404` and wrong method `405` as `application/problem+json` with `request_id`; panics → `500` problem without internal detail.
