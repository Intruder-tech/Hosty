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

| Endpoint | Status |
|----------|--------|
| (none) | — |
