# API

Status: conventions **Proposed**; the endpoints in the registry below are implemented, and the platform API contract is validated (unit 2.1).

## Contract-first

- OpenAPI 3.1 documents live in `packages/contracts/openapi/`. `platform.yaml` (unit 2.1) documents every route core-api serves: health probes, platform-admin auth and MFA, authorization, audit and organizations.
- CI fails when implementation and contract drift (unit 2.1). Two checks run:
  - `internal/app` contract tests build the real router. They fail when a mounted route is undocumented or a documented route is not mounted. They send every operation without a session and require 401 exactly where the contract requires the session. Every answer must be a documented status. Every `x-required-permission` must be a platform action in the permission catalog.
  - Redocly CLI (pinned 2.98.0, `recommended-strict`, config `packages/contracts/redocly.yaml`) lints the document in the `docs` job. The only ignored findings are the health probes' lack of a 4xx response.
- Response bodies are documented but not yet checked against the handlers' JSON; that check comes with the generated client (unit 2.10).
- The TypeScript client (`packages/api-client`) will be generated from the contract (unit 2.10). Generator choice is Pending (candidates: `oapi-codegen` for Go, `openapi-typescript` for TS).
- A route added without its contract entry fails the build: update `platform.yaml` in the same change.

## Conventions

| Topic | Rule |
|-------|------|
| Base path | `/v1/...` for organization APIs; `/platform/v1/...` for platform-admin APIs, served only to the platform realm |
| Auth | Session cookie (HttpOnly, Secure, SameSite) for browsers; bearer scoped tokens for API clients; mTLS or signed short-lived tokens for internal services |
| Tenant | Derived from principal. Org-scoped routes `/v1/orgs/{orgId}/...` validate `orgId` against principal memberships |
| Idempotency | `Idempotency-Key` header required on state-changing POSTs; stored per tenant with response replay |
| Errors | RFC 9457 `application/problem+json`; no stack traces or internal ids leaked |
| Pagination | Cursor-based |
| Limits | Request body size caps, timeouts. Rate limits (unit 1.10): `429` with `Retry-After` (seconds) when over a limit; `503` with `Retry-After: 1` when a fail-closed limit (authentication, organization creation) cannot be checked. `RateLimit-*` headers are planned |
| Versioning | Additive changes within `v1`; breaking changes require new version |

## Health endpoints (Phase 1 unit 1.1)

- `GET /healthz` — liveness, no dependency checks.
- `GET /readyz` — readiness, checks required dependencies once they exist.

## Endpoint registry

| Endpoint | Status | Notes |
|----------|--------|-------|
| `GET /healthz` | Validated (unit 1.1) | `200 {"status":"ok"}`; no dependency checks |
| `POST /platform/v1/auth/login` | Validated (units 1.3, 1.4a) | Body `{"email","password"}` (unknown fields, trailing data → `400`). `200` returns `{"admin":{"id","email","mfa_enrolled","passkey_enrolled"},"session":{"id","aal","mfa_required","expires_at"}}` and sets cookie `__Host-hosty_admin_session` (`Secure; HttpOnly; SameSite=Strict; Path=/`, no `Domain`, `Max-Age` = absolute lifetime). The session is password-only (`aal` 1, at most 10 minutes) and only completes MFA: enroll if `mfa_enrolled` is false, otherwise verify (TOTP, or a passkey when `passkey_enrolled`). Wrong password, unknown account and disabled account all return the same `401`. `429` with `Retry-After` when throttled; `503` with `Retry-After: 1` when the shared lockout store cannot check or count the attempt (unit 2.2a) |
| `GET /platform/v1/auth/session` | Validated (units 1.3, 1.4a) | Current admin and session (any `aal`); slides the idle expiry. `401` (and cookie cleared) when missing, revoked or expired |
| `POST /platform/v1/auth/logout` | Validated (unit 1.3) | Revokes the current session (any `aal`); `204`, cookie cleared |
| `POST /platform/v1/auth/logout-all` | Validated (units 1.3, 1.4a) | Requires `aal` 2. Revokes every session of the current admin; `204` |
| `POST /platform/v1/auth/mfa/totp/enrollment` | Validated (unit 1.4a) | Only while no authenticator is confirmed. `200 {"secret","otpauth_uri"}` (base32 secret, SHA-1, 6 digits, 30 s); a repeat call replaces the pending secret. `409` when an authenticator is already confirmed (replace it with `core-api admin reset-mfa`) |
| `POST /platform/v1/auth/mfa/totp/enrollment/confirm` | Validated (unit 1.4a) | Body `{"code"}`. Confirms the pending secret and replaces the session with a new `aal` 2 session (new cookie; the old token stops working). `200` adds `"recovery_codes"` (10 codes, shown once). `409` without a pending enrollment |
| `POST /platform/v1/auth/mfa/totp/verify` | Validated (unit 1.4a) | Body `{"code"}`. Steps the session up to `aal` 2 (new cookie). Each time step is accepted once. `403` when locked after 10 consecutive failures |
| `POST /platform/v1/auth/mfa/recovery-codes/verify` | Validated (unit 1.4a) | Body `{"code"}` (case, spaces and hyphens ignored). Consumes the code, unlocks TOTP and steps up to `aal` 2; `200` adds `"recovery_codes_remaining"` |
| `POST /platform/v1/auth/mfa/recovery-codes` | Validated (unit 1.4a) | Requires `aal` 2 and body `{"code"}` with a current TOTP code. Revokes unused codes and returns 10 new ones: `200 {"recovery_codes"}` |
| `POST /platform/v1/auth/mfa/passkeys/registration` | Validated (unit 1.4b) | Requires `aal` 2 and body `{"code","name"}`: a current TOTP code and a name (1–64 printable characters). `200` returns WebAuthn `PublicKeyCredentialCreationOptions` as `{"publicKey":{…}}` (user verification required, attestation `none`, existing passkeys excluded) for `navigator.credentials.create`. `409` at 10 active passkeys |
| `POST /platform/v1/auth/mfa/passkeys/registration/finish` | Validated (unit 1.4b) | Requires `aal` 2; body is the `PublicKeyCredential` JSON (≤ 64 KiB). `201 {"id","name","created_at","last_used_at"}`. `409` without a live ceremony (5 minutes, single use); `401 passkey verification failed` for an invalid response or an already registered credential |
| `POST /platform/v1/auth/mfa/passkeys/assertion` | Validated (unit 1.4b) | Any `aal`. `200` returns `PublicKeyCredentialRequestOptions` as `{"publicKey":{…}}` listing the admin's passkeys (user verification required) for `navigator.credentials.get`. `409` when the admin has no passkey |
| `POST /platform/v1/auth/mfa/passkeys/assertion/finish` | Validated (unit 1.4b) | Body is the `PublicKeyCredential` JSON. Verifies origin, RP ID, challenge, user verification, signature and signature counter, then steps up to `aal` 2 like TOTP verify (new cookie). `401 passkey verification failed` otherwise, including a counter that did not advance (possible clone) |
| `GET /platform/v1/auth/mfa/passkeys` | Validated (unit 1.4b) | Requires `aal` 2. `200 {"passkeys":[{"id","name","created_at","last_used_at"}]}`; never returns key material or credential ids |
| `POST /platform/v1/auth/mfa/passkeys/{id}/revoke` | Validated (unit 1.4b) | Requires `aal` 2. `204`; `404` for an unknown, foreign or already revoked passkey |
| `GET /platform/v1/authz/me` | Validated (unit 1.5) | Requires `aal` 2. `200 {"realm","kind","roles","actions"}`: the caller's roles and the catalog actions they hold unconditionally. For UI hints only; every route still checks on the server |
| `GET /platform/v1/authz/catalog` | Validated (unit 1.5) | Requires `aal` 2 and `platform.authz_catalog.read`. `200 {"actions":[{"name","min_aal","description"}]}` |
| `GET /platform/v1/audit/entries` | Validated (unit 1.6) | Requires `aal` 2 and `platform.audit_log.read`. Query `after` (sequence number, default 0) and `limit` (1–200, default 50); other values `400`. `200 {"entries":[{"seq","occurred_at","actor_type","actor_id","action","outcome","target_type","target_id","request_id","ip","details","prev_hash","hash"}],"next"}` in ascending `seq`; `next` (the `after` for the next page) is omitted on the last page. Hashes are hex |
| `GET /platform/v1/organizations` | Validated (unit 1.8) | Requires `aal` 2 and `platform.organizations.read`. Query `after` (organization id) and `limit` (1–200, default 50); other values `400`. `200 {"organizations":[…],"next"}` in creation order; `next` is omitted on the last page. Each organization: `{"id","slug","display_name","status","created_at","updated_at","provisioning":{"cluster","migration_version","migration_status","attempts","last_error","provisioned_at"}}`. Never returns credentials, role names or secret paths |
| `POST /platform/v1/organizations` | Validated (unit 1.8) | Requires `aal` 2 and `platform.organizations.create`. Body `{"slug","display_name"}` (≤ 4 KiB; unknown fields or trailing data `400`). `slug`: 3–63 lowercase letters, digits and inner hyphens; `display_name`: 1–200 characters, no control characters. `202` with the organization in status `provisioning` and `Location`; a background worker provisions it (poll `GET …/{id}` until `active` or `failed`). `409` for a used slug; `503` when no tenant cluster is configured |
| `GET /platform/v1/organizations/{id}` | Validated (unit 1.8) | Requires `aal` 2 and `platform.organizations.read`. `200` the organization; `404` for an unknown or malformed id. On failure `provisioning.last_error` names the step and the PostgreSQL message/SQLSTATE (never secret values) |
| `POST /platform/v1/organizations/{id}/provision` | Validated (unit 1.8) | Requires `aal` 2 and `platform.organizations.create`. Retries a `failed` organization: `202` (status `provisioning`, audited). `200` unchanged if already `active`, `202` if still `provisioning`; `409` for other states (for example `suspended`); `404` unknown; `503` without a tenant cluster |
| `POST /platform/v1/organizations/{id}/suspend` | Validated (unit 2.8) | Requires `aal` 2, `platform.organizations.suspend` and a second factor from the last 15 minutes. Optional body `{"reason"}` (≤ 500 characters, no control characters). `200` with the organization (`suspended`); members' sessions revoked, sign-in refused, routing stopped; audited. `400` bad body; `404` unknown; `409` when not `active` |
| `POST /platform/v1/organizations/{id}/reactivate` | Validated (unit 2.8) | Same authorization and body. `200` (`active`); members sign in again. `409` when not `suspended` |
| `POST /platform/v1/organizations/{id}/owner-invitation` | Validated (unit 2.4a) | Requires `aal` 2 and `platform.organizations.invite_owner`. Body `{"email"}`. `201 {"invitation":{"id","email","role":"owner","expires_at"},"token"}`: a single-use invitation for 72 hours, the token shown once (no email delivery yet). Revokes the previous pending owner invitation. `400` bad email or body, `404` unknown organization, `409` when the organization is not active or already has an owner |
| `GET /platform/v1/audit/head` | Validated (unit 1.6) | Requires `aal` 2 and `platform.audit_log.read`. `200 {"seq","hash"}`: the chain head, to record as an external anchor for `core-api audit verify -anchor <seq>:<hash>` |
| `GET /readyz` | Validated (units 1.1, 1.2) | Checks: `control_plane_db` (pool ping). `200` when all checks pass; `503 {"status":"fail","checks":{name:"fail"}}` on failure or `{"status":"draining"}` during shutdown. Check errors are logged, never returned |

Organization sign-in (unit 2.2c), under `/org/v1/auth`:

| Endpoint | Status | Notes |
|----------|--------|-------|
| `POST /org/v1/auth/login` | Validated (units 2.2c, 2.2d) | Body `{"organization","email","password"}`: `organization` is the slug (unknown fields, trailing data → `400`). `200` returns `{"user":{"id","mfa_enrolled"},"organization":{"id","slug"},"session":{"id","aal","mfa_required","expires_at"}}`. The session is password-only (`aal` 1, at most 10 minutes) and only completes MFA: enroll when `mfa_enrolled` is false, otherwise verify. It sets cookie `__Host-hosty_org_session` (`Secure; HttpOnly; SameSite=Strict; Path=/`, no `Domain`, `Max-Age` = absolute lifetime). Unknown organization, unknown account, wrong password and disabled account all return the same `401`. `429` with `Retry-After` when throttled; `503` with `Retry-After: 1` when the attempt cannot be checked or counted, and `503` when the organization's database is unavailable |
| `POST /org/v1/auth/invitations/accept` | Validated (unit 2.4a) | Body `{"token","password"}` (password 15–256 characters, else `400`). Creates the invited account and returns `200` with the same body and cookie as login: a password-only session that must enroll MFA. `401 invalid or expired invitation` for used, revoked, expired or unknown tokens; `409` when the email already has an account (the invitation stays pending); `429` after 20 failures per client address in 15 minutes; `503` when a failure cannot be counted |
| `GET /org/v1/auth/session` | Validated (unit 2.2c) | Current organization session; slides the idle expiry. `401` (and cookie cleared) when missing, revoked, expired, or when the organization is no longer active |
| `POST /org/v1/auth/logout` | Validated (unit 2.2c) | Revokes the current session; `204`, cookie cleared |
| `POST /org/v1/auth/mfa/totp/enrollment` | Validated (unit 2.2d) | As the platform route: `200 {"secret","otpauth_uri"}` (the URI names the organization slug and email); `409` when an authenticator is confirmed |
| `POST /org/v1/auth/mfa/totp/enrollment/confirm` | Validated (unit 2.2d) | Body `{"code"}`. Confirms the pending secret and replaces the session with a new `aal` 2 session (new cookie); `200` adds `"recovery_codes"` (10, shown once) |
| `POST /org/v1/auth/mfa/totp/verify` | Validated (unit 2.2d) | Body `{"code"}`. Steps up to `aal` 2 (new cookie); each time step once; `403` when locked after 10 consecutive failures |
| `POST /org/v1/auth/mfa/recovery-codes/verify` | Validated (unit 2.2d) | Body `{"code"}`. Consumes the code, unlocks TOTP, steps up to `aal` 2; `200` adds `"recovery_codes_remaining"` |
| `POST /org/v1/auth/mfa/recovery-codes` | Validated (unit 2.2d) | Requires `aal` 2 and body `{"code"}` with a current TOTP code. `200 {"recovery_codes"}` |

Organization API (unit 2.3). Every route requires an `aal` 2 organization session (`401` without one or for a disabled account, `403 multi-factor authentication required` for a password-only session) and uses the `api` rate limit:

| Endpoint | Status | Notes |
|----------|--------|-------|
| `GET /org/v1/authz/me` | Validated (unit 2.3) | `{"realm":"org","kind","roles","actions"}`: the caller's roles and the actions they hold unconditionally (scoped grants left out). UI hints only |
| `GET /org/v1/authz/catalog` | Validated (unit 2.3) | Requires `org.authz_catalog.read` (owners, admins). Organization actions only |
| `GET /org/v1/branches?after=&limit=` | Validated (unit 2.3) | `{"branches":[{"id","name","status","created_at"}],"next"}`. Each row is authorized with `org.branches.read`, so a page can hold fewer than `limit` (1–200, default 50) rows; continue with `after` = `next` while `next` is present. `400` for a bad `limit` or `after` |
| `GET /org/v1/departments?after=&limit=` | Validated (unit 2.3) | As branches; rows add `branch_id`; `org.departments.read` |
| `GET /org/v1/members?after=&limit=` | Validated (unit 2.3) | As branches; rows are `{"id","email","status","role","branch_id","department_id"}` (`role` null without a membership); `org.members.read` |
| `GET /org/v1/invitations?after=&limit=` | Validated (unit 2.4b) | As branches; rows are `{"id","email","role","branch_id","department_id","status","issued_by_type","created_at","expires_at"}` with `status` one of `pending`, `accepted`, `revoked`, `expired`; `org.invitations.read` |
| `POST /org/v1/invitations` | Validated (unit 2.4b) | Body `{"email","role","branch_id","department_id"}` (scope fields as the role requires). Requires `org.invitations.create` for that scope and a role below the caller's (owners: any). `201 {"invitation":{"id","email","role","branch_id","department_id","expires_at"},"token"}`, the token shown once. `400` for a bad email, role or scope; `403` refused (recorded); `409` when the email already has an account; `415` when not JSON |
| `POST /org/v1/invitations/{id}/revoke` | Validated (unit 2.4b) | `Content-Type: application/json`, no body. Requires `org.invitations.revoke` for the invitation's scope and a role above the invitation's. `200` with the invitation (`status: revoked`); `404` unknown; `409` when no longer pending |
| `POST /org/v1/members/{id}/role` | Validated (unit 2.6a) | Body `{"role","branch_id","department_id"}`. Requires `org.members.manage` for the member's current scope and the new one, and a role above both the member's current role and the new one (owners: any). `200` with the member; `400` for a bad role or scope; `403` refused (recorded); `404` unknown; `409` for your own account or when no active owner would remain |
| `POST /org/v1/members/{id}/disable` | Validated (unit 2.6a) | JSON content type, no body. Same authorization; ends the member's sessions. `200` with the member; `409` for your own account or the last active owner |
| `POST /org/v1/members/{id}/enable` | Validated (unit 2.6a) | JSON content type, no body. Same authorization. `200` with the member |
| `POST /org/v1/members/{id}/mfa-reset` | Validated (unit 2.6a) | JSON content type, no body. Same authorization; removes the authenticator, revokes unused recovery codes and ends the member's sessions. `200` with the member |

Privileged organization routes (`POST /org/v1/invitations` and the four `/org/v1/members/{id}/…` routes) also need a second factor proved within the last 15 minutes (unit 2.7a). Otherwise they answer `403` with detail `recent multi-factor verification required`; the client verifies again (`POST /org/v1/auth/mfa/totp/verify` or `POST /org/v1/auth/mfa/recovery-codes/verify` on the `aal` 2 session, which issues a new session cookie) and retries. Catalog entries carry `recent_auth`. The same applies to `POST /platform/v1/organizations` and `POST /platform/v1/organizations/{id}/owner-invitation` (unit 2.7b); platform admins verify again with `POST /platform/v1/auth/mfa/totp/verify`, `…/recovery-codes/verify` or a passkey.

The same no-store, `415` and `403` cross-site rules as the platform auth routes apply, and the same MFA error statuses (`401 invalid verification code` keeps the session, `429` after 5 failures within 15 minutes per account). Rate limits use the `auth` rule (fail closed).

Platform auth routes (unit 1.3) also send `Cache-Control: no-store`, and every non-GET request must be `Content-Type: application/json` (`415` otherwise) and must not carry `Sec-Fetch-Site: cross-site` or `same-site` (`403`). JSON content types force a CORS preflight, which core-api never approves, so cross-origin scripts cannot call these routes; `SameSite=Strict` stops cross-site form posts.

MFA routes (unit 1.4a) return `401 invalid verification code` for a wrong, malformed or replayed code. The session stays valid and the cookie is kept. `429` with `Retry-After` after 5 failures within 15 minutes per admin. A privileged route reached with an `aal` 1 session returns `403 multi-factor authentication required`; other modules protect their routes with `identity.Service.RequireMFA`.

Authorization (unit 1.5): a route guarded by an action answers `401` without a principal, `404` when the resource does not exist, `403 forbidden` when denied (the reason is logged, never returned) and `503` when the resource or the decision cannot be obtained (fails closed). Authorization responses also send `Cache-Control: no-store`.

Passkey routes (unit 1.4b) exist only when `CORE_API_WEBAUTHN_RP_ID` is set; otherwise they return `404 passkeys are not configured`. A passkey is a second factor next to the password, not a passwordless login. Failed passkey ceremonies count towards the same 5-per-15-minutes limit as TOTP.

Behaviour common to all routes (validated in unit 1.1): server-generated `X-Request-Id` (client value ignored); security headers (`nosniff`, `X-Frame-Options: DENY`, `no-referrer`, `no-store`, restrictive CSP); body cap `CORE_API_MAX_BODY_BYTES` → `413`; unknown route `404` and wrong method `405` as `application/problem+json` with `request_id`; panics → `500` problem without internal detail.
