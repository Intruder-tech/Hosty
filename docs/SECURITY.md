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
- **Secrets at rest:** TOTP secrets are sealed with AES-256-GCM. The key is derived with HKDF-SHA-256 from `CORE_API_MFA_ENCRYPTION_KEY`, a 32-byte key that core-api requires to start. The admin id is authenticated data, so a sealed secret cannot be moved to another admin. Since unit 1.7 the key comes from the secret store (`core-api/mfa`, field `key`), which staging and production require; the environment variable is accepted only in `local` and `ci`. Changing it invalidates all enrolled factors (recover with `admin reset-mfa`); rotating it without that needs a keyring (not built yet).
- **Recovery codes:** 10 codes of 80 bits each, shown once. Only HMAC-SHA-256 hashes are stored, keyed by a second HKDF subkey and bound to the admin, so a database copy alone cannot be used to test guesses. Each code works once (a trigger forbids restoring a used or revoked code). Regenerating codes requires an `aal` 2 session plus a current TOTP code.
- **Enrollment:** possible only while no authenticator is confirmed. A confirmed secret cannot be replaced through the API or by the runtime role (trigger). A lost authenticator is handled by `core-api admin reset-mfa` (schema owner), which deletes the factors and revokes all sessions.
- **Least privilege:** the runtime role cannot delete factors, replace a confirmed secret, rewind the replay marker, rewrite or restore recovery codes, or raise a session's `aal` (tested).
- **Known gap (trust on first use):** whoever holds the password before the admin enrolls can enroll their own authenticator. Mitigation: create an admin only when they are ready to enroll immediately, and check enrollment with `GET /session` (`mfa_enrolled`). Since unit 1.6 every enrollment and sign-in is in the audit log (`identity.mfa.totp_enrollment_started`, `identity.mfa.verified` with the client IP), so an unexpected enrollment is visible.
- **Passkeys (unit 1.4b):** WebAuthn via `github.com/go-webauthn/webauthn` (ADR-019) as a phishing-resistant alternative second factor; the password is still required. The relying party is `CORE_API_WEBAUTHN_RP_ID` with the exact origins in `CORE_API_WEBAUTHN_ORIGINS`. Config validation requires https origins on the RP ID's domain (http only for `localhost` in `local`/`ci`), and passkeys stay off when unset. Every ceremony requires user verification (PIN or biometric) and asks for no attestation. Registration needs an `aal` 2 session plus a current TOTP code, so a stolen session alone cannot add a persistent factor. TOTP therefore stays the base factor, and the trust-on-first-use gap above is unchanged. Challenges live server-side, bound to the session, for 5 minutes and are consumed by the first answer. The credential id, public key and backup-eligibility flag are immutable columns; the rewritable record (signature counter, flags) never overrides them, so the runtime role cannot swap in its own key (tested). A signature counter that does not advance is treated as a possible clone: the assertion is refused and logged as a warning. At most 10 active passkeys per admin; revocation is soft and permanent (trigger). `admin reset-mfa` also deletes passkeys. Failure reasons are logged (truncated) for diagnosis; clients get only `passkey verification failed`.

## Authorization (validated, unit 1.5)

`internal/authz` is the single decision point (ADR-014, still Proposed: an in-process implementation behind a Go `Authorizer` interface, so OPA can replace it later).

- **Model:** a permission catalog of actions named `<realm>.<resource>.<verb>`, each with a minimum authenticator assurance level, and roles that grant catalog actions. A grant can carry attribute conditions (ABAC), such as "resource `assignee_id` equals principal `id`". There are no wildcards and no explicit denies: every permission is an explicit grant. Policy is code (`authz.DefaultPolicy`), so changing it is a reviewed change, and it is validated at startup. Unknown actions, cross-realm grants, duplicates and malformed names make the server refuse to start (ADR-007).
- **Decision order (default deny):** known action, then a valid principal, then a realm match (platform identities never act in the org realm and vice versa), then tenant match in the org realm (the resource's org must equal the principal's), then the minimum AAL, then a granting role whose conditions all hold. A missing or empty attribute fails a condition. Tested with a table of 30 cases, a randomized check of 50,000 requests against these invariants, and mutation testing.
- **Inputs:** the principal is built only from server-side identity state (`identity.PlatformPrincipal` maps the session). The resource's org and attributes come from stored data loaded by the route, never from the request.
- **Enforcement:** `Enforcer.Require(action, loadResource)` middleware: `401` without a principal, `404` for a missing resource, `403 forbidden` on deny (reason logged with principal, org and resource ids), `503` if the resource lookup or the decision fails. An authorizer error always denies.
- **Current policy:** every platform admin holds `platform_admin`, which grants all six platform actions (including `platform.audit_log.read`, unit 1.6, and `platform.organizations.invite_owner`, unit 2.4a); all of them require `aal` 2. Organization roles and actions are described below (unit 2.3); finer platform roles arrive with platform administration.
- **Resource-less actions** (unit 2.3) apply to the principal's own organization: `Require(action, nil)` evaluates against a resource carrying the principal's organization id, which comes from the session. Platform principals have no organization, so nothing changes for them.

## Organization roles and authorization (validated, unit 2.3)

- **Structure:** each organization has branches, and each department belongs to one branch (tenant migration 00005). Every account has at most one membership: a role and, for scoped roles, the branch or department it covers. Constraints keep the scope consistent with the role, and a department membership must name the department's own branch (tested). The runtime role can only read the structure; writes arrive with invitations (2.4) and role assignment (2.6).
- **Roles** (`authz.DefaultPolicy`, policy as code): `org_owner` and `org_admin` see the whole organization; `org_branch_admin` sees its branch, the branch's departments and the branch's members; `org_department_manager` sees its branch, its department and the department's members; `org_employee` sees its branch, its department and itself; `org_customer` sees only itself. Every organization action requires `aal` 2. The permission catalog is visible to owners and admins only. An account without a membership, or with an unknown stored role, holds no role and is denied everything. A role never reaches the platform realm. These rules are a table-driven test covering every role, action and scope.
- **Principal:** `org.Service.LoadPrincipal` runs after `RequireSession` and `RequireMFA`. It takes the organization and account from the session and reads the role and scope from the membership row in that organization's database. Nothing comes from the request. A disabled account is refused with `401` on every organization resource route, even with a live session (tested).
- **Lists** authorize every row on its own with the same evaluator, so a caller sees only the rows within the role's scope; another organization's rows live in another database and are never read (tested).
- **Denials** are logged and recorded as `authz.access.denied` in the organization's own audit chain, never in another organization's chain (tested).
- **Known gaps:** disabling an account blocks the organization resource routes immediately, but its live session can still reach the auth routes (session, logout, MFA) until it expires; revoking sessions on disable arrives with account administration (2.6). The organization-admin MFA reset is a privileged write, so it arrives with role assignment (2.6) and step-up (2.7).

## Audit log (validated, unit 1.6)

`internal/audit` keeps the platform audit log as a hash chain in the control plane (ADR-015, still Proposed). Each organization has its own chain in its tenant database, with the same design (unit 2.5, below).

- **Chain:** entry *n* stores `SHA-256(encode(entry n) ‖ hash(n-1))`, with an all-zero hash before the first entry. The encoding is versioned (`hosty-audit-v1`) and length-prefixed over every field, including the sequence number, the microsecond timestamp and the exact details text, so no two different entries encode alike. Changing, deleting or reordering any entry breaks the chain.
- **Writes:** `audit.Append` runs inside the transaction of the change it records, so the change and its record commit together. Sign-in step-up (TOTP, recovery code, passkey) and its record share one transaction: if the record cannot be written, no `aal` 2 session is created (`503`, tested). The same holds for recovery-code regeneration, passkey registration and revocation, and every `core-api admin` command (recorded as actor `operator` with the OS account name). Failed logins and failed second factors are recorded in their own transaction after the fact. A failed write there is logged at error level and does not change the response. Unknown accounts are recorded too, so the write cannot reveal whether an account exists. Authorization denials from `Enforcer.Require` are recorded as `authz.access.denied`. Entries never contain emails, passwords, codes, secrets or tokens (tested, and checked on the live stack).
- **Database guards:** appends are serialized by locking the head row, and the timestamp comes from the database clock. A trigger refuses any insert that does not extend the head. UPDATE, DELETE and TRUNCATE are refused for every role, the owner included, while the triggers are on. The runtime role has only SELECT and INSERT on the log and SELECT on the head (tested).
- **Verification:** `core-api audit verify [-anchor <seq>:<hash>]...` (runtime role, read-only) recomputes the chain. It checks contiguous sequence numbers, every link, every hash, the head and each anchor. It exits 1 on tampering and names the first broken entry. The test suite tampers with every column of every entry, deletes each entry, swaps entries, appends a forged entry, rewinds the head and forges a self-consistent entry; each is detected.
- **Anchors:** someone who can disable triggers (a superuser, or the schema owner) can delete the newest entries and rewind the head, or rewrite the chain and recompute every hash. Only a hash recorded outside the database catches that (tested). core-api logs the head as `audit anchor` at startup and every hour, and `GET /platform/v1/audit/head` returns it. Shipping logs to storage the database administrator cannot change makes them anchors.
- **Limits:** the platform log records security events of the platform realm only; organization events go to the tenant chains. There is no retention or archival yet (Phase 9 operations). Verification reads the whole chain, which is fine at platform-admin volume; checkpointed verification comes when volume needs it.

## Tenant audit chains (validated, unit 2.5)

Each tenant database holds its organization's chain (tenant migration 00002: `audit_log`, `audit_head`, `audit_lock_head()`), written with `audit.TenantChain(orgID).Append` in the transaction of the change it records.

- **Same guarantees as the platform chain:** the same encoding, the head-extending insert trigger, and no UPDATE, DELETE or TRUNCATE for any role while the triggers are on. The runtime role has SELECT and INSERT on the log, SELECT on the head and EXECUTE on the lock function; it cannot move the head, disable triggers or call the trigger function (tested). Actor types add `org_user`.
- **Bound to the organization:** the genesis hash H(0) is SHA-256 of `hosty-tenant-audit-v1:` and the organization id, computed by the migration from `tenant_identity` and checked against the Go definition (tested). Entries copied from another organization's database, head included, do not verify (tested).
- **Anchored in the control plane:** every minute, core-api takes the next 50 active organizations on its cluster, verifies each chain from its last anchor, and records the new head in `tenant_audit_anchors` (control-plane migration 00007). That table is append-only for every role while its triggers are on. The runtime role can only insert and read it, and tenant roles cannot reach the control plane at all. Verification runs as the tenant runtime role in a read-only REPEATABLE READ transaction, so concurrent appends are never mistaken for tampering (tested with 200 concurrent appends). It uses the organization's open pool if there is one, else a one-off connection with the same identity check, so the sweep does not displace request pools. A pass verifies at most 10,000 new entries per organization, so a backlog is anchored over several passes.
- **Detection:** an edited anchored entry, a removed anchored entry, a log truncated before the anchor, and a chain rewritten with valid hashes (which needs a superuser or the tenant owner role) are all detected (tested). The anchor then stops advancing. The finding is logged at error level and recorded in the platform audit log as `tenancy.audit.verification_failed`, once per organization and reason for each instance. Two instances recording different hashes for the same sequence number is reported as a fork.
- **Full verification:** `core-api audit verify -org <organization id>` recomputes the whole chain as the runtime role and checks it against every anchor (exit 1 on tampering). Entries before the newest anchor are covered only by full verification; anchoring checks the anchored entry and everything after it.
- **Limits:** the provisioner holds owner-level access to every tenant database (see "Tenant provisioning"), so it could rewrite a chain. Anchoring detects that but does not prevent it. The first writer is organization sign-in (unit 2.2c).

## Organization accounts and sign-in (validated, unit 2.2c)

Organization accounts live in their organization's tenant database (tenant migration 00003, `users`); their sessions live in the control plane (`org_sessions`, migration 00008), as ADR-019 decides.

- **Organization from the session only:** a sign-in names the organization by slug. Only an active organization's database is consulted, and only to check the credentials stored there (`Router.AcquireForSignIn`). Every later request takes the organization from the session row. The session's principal routes only to that organization's database (tested with the same email in two organizations, each with its own password).
- **Same credential rules as platform admins:** Argon2id with the shared hasher (one memory bound for both realms), the same password-hash bounds, and rehashing on sign-in. Unknown organizations, unknown accounts, wrong passwords and disabled accounts all return the same `401` after the same Argon2id work.
- **Lockouts (shared, failing closed):** 5 failures per organization and email, 20 per client address, within 15 minutes. A failure that cannot be counted answers `503`, never `401`.
- **Sessions:** a 256-bit token, of which only the SHA-256 is stored, in the `__Host-hosty_org_session` cookie (Secure, HttpOnly, SameSite=Strict). Idle timeout 30 minutes and absolute lifetime 12 hours (`CORE_API_ORG_SESSION_IDLE_TIMEOUT`, `CORE_API_ORG_SESSION_MAX_AGE`), on database time. A session is accepted only while its organization is active: suspending an organization ends its sessions at once. Organization and platform-admin tokens are kept in separate tables and cookies, so neither works in the other realm (tested). The password opens only a password-only session; see "Organization MFA".
- **Audit:** every accepted password, failed sign-in in a known organization (with the reason) and sign-out is recorded in the organization's own chain. A sign-in that cannot be recorded fails, and its session is revoked (tested). Failures naming an unknown organization are only logged. Entries never contain the email, password or token.
- **Least privilege:** the tenant runtime role can read accounts and update only `password_hash`, `last_login_at` and `updated_at`. It cannot create, delete, rename, enable or disable accounts (tested). Accounts are created only by accepting an invitation (unit 2.4a). The control-plane runtime role can create, extend and revoke organization sessions but not delete them or change their owner, organization, assurance level or absolute expiry (tested).
- **User-Agent:** stored as valid UTF-8, at most 512 bytes, cut on a character boundary. Before this unit, a User-Agent with invalid UTF-8 made platform-admin sign-in fail; both realms now use the same function.
- **Limits:** whether an organization slug exists can be inferred from response timing. Slugs are not secret (they name the organization to its users), so this is accepted. Disabling an account stops new sign-ins and step-ups but does not yet revoke its live sessions; account administration (unit 2.6) must revoke them when it disables an account.

## Organization MFA (validated, unit 2.2d)

MFA is mandatory for organization accounts, as for platform admins. The password opens a password-only session (`aal` 1, idle 5 minutes, at most 10 minutes) that reaches only the session, logout and MFA routes. `OrgService.RequireMFA` admits only `aal` 2 sessions and guards every other organization route as they are added.

- **Same factors and rules as platform-admin MFA:** TOTP (RFC 6238, the same parameters and code), replay marker, the persistent lock after 10 consecutive failures, single-use recovery codes, regeneration only with `aal` 2 plus a current code. The shared lockout is 5 failures per account within 15 minutes, and it fails closed. The factors live in the organization's own database (tenant migration 00004). Triggers keep a confirmed secret, the replay marker and spent recovery codes unchangeable, and the runtime role cannot delete factors (tested).
- **Bound to the organization:** organization factors use their own HKDF subkeys of the MFA key, separate from the platform realm's (tested). The sealed secret's authenticated data and the recovery-code HMAC both include the organization and account ids, so factors copied into another organization's database, even under the same account id, do not verify (tested).
- **Step-up across two databases:** the control-plane transaction that revokes the password-only session and creates the `aal` 2 session stays open while the tenant transaction consumes the factor, records the sign-in time and appends `identity.mfa.verified`. It commits only after the tenant transaction did. So an `aal` 2 session never exists without its factor and its audit record. A step-up that cannot be recorded, of a disabled account, or naming another account's session issues nothing and leaves the password-only session as it was (tested). If the final commit fails, the code is spent and the account signs in again.
- **Known gaps:** trust on first use, as for platform admins: whoever holds the password before the first enrollment can enroll. Invitations (unit 2.4) shorten this window by having the person enroll as they set their password. A lost authenticator is recovered with a recovery code; an organization-admin reset arrives with role assignment and step-up (units 2.6, 2.7). Passkeys for organization accounts are not built.

## Invitations and the first owner (validated, units 2.4a, 2.4b)

- **Only way in:** an account is created only by accepting an invitation. The tenant function `accept_invitation` (SECURITY DEFINER, owned by the schema owner) consumes a pending, unexpired invitation and creates the account and its membership with the invitation's email, role and scope, in one statement. The runtime role can execute it but still cannot insert accounts or memberships, and cannot change what an invitation grants or mark one accepted (tested).
- **Tokens:** `hinv_` + base64url of the organization id and 256 random bits. Only the SHA-256 is stored. The organization id only routes the request; a token re-addressed to another organization finds nothing there (tested). Invitations are single-use and expire after 72 hours on database time. Accepted or revoked invitations are frozen by a trigger, even for the schema owner (tested).
- **Acceptance:** `POST /org/v1/auth/invitations/accept` checks the password policy before any database work, creates the account and opens a password-only session (`aal` 1, at most 10 minutes), so the new account enrolls its second factor at once. This narrows the trust-on-first-use window of unit 2.2d to the invitation holder. Used, revoked, expired and unknown tokens look alike (`401`); 20 failures per client address in 15 minutes lock the address out, and a failure that cannot be counted answers `503` (tested). An email that already has an account gets `409` and the invitation stays pending. The account, membership, used invitation and `identity.invitation.accepted` commit together in the organization's database; the session commits after them in the control plane.
- **First owner:** a platform admin with `platform.organizations.invite_owner` (`aal` 2) issues the owner invitation of an active organization, and only while it has no owner (tested). Issuing again revokes the previous pending owner invitation, under an advisory lock, so concurrent requests leave one live link (tested). Each issue is recorded in the organization's chain (`identity.invitation.created`) and the platform chain (`tenancy.organization.owner_invited`). The platform record commits last, so a token whose record failed is never returned. Audit entries never contain the email or the token (tested).
- **Members inviting (unit 2.4b):** `org.invitations.create`, `.read` and `.revoke` (all `aal` 2) follow the member scopes. Owners and admins act anywhere in the organization, branch admins within their branch, and department managers within their department; employees and customers cannot invite. A role ceiling also applies (`authz.OrgRoleCeiling`): an owner may grant any role, including owner, and every other role only roles strictly below its own. It applies to revoking too, so nobody can revoke an invitation they could not have issued. The scope checked is the one the invitation will grant, and the database refuses a department outside the named branch or a scope the role does not take (`400`). Every refusal, ceiling refusals included (reason `role_ceiling`), is recorded in the organization's chain; issued and revoked invitations are recorded as `identity.invitation.created` and `identity.invitation.revoked`. These rules are a table-driven policy test and an integration test over every role (tested). The invitation POST routes apply the auth routes' cross-site rules (JSON content type; `Sec-Fetch-Site` cross-site or same-site refused).
- **Known gaps:** until invitations are delivered by email (Phase 4, D-7), the token is returned once to the issuer, who passes it on. For the first owner, that is a platform admin who could accept it in the owner's place; this is visible in both audit chains, and it is possible only before the organization has an owner. Inviting an email that already has an account answers `409`, so an inviter can learn that an address has an account somewhere in the organization.

## Secret store (validated, unit 1.7)

`internal/secrets` reads credentials from OpenBao (ADR-020, Proposed) behind the `secrets.Store` interface.

- **No credentials in configuration:** with `CORE_API_SECRET_STORE=openbao`, config refuses a database URL that carries a password and refuses `CORE_API_MFA_ENCRYPTION_KEY`. Staging and production refuse to start without a store, and the OpenBao address must be https there. The environment holds only the paths of the AppRole role-id and secret-id files. Checked on the live stack: core-api's container environment holds no password, key or token.
- **Client:** AppRole login. The token is cached and replaced by a fresh login at three quarters of its lease. A cached token that is refused (revoked) triggers one new login and one retry, never a loop. Requests have a 10-second timeout, responses are capped at 1 MiB, TLS 1.2 is the minimum (with an optional private CA), and redirects are not followed, so the token is never sent to another host (tested). Paths are validated before any request. Error messages from the server are truncated and never contain secret values (tested). Deleted or destroyed versions count as not found.
- **Startup:** core-api reads the MFA key and the database password once before serving and refuses to start if either is missing, malformed or denied.
- **Database password rotation:** the pool asks the store for the password whenever it opens a connection, so a rotation needs no restart. Procedure: `ALTER ROLE ... PASSWORD`, then write the new version to `core-api/control-plane-db`. Open connections keep working; new ones use the new password. If the store is unreachable, the last value read is used, so an outage does not take the service down. A denial, a missing secret or a missing field fails closed. Tested in `TestPasswordRotation` and on the live stack: after rotation the old password is refused, the new one works and readiness stays `ok`.
- **Policy:** core-api's AppRole policy grants `read` on `secret/data/core-api/*` and, since unit 1.8, `create`/`update`/`read` on `secret/data/tenants/*` for tenant database credentials. Nothing else: no delete, no metadata, no other paths. Writes and other paths are denied (tested against a real OpenBao).
- **Limits:** `core-api migrate` and `core-api admin` are operator commands that still take the schema-owner URL from the environment. Moving that credential to the store needs a separate operator identity (its own AppRole), because core-api's runtime identity must not be able to read it. It follows with the deployment topology (D-5), not unit 1.8 as first planned. The local dev server is in memory and prints its root token in its own log. Its AppRole files sit in a volume that any container mounting it can read. Local only.

## Tenant provisioning (validated, unit 1.8)

`internal/tenancy` creates one database per organization (ADR-003) through a non-superuser provisioner role (ADR-021, Proposed). Details: `DATABASE.md` → "Tenant databases".

- **Least privilege:** the provisioner has CREATEDB and CREATEROLE only. On the live stack it cannot alter control-plane roles, create superusers, grant `pg_*` roles, connect to `control_plane`, or drop a tenant database. Each tenant gets an owner role (NOLOGIN) and a runtime role with no attributes and no memberships. The runtime role cannot create objects or TEMP tables, cannot change `tenant_identity` or the migration table, cannot create roles, and cannot connect to another tenant's database, to `control_plane` or to `postgres` (tested, and checked on the live stack).
- **Credentials:** the runtime password is 32 random bytes, generated once and written to the store with check-and-set, so a concurrent writer is never overwritten (tested). PostgreSQL receives only a SCRAM-SHA-256 verifier computed in core-api (checked against the RFC 7677 test vector), so the password never appears in SQL text or server logs. Stored credentials that name another role or database are refused (tested).
- **Idempotent and recorded:** every step checks before it acts and is safe to repeat. A per-organization advisory lock serializes runs across instances. A failure sets status `failed` with the step and a sanitized message (PostgreSQL message and SQLSTATE; known secret values are redacted; at most 500 bytes) and an audit entry. A retry resumes from the existing objects. An interrupted run (shutdown) stays `provisioning` and the worker resumes it. Objects that do not match what provisioning creates (a role with extra attributes or memberships, an owner role that can log in, a database with another owner) are refused, never adopted (tested). Provisioning ends by checking that the database identifies as the organization and that the runtime role can sign in.
- **Isolation by construction:** names derive from the organization id, and a control-plane constraint enforces it. The runtime role can update only status columns, so it cannot repoint an organization at another tenant's database (tested).
- **Audit:** `tenancy.organization.created` (platform admin, same transaction), `tenancy.provisioning.retried`, `tenancy.provisioning.succeeded` and `tenancy.provisioning.failed` (actor `system`/`tenant-provisioner`).
- **Limits:** core-api holds the provisioner credential, and with it owner-level access to every tenant database. Moving provisioning into a separate worker with its own identity is planned with the deployment topology (D-5). Organization creation is limited only by platform-admin authorization until rate limiting (unit 1.10). Tenant audit chains start with the first tenant business events (Phase 2). Suspension and deprovisioning are Phase 2.

## Tenant connection routing (validated, unit 1.9)

`tenancy.Router` (details: `DATABASE.md` → "Credentials and routing") is the only path from core-api to tenant data.

- **Tenant from identity only:** `Acquire` takes the authenticated principal. Platform admins, principals without an organization and malformed organization ids are refused (`ErrNotTenantPrincipal`). Unknown, provisioning, failed and suspended organizations are refused (`ErrTenantUnavailable`), as are records placed on another cluster.
- **Identity check on every connection:** a database that does not identify as the organization is refused. This catches misplaced restores and naming mistakes (tested by rewriting the identity behind an open pool).
- **Isolation harness:** `TestRouterRoutesEachPrincipalToItsOwnDatabase` runs, as each tenant against the other, cross-database queries; `SET ROLE` and `SET SESSION AUTHORIZATION` to the other tenant's or its own owner role; reads of `pg_authid` and server files; `COPY TO PROGRAM`; `CREATE EXTENSION`; DDL and TEMP tables; role and database changes; changes to `tenant_identity`; and terminating the other tenant's backends. Each is refused with `42501` or `0A000`, and both tenants' connections survive.
- **Schema version:** a tenant whose schema is older than the binary needs is refused until the migration sweep upgrades it (unit 2.2b), so queries never run against a schema they were not written for.
- **Bounded:** per-tenant pools sit below the role's connection limit, and the number of pools is bounded with LRU and idle eviction. Statement and idle-in-transaction timeouts are set on every session.
- **Limits:** the `pg_database` and `pg_roles` catalogs are readable by every role, so a tenant can list other tenants' database and role names. Those names are derived from organization ids and hold no customer data, but a tenant can still count the organizations on a cluster. Hiding them needs per-tenant clusters (dedicated tier) or catalog restrictions that PostgreSQL does not support cleanly. No organization-realm route uses the router yet (Phase 2).

## Required controls (implementation phase)

| Control | Phase |
|---------|-------|
| Password hashing (Argon2id), session lifecycle, revocation | 1 (done, unit 1.3) |
| Mandatory MFA for privileged identities (TOTP first, passkeys/WebAuthn) | 1 (done: TOTP unit 1.4a, passkeys unit 1.4b) |
| RBAC + ABAC, resource-level checks, default deny | 1 (core done, unit 1.5; org roles in Phase 2) |
| Scoped API tokens, short-lived service credentials | 1 |
| Tenant-scoped DB credentials via secret store | 1 (done, unit 1.8) |
| Tamper-evident audit trail (ADR-015) | 1 (platform chain done, unit 1.6); tenant chains with the first tenant business events (Phase 2) |
| Distributed rate limiting (see below) | 1 (done, unit 1.10) |
| Privileged action re-verification (step-up auth) | 2 |
| AI action pipeline (`AI_ENGINE.md`) | 3 |
| Signed webhook verification, replay protection | 4 |
| Module signing and sandboxing | Later (post-MVP) |
| Independent security review, pentest | 9 |

## Rate limiting (Approved requirement, thresholds Pending; mechanism validated in unit 1.10)

Dimensions: global, IP/network risk, auth attempts, organization, user, API credential, endpoint, AI employee, model consumption, tool invocations, workflow executions, concurrent jobs, channels, storage/compute, financial expenditure.

Mechanism: atomic counters / token buckets in Valkey (Lua scripts for atomicity). Per-endpoint failure mode documented: auth, payments, AI spend, outbound messages **fail closed** when the limiter backend is unavailable; read-only low-risk endpoints may degrade to a local in-process limiter. Backpressure, bounded retries with jitter, circuit breakers, timeouts and concurrency caps on every outbound dependency.

Production thresholds will be set from load tests and provider limits; none are invented here.

Implemented (unit 1.10, `internal/ratelimit`, ADR-022 Proposed):

- **Mechanism:** token buckets in Valkey, one atomic Lua script per request. It reads Valkey's own clock, so instances with skewed clocks share one view. Tested: exactly 25 of 200 concurrent requests across two instances pass a burst-25 bucket. Bucket keys are `rl:<rule>:<SHA-256 prefix>`, so no IP address, email or id is stored in Valkey. Each key expires when its bucket would be full again.
- **Endpoint classes:** limits are keyed by client network (the IPv4 address, or the IPv6 /64; forwarded headers are not trusted until a trusted-proxy configuration exists).
  - `api`: all platform routes, burst 120 refilling 4/s; fails over to a per-instance bucket when Valkey is unavailable.
  - `auth`: all `/platform/v1/auth/*` routes, burst 20 refilling 1 every 3 s; **fail closed**.
  - `org-create`: organization creation and retry, burst 10 refilling 1 every 30 s; **fail closed**.

  These thresholds are provisional.
- **Fail closed:** a fail-closed rule answers `503` with `Retry-After: 1` when Valkey is down, unreachable at startup, unresponsive (250 ms limiter timeout), refuses the password, or is out of memory. Valkey runs with `noeviction`, so memory pressure refuses writes instead of silently resetting buckets. Each case is tested; the live stack was checked with Valkey stopped (auth `503`, other routes and readiness unaffected, recovery on restart). Over-limit requests get `429` with `Retry-After`.
- **Credentials:** the Valkey password comes from the secret store (`core-api/valkey`) for each new connection. Outside local and ci a shared Valkey with TLS is mandatory (config refuses to start without it).
- **Limits:**
  - Valkey keeps no persistence, so a Valkey restart refills every bucket and clears every lockout.
  - No `RateLimit-*` headers are sent yet.
- **Failure lockouts (unit 2.2a):** the platform-admin lockouts of unit 1.3 are now shared through Valkey. There are three, each over a fixed 15-minute window that starts at the first failure: 5 failed passwords per email (`admin-login-email`), 20 per client address (`admin-login-ip`), and 5 failed second factors per admin (`admin-mfa`).
  - They count failures in fixed windows (`INCR` with `PEXPIRE … NX`) under hashed keys (`lo:<name>:<hash>`), so no email or address is stored in Valkey.
  - A lockout never falls back to a per-instance count. When Valkey cannot answer the check, sign-in and code verification return `503` with `Retry-After: 1`. When a failure cannot be recorded (for example Valkey out of memory), the answer is also `503`, never a plain "wrong password", so guesses cannot go uncounted.
  - A success clears the email and second-factor counts.
  - Tested: failures spread over two instances lock the account on both; 100 concurrent failures are each counted once; windows expire; outage and uncounted failures fail closed. The CI Compose job checks that a lockout survives a core-api restart. A negative control on the pre-change image lost the lockout on restart.

## Secrets

- No secrets in git, ever. `.env` files are git-ignored; only `.env.example` with placeholder names is committed.
- Production secrets live in OpenBao (or an approved equivalent), enforced by config since unit 1.7. Tenant DB credentials are per-tenant and rotatable.
- Logs must never contain secrets, tokens, patient data or full prompt contents.

## Platform admin access to tenant data

Purpose-limited, time-boxed, explicitly approved, fully audited "break-glass" access. No standing access. The only platform write into an organization's database is the first owner's invitation (unit 2.4a), and only while the organization has no owner; it reads nothing else (`Router.AcquireForOnboarding`).

## Compliance (Pending validation — legal review required before real patient data)

To validate with qualified counsel: Digital Personal Data Protection Act 2023 and its Rules; CERT-In directions (incident reporting, log retention); Telemedicine Practice Guidelines; applicable state Clinical Establishments rules; ABDM requirements if integrating ABHA; TRAI DLT rules for commercial SMS; Meta WhatsApp Business policies. This list is a starting point, not legal advice.
