-- Server-side sessions of organization accounts (ADR-019, unit 2.2c).
--
-- Accounts live in each organization's tenant database; their sessions
-- live here, next to the organization they belong to, so a session is
-- always bound to exactly one organization and every request derives the
-- organization from the session, never from the client. user_id refers to
-- users in that organization's tenant database (no foreign key across
-- databases).

-- +goose Up
CREATE TABLE org_sessions (
    id              uuid        PRIMARY KEY DEFAULT uuidv7(),
    organization_id uuid        NOT NULL REFERENCES organizations (id),
    user_id         uuid        NOT NULL,
    -- SHA-256 of the session token; the token itself is never stored.
    token_hash      bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    -- Authenticator assurance level: 1 = password, 2 = multi-factor (unit 2.2d).
    aal             smallint    NOT NULL CHECK (aal IN (1, 2)),
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_seen_at    timestamptz NOT NULL DEFAULT now(),
    idle_expires_at timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL,
    revoked_at      timestamptz,
    client_ip       inet,
    user_agent      text        CHECK (char_length(user_agent) <= 512),
    CHECK (idle_expires_at <= expires_at)
);
CREATE INDEX org_sessions_active_by_user
    ON org_sessions (organization_id, user_id) WHERE revoked_at IS NULL;

GRANT SELECT, INSERT ON org_sessions TO cp_app_rw;
GRANT UPDATE (last_seen_at, idle_expires_at, revoked_at) ON org_sessions TO cp_app_rw;
