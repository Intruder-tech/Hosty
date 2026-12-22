-- Platform administrator identities and their server-side sessions.
-- Admins are created and disabled only through `core-api admin` (schema-owner
-- role); the runtime role can authenticate but never create, enable or
-- delete an admin.

-- +goose Up
CREATE TABLE platform_admins (
    id            uuid        PRIMARY KEY DEFAULT uuidv7(),
    email         text        NOT NULL
                              CHECK (email = lower(email)
                                     AND char_length(email) BETWEEN 3 AND 254
                                     AND position('@' IN email) > 1),
    password_hash text        NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
    status        text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    last_login_at timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX platform_admins_email_key ON platform_admins (email);

CREATE TABLE platform_admin_sessions (
    id              uuid        PRIMARY KEY DEFAULT uuidv7(),
    admin_id        uuid        NOT NULL REFERENCES platform_admins (id),
    -- SHA-256 of the session token; the token itself is never stored.
    token_hash      bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    -- Authenticator assurance level: 1 = password, 2 = multi-factor (unit 1.4).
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
CREATE INDEX platform_admin_sessions_active_by_admin
    ON platform_admin_sessions (admin_id) WHERE revoked_at IS NULL;

GRANT SELECT ON platform_admins TO cp_app_rw;
GRANT UPDATE (password_hash, last_login_at, updated_at) ON platform_admins TO cp_app_rw;
GRANT SELECT, INSERT ON platform_admin_sessions TO cp_app_rw;
GRANT UPDATE (last_seen_at, idle_expires_at, revoked_at) ON platform_admin_sessions TO cp_app_rw;
