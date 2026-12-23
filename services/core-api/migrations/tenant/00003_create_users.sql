-- Organization accounts (unit 2.2c): the people who sign in to this
-- organization. Passwords are Argon2id PHC strings; plain passwords and
-- session tokens are never stored. Sessions live in the control plane
-- (ADR-019, org_sessions).
--
-- The runtime role reads accounts and updates only the password hash and
-- sign-in time. Accounts are created with the first owner and invitations
-- (unit 2.4), which add the grants they need.

-- +goose Up
CREATE TABLE users (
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
CREATE UNIQUE INDEX users_email_key ON users (email);

-- +goose StatementBegin
DO $$
DECLARE
    app text := current_database() || '_app';
BEGIN
    EXECUTE format('GRANT SELECT ON users TO %I', app);
    EXECUTE format('GRANT UPDATE (password_hash, last_login_at, updated_at) ON users TO %I', app);
END
$$;
-- +goose StatementEnd
