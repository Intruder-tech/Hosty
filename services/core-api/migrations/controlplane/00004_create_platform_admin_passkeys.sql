-- WebAuthn passkeys for platform administrators (a phishing-resistant second
-- factor), following the storage guidance of go-webauthn: the credential id,
-- relying-party id and admin are their own columns, and the user handle is
-- stored once per admin. The runtime role can register, use and revoke
-- passkeys but never delete them or change their key material.

-- +goose Up
CREATE TABLE platform_admin_webauthn_users (
    rp_id      text        NOT NULL CHECK (char_length(rp_id) BETWEEN 1 AND 253),
    admin_id   uuid        NOT NULL REFERENCES platform_admins (id),
    -- Random WebAuthn user handle; stable for the admin's lifetime.
    handle     bytea       NOT NULL CHECK (octet_length(handle) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (rp_id, admin_id),
    UNIQUE (rp_id, handle)
);

CREATE TABLE platform_admin_passkeys (
    id              uuid        PRIMARY KEY DEFAULT uuidv7(),
    admin_id        uuid        NOT NULL REFERENCES platform_admins (id),
    rp_id           text        NOT NULL CHECK (char_length(rp_id) BETWEEN 1 AND 253),
    credential_id   bytea       NOT NULL CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    public_key      bytea       NOT NULL CHECK (octet_length(public_key) BETWEEN 1 AND 4096),
    backup_eligible boolean     NOT NULL,
    -- go-webauthn credential record (sign counter, flags, transports,
    -- attestation). It is rewritten after every use; the immutable columns
    -- above take precedence over the same values inside it.
    record          jsonb       NOT NULL,
    name            text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_used_at    timestamptz,
    revoked_at      timestamptz,
    UNIQUE (rp_id, credential_id)
);
CREATE INDEX platform_admin_passkeys_active_by_admin
    ON platform_admin_passkeys (admin_id) WHERE revoked_at IS NULL;

-- A revoked passkey stays revoked.
-- +goose StatementBegin
CREATE FUNCTION platform_admin_passkeys_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'a revoked passkey cannot be changed' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER platform_admin_passkeys_guard
    BEFORE UPDATE ON platform_admin_passkeys
    FOR EACH ROW EXECUTE FUNCTION platform_admin_passkeys_guard();

-- Server-side state of an in-progress registration or assertion: at most
-- one per session, consumed (deleted) by the finish step, so a challenge is
-- used once.
CREATE TABLE platform_admin_webauthn_ceremonies (
    session_id uuid        PRIMARY KEY REFERENCES platform_admin_sessions (id) ON DELETE CASCADE,
    kind       text        NOT NULL CHECK (kind IN ('registration', 'assertion')),
    data       jsonb       NOT NULL,
    -- Registration only: the name chosen for the new passkey.
    name       text        CHECK (char_length(name) BETWEEN 1 AND 64),
    expires_at timestamptz NOT NULL
);

GRANT SELECT, INSERT ON platform_admin_webauthn_users TO cp_app_rw;
GRANT SELECT, INSERT ON platform_admin_passkeys TO cp_app_rw;
GRANT UPDATE (record, last_used_at, revoked_at) ON platform_admin_passkeys TO cp_app_rw;
GRANT SELECT, INSERT, DELETE ON platform_admin_webauthn_ceremonies TO cp_app_rw;
GRANT UPDATE (kind, data, name, expires_at) ON platform_admin_webauthn_ceremonies TO cp_app_rw;
