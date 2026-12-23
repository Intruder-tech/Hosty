-- Multi-factor authentication for organization accounts (unit 2.2d): one
-- TOTP authenticator per account and single-use recovery codes. Same design
-- as the platform-admin factors (control-plane migration 00003). The runtime
-- role can enroll, verify and consume factors but never delete them.

-- +goose Up
CREATE TABLE user_totp (
    user_id           uuid        PRIMARY KEY REFERENCES users (id),
    -- AES-256-GCM sealed secret: version byte, 12-byte nonce, ciphertext and
    -- tag. The organization and user ids are authenticated data, so a row
    -- cannot be moved to another account or organization.
    secret_ciphertext bytea       NOT NULL CHECK (octet_length(secret_ciphertext) BETWEEN 30 AND 128),
    -- NULL while enrollment is pending; set once the first code is verified.
    confirmed_at      timestamptz,
    -- Highest accepted time step; a code at or below it is a replay.
    last_used_step    bigint,
    -- Consecutive failed verifications; the factor locks at a fixed limit.
    failed_attempts   integer     NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);

-- A confirmed secret cannot be replaced or unconfirmed, and the replay
-- marker never moves backwards.
-- +goose StatementBegin
CREATE FUNCTION user_totp_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.confirmed_at IS NOT NULL
       AND (NEW.secret_ciphertext IS DISTINCT FROM OLD.secret_ciphertext
            OR NEW.confirmed_at IS DISTINCT FROM OLD.confirmed_at) THEN
        RAISE EXCEPTION 'a confirmed TOTP secret cannot be changed' USING ERRCODE = '42501';
    END IF;
    IF NEW.last_used_step < OLD.last_used_step
       OR (OLD.last_used_step IS NOT NULL AND NEW.last_used_step IS NULL) THEN
        RAISE EXCEPTION 'TOTP replay marker cannot move backwards' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER user_totp_guard
    BEFORE UPDATE ON user_totp
    FOR EACH ROW EXECUTE FUNCTION user_totp_guard();

CREATE TABLE user_recovery_codes (
    id         uuid        PRIMARY KEY DEFAULT uuidv7(),
    user_id    uuid        NOT NULL REFERENCES users (id),
    -- HMAC-SHA-256 of the code under a server key, bound to the
    -- organization and account; the code is never stored.
    code_hash  bytea       NOT NULL CHECK (octet_length(code_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    used_at    timestamptz,
    revoked_at timestamptz,
    UNIQUE (user_id, code_hash)
);

-- A used or revoked recovery code stays that way.
-- +goose StatementBegin
CREATE FUNCTION user_recovery_codes_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF (OLD.used_at IS NOT NULL AND NEW.used_at IS DISTINCT FROM OLD.used_at)
       OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at) THEN
        RAISE EXCEPTION 'a used or revoked recovery code cannot be restored' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER user_recovery_codes_guard
    BEFORE UPDATE ON user_recovery_codes
    FOR EACH ROW EXECUTE FUNCTION user_recovery_codes_guard();

REVOKE ALL ON FUNCTION user_totp_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION user_recovery_codes_guard() FROM PUBLIC;

-- +goose StatementBegin
DO $$
DECLARE
    app text := current_database() || '_app';
BEGIN
    EXECUTE format('GRANT SELECT, INSERT ON user_totp TO %I', app);
    EXECUTE format('GRANT UPDATE (secret_ciphertext, confirmed_at, last_used_step, failed_attempts, updated_at) ON user_totp TO %I', app);
    EXECUTE format('GRANT SELECT, INSERT ON user_recovery_codes TO %I', app);
    EXECUTE format('GRANT UPDATE (used_at, revoked_at) ON user_recovery_codes TO %I', app);
END
$$;
-- +goose StatementEnd
