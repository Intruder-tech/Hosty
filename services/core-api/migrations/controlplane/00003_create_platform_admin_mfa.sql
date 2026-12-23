-- Multi-factor authentication for platform administrators: one TOTP
-- authenticator per admin and single-use recovery codes. The runtime role can
-- enroll, verify and consume factors but never delete them; resetting a
-- factor is an operator action (`core-api admin reset-mfa`, schema owner).

-- +goose Up
CREATE TABLE platform_admin_totp (
    admin_id          uuid        PRIMARY KEY REFERENCES platform_admins (id),
    -- AES-256-GCM sealed secret: version byte, 12-byte nonce, ciphertext and
    -- tag. The admin id is authenticated data, so a row cannot be moved.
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

-- Enforced in the database as well as in code: a confirmed secret cannot be
-- replaced or unconfirmed, and the replay marker never moves backwards.
-- +goose StatementBegin
CREATE FUNCTION platform_admin_totp_guard() RETURNS trigger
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

CREATE TRIGGER platform_admin_totp_guard
    BEFORE UPDATE ON platform_admin_totp
    FOR EACH ROW EXECUTE FUNCTION platform_admin_totp_guard();

CREATE TABLE platform_admin_recovery_codes (
    id         uuid        PRIMARY KEY DEFAULT uuidv7(),
    admin_id   uuid        NOT NULL REFERENCES platform_admins (id),
    -- HMAC-SHA-256 of the code under a server key; the code is never stored.
    code_hash  bytea       NOT NULL CHECK (octet_length(code_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    used_at    timestamptz,
    revoked_at timestamptz,
    UNIQUE (admin_id, code_hash)
);

-- A used or revoked recovery code stays that way.
-- +goose StatementBegin
CREATE FUNCTION platform_admin_recovery_codes_guard() RETURNS trigger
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

CREATE TRIGGER platform_admin_recovery_codes_guard
    BEFORE UPDATE ON platform_admin_recovery_codes
    FOR EACH ROW EXECUTE FUNCTION platform_admin_recovery_codes_guard();

GRANT SELECT, INSERT ON platform_admin_totp TO cp_app_rw;
GRANT UPDATE (secret_ciphertext, confirmed_at, last_used_step, failed_attempts, updated_at)
    ON platform_admin_totp TO cp_app_rw;
GRANT SELECT, INSERT ON platform_admin_recovery_codes TO cp_app_rw;
GRANT UPDATE (used_at, revoked_at) ON platform_admin_recovery_codes TO cp_app_rw;
