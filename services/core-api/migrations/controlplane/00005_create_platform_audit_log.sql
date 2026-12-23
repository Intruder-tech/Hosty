-- Tamper-evident platform audit log (ADR-015): an append-only hash chain.
-- Each entry stores the SHA-256 of the previous entry; core-api computes
-- the hashes and `core-api audit verify` recomputes them. The database
-- enforces the chain's shape: every insert must extend the current head
-- (next sequence number, previous hash), and the runtime role cannot
-- update, delete or truncate entries or move the head.

-- +goose Up
CREATE TABLE platform_audit_log (
    seq         bigint      PRIMARY KEY CHECK (seq > 0),
    occurred_at timestamptz NOT NULL,
    actor_type  text        NOT NULL CHECK (actor_type IN ('platform_admin', 'anonymous', 'operator', 'system')),
    actor_id    text        NOT NULL CHECK (char_length(actor_id) <= 128),
    action      text        NOT NULL CHECK (action ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,3}$'),
    outcome     text        NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
    target_type text        NOT NULL CHECK (char_length(target_type) <= 64),
    target_id   text        NOT NULL CHECK (char_length(target_id) <= 128),
    request_id  text        NOT NULL CHECK (char_length(request_id) <= 64),
    ip          text        NOT NULL CHECK (char_length(ip) <= 45),
    -- The exact canonical JSON bytes that were hashed (jsonb would reformat).
    details     text        NOT NULL CHECK (char_length(details) <= 4096 AND details::jsonb IS NOT NULL),
    prev_hash   bytea       NOT NULL CHECK (octet_length(prev_hash) = 32),
    hash        bytea       NOT NULL UNIQUE CHECK (octet_length(hash) = 32)
);
CREATE INDEX platform_audit_log_actor ON platform_audit_log (actor_type, actor_id, seq);
CREATE INDEX platform_audit_log_target ON platform_audit_log (target_type, target_id, seq);

-- The chain head: the last sequence number and hash (seq 0 and a zero hash
-- before the first entry). Changed only by the insert trigger below.
CREATE TABLE platform_audit_head (
    id   smallint PRIMARY KEY CHECK (id = 1),
    seq  bigint   NOT NULL CHECK (seq >= 0),
    hash bytea    NOT NULL CHECK (octet_length(hash) = 32)
);
INSERT INTO platform_audit_head (id, seq, hash) VALUES (1, 0, '\x0000000000000000000000000000000000000000000000000000000000000000');

-- Lock the head for the rest of the transaction and return it with the
-- database clock, so appends are serialized and timestamped by one source.
-- +goose StatementBegin
CREATE FUNCTION platform_audit_lock_head(OUT seq bigint, OUT hash bytea, OUT ts timestamptz)
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT h.seq, h.hash, clock_timestamp() FROM public.platform_audit_head h WHERE h.id = 1 FOR UPDATE
$$;
-- +goose StatementEnd

-- Every insert must extend the head; the head then advances.
-- +goose StatementBegin
CREATE FUNCTION platform_audit_log_append() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    h public.platform_audit_head%ROWTYPE;
BEGIN
    SELECT * INTO h FROM public.platform_audit_head WHERE id = 1 FOR UPDATE;
    IF NEW.seq <> h.seq + 1 OR NEW.prev_hash <> h.hash THEN
        RAISE EXCEPTION 'audit entry does not extend the chain head' USING ERRCODE = '40001';
    END IF;
    UPDATE public.platform_audit_head SET seq = NEW.seq, hash = NEW.hash WHERE id = 1;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION platform_audit_log_immutable() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'the audit log is append-only' USING ERRCODE = '42501';
END
$$;
-- +goose StatementEnd

CREATE TRIGGER platform_audit_log_append
    BEFORE INSERT ON platform_audit_log
    FOR EACH ROW EXECUTE FUNCTION platform_audit_log_append();
CREATE TRIGGER platform_audit_log_immutable
    BEFORE UPDATE OR DELETE ON platform_audit_log
    FOR EACH ROW EXECUTE FUNCTION platform_audit_log_immutable();
CREATE TRIGGER platform_audit_log_no_truncate
    BEFORE TRUNCATE ON platform_audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION platform_audit_log_immutable();
CREATE TRIGGER platform_audit_head_immutable
    BEFORE DELETE OR TRUNCATE ON platform_audit_head
    FOR EACH STATEMENT EXECUTE FUNCTION platform_audit_log_immutable();

-- Functions are executable by PUBLIC by default; restrict them.
REVOKE ALL ON FUNCTION platform_audit_lock_head() FROM PUBLIC;
REVOKE ALL ON FUNCTION platform_audit_log_append() FROM PUBLIC;
REVOKE ALL ON FUNCTION platform_audit_log_immutable() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_audit_lock_head() TO cp_app_rw;

GRANT SELECT, INSERT ON platform_audit_log TO cp_app_rw;
GRANT SELECT ON platform_audit_head TO cp_app_rw;
