-- The organization's tamper-evident audit log (ADR-015, unit 2.5): an
-- append-only hash chain in the tenant database, with the same shape and
-- encoding as the platform chain (control-plane migration 00005). The
-- genesis hash, H(0), is SHA-256 of 'hosty-tenant-audit-v1:' and the
-- organization id, so entries copied from another organization's chain do
-- not verify. core-api anchors the head in the control plane
-- (tenant_audit_anchors), where the tenant's roles cannot write.
--
-- The runtime role may append and read; it cannot update, delete or
-- truncate entries or move the head. Functions are owned by the tenant's
-- owner role.

-- +goose Up
CREATE TABLE audit_log (
    seq         bigint      PRIMARY KEY CHECK (seq > 0),
    occurred_at timestamptz NOT NULL,
    actor_type  text        NOT NULL CHECK (actor_type IN ('org_user', 'platform_admin', 'anonymous', 'operator', 'system')),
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
CREATE INDEX audit_log_actor ON audit_log (actor_type, actor_id, seq);
CREATE INDEX audit_log_target ON audit_log (target_type, target_id, seq);

CREATE TABLE audit_head (
    id   smallint PRIMARY KEY CHECK (id = 1),
    seq  bigint   NOT NULL CHECK (seq >= 0),
    hash bytea    NOT NULL CHECK (octet_length(hash) = 32)
);
INSERT INTO audit_head (id, seq, hash)
SELECT 1, 0, sha256(convert_to('hosty-tenant-audit-v1:' || organization_id::text, 'UTF8'))
  FROM tenant_identity;

-- +goose StatementBegin
DO $$
BEGIN
    IF (SELECT count(*) FROM audit_head) <> 1 THEN
        RAISE EXCEPTION 'audit_head needs exactly one tenant_identity row';
    END IF;
END
$$;
-- +goose StatementEnd

-- Lock the head for the rest of the transaction and return it with the
-- database clock, so appends are serialized and timestamped by one source.
-- +goose StatementBegin
CREATE FUNCTION audit_lock_head(OUT seq bigint, OUT hash bytea, OUT ts timestamptz)
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT h.seq, h.hash, clock_timestamp() FROM public.audit_head h WHERE h.id = 1 FOR UPDATE
$$;
-- +goose StatementEnd

-- Every insert must extend the head; the head then advances.
-- +goose StatementBegin
CREATE FUNCTION audit_log_append() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    h public.audit_head%ROWTYPE;
BEGIN
    SELECT * INTO h FROM public.audit_head WHERE id = 1 FOR UPDATE;
    IF NEW.seq <> h.seq + 1 OR NEW.prev_hash <> h.hash THEN
        RAISE EXCEPTION 'audit entry does not extend the chain head' USING ERRCODE = '40001';
    END IF;
    UPDATE public.audit_head SET seq = NEW.seq, hash = NEW.hash WHERE id = 1;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION audit_log_immutable() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'the audit log is append-only' USING ERRCODE = '42501';
END
$$;
-- +goose StatementEnd

CREATE TRIGGER audit_log_append
    BEFORE INSERT ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_append();
CREATE TRIGGER audit_log_immutable
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();
CREATE TRIGGER audit_head_immutable
    BEFORE DELETE OR TRUNCATE ON audit_head
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

-- Functions are executable by PUBLIC by default; restrict them.
REVOKE ALL ON FUNCTION audit_lock_head() FROM PUBLIC;
REVOKE ALL ON FUNCTION audit_log_append() FROM PUBLIC;
REVOKE ALL ON FUNCTION audit_log_immutable() FROM PUBLIC;

-- +goose StatementBegin
DO $$
DECLARE
    app text := current_database() || '_app';
BEGIN
    EXECUTE format('GRANT EXECUTE ON FUNCTION audit_lock_head() TO %I', app);
    EXECUTE format('GRANT SELECT, INSERT ON audit_log TO %I', app);
    EXECUTE format('GRANT SELECT ON audit_head TO %I', app);
END
$$;
-- +goose StatementEnd
