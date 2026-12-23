-- Anchors of the per-organization audit chains (ADR-015, unit 2.5).
--
-- core-api verifies each organization's chain from its last anchor and
-- records the new head here. The tenant's own roles cannot reach this
-- database, so rewriting a tenant chain, even with the tenant owner role,
-- no longer matches its anchors. Rows are append-only: the runtime role may
-- insert and read, and no role may update, delete or truncate them.

-- +goose Up
CREATE TABLE tenant_audit_anchors (
    organization_id uuid        NOT NULL REFERENCES organizations (id),
    seq             bigint      NOT NULL CHECK (seq > 0),
    hash            bytea       NOT NULL CHECK (octet_length(hash) = 32),
    recorded_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, seq)
);

-- +goose StatementBegin
CREATE FUNCTION tenant_audit_anchors_immutable() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'tenant audit anchors are append-only' USING ERRCODE = '42501';
END
$$;
-- +goose StatementEnd

CREATE TRIGGER tenant_audit_anchors_immutable
    BEFORE UPDATE OR DELETE ON tenant_audit_anchors
    FOR EACH ROW EXECUTE FUNCTION tenant_audit_anchors_immutable();
CREATE TRIGGER tenant_audit_anchors_no_truncate
    BEFORE TRUNCATE ON tenant_audit_anchors
    FOR EACH STATEMENT EXECUTE FUNCTION tenant_audit_anchors_immutable();

REVOKE ALL ON FUNCTION tenant_audit_anchors_immutable() FROM PUBLIC;

GRANT SELECT, INSERT ON tenant_audit_anchors TO cp_app_rw;
