-- Tenant migration set, applied to every tenant database by the tenant
-- provisioner as the tenant's owner role (unit 1.8).
--
-- Conventions for this set: the tenant runtime role is named
-- current_database() || '_app'; grant to it with dynamic SQL (format %I),
-- since role names differ per tenant. Never grant to PUBLIC.
--
-- tenant_identity records which organization the database belongs to. The
-- id comes from the database name (t_<32 hex digits> = the organization's
-- UUID), so it cannot disagree with the control plane. Connection routing
-- (unit 1.9) checks it on every new connection.

-- +goose Up
CREATE TABLE tenant_identity (
    singleton       boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
    organization_id uuid        NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);

INSERT INTO tenant_identity (organization_id)
VALUES (substring(current_database() FROM '^t_([0-9a-f]{32})$')::uuid);

-- +goose StatementBegin
CREATE FUNCTION tenant_identity_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'tenant_identity is immutable' USING ERRCODE = '42501';
END
$$;
-- +goose StatementEnd

CREATE TRIGGER tenant_identity_immutable
    BEFORE UPDATE OR DELETE ON tenant_identity
    FOR EACH ROW EXECUTE FUNCTION tenant_identity_immutable();
CREATE TRIGGER tenant_identity_no_truncate
    BEFORE TRUNCATE ON tenant_identity
    FOR EACH STATEMENT EXECUTE FUNCTION tenant_identity_immutable();

-- +goose StatementBegin
DO $$
BEGIN
    EXECUTE format('GRANT SELECT ON tenant_identity TO %I', current_database() || '_app');
END
$$;
-- +goose StatementEnd
