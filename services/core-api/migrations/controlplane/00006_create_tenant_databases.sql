-- Tenant database registry (unit 1.8): which database and roles belong to an
-- organization, and the state of its provisioning and tenant migrations.
--
-- Names are derived from the organization id and enforced here, so no
-- runtime write can point an organization at another tenant's database.
-- The runtime role may only update status columns.

-- +goose Up
CREATE TABLE tenant_databases (
    organization_id   uuid        PRIMARY KEY REFERENCES organizations (id),
    cluster           text        NOT NULL CHECK (cluster ~ '^[a-z][a-z0-9_-]{0,62}$'),
    database_name     text        NOT NULL UNIQUE,
    owner_role        text        NOT NULL UNIQUE,
    app_role          text        NOT NULL UNIQUE,
    secret_path       text        NOT NULL UNIQUE,
    migration_version bigint      NOT NULL DEFAULT 0 CHECK (migration_version >= 0),
    migration_status  text        NOT NULL DEFAULT 'pending'
                                  CHECK (migration_status IN ('pending', 'running', 'succeeded', 'failed')),
    attempts          integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error        text        CHECK (char_length(last_error) <= 500),
    provisioned_at    timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT tenant_databases_names CHECK (
        database_name = 't_' || replace(organization_id::text, '-', '')
        AND owner_role = database_name || '_owner'
        AND app_role = database_name || '_app'
        AND secret_path = 'tenants/' || organization_id::text || '/db'
    )
);

CREATE INDEX organizations_status_idx ON organizations (status);

GRANT SELECT, INSERT ON tenant_databases TO cp_app_rw;
GRANT UPDATE (migration_version, migration_status, attempts, last_error, provisioned_at, updated_at)
    ON tenant_databases TO cp_app_rw;
