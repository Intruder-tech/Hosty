-- Control-plane registry of organizations (tenants). Holds platform metadata
-- only; business data lives in each organization's dedicated database.
-- Used by tenant provisioning (Phase 1 unit 1.8).
--
-- Requires group role cp_app_rw (created by environment bootstrap).

-- +goose Up
CREATE TABLE organizations (
    id           uuid        PRIMARY KEY DEFAULT uuidv7(),
    slug         text        NOT NULL UNIQUE
                             CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{1,61}[a-z0-9])$'),
    display_name text        NOT NULL
                             CHECK (char_length(display_name) BETWEEN 1 AND 200),
    status       text        NOT NULL DEFAULT 'provisioning'
                             CHECK (status IN ('provisioning', 'active', 'suspended',
                                               'deprovisioning', 'deleted', 'failed')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

-- Runtime role: read, create and update. No DELETE: organizations are
-- retired through status changes, never removed by the application.
GRANT SELECT, INSERT, UPDATE ON organizations TO cp_app_rw;
