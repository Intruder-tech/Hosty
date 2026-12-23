-- Organization structure and memberships (unit 2.3): branches, departments
-- and each account's role in the organization. Roles and what they allow
-- are platform policy (internal/authz); this table only assigns them.
--
-- Every department belongs to a branch (a single clinic has one branch).
-- One membership per account: a role and, for scoped roles, the branch or
-- department it applies to. An account without a membership holds no role
-- and is denied everything. The runtime role reads; invitations (unit 2.4)
-- and role assignment (unit 2.6) add the writes they need.

-- +goose Up
CREATE TABLE branches (
    id         uuid        PRIMARY KEY DEFAULT uuidv7(),
    name       text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200 AND name !~ '[[:cntrl:]]'),
    status     text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX branches_name_key ON branches (lower(name));

CREATE TABLE departments (
    id         uuid        PRIMARY KEY DEFAULT uuidv7(),
    branch_id  uuid        NOT NULL REFERENCES branches (id),
    name       text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200 AND name !~ '[[:cntrl:]]'),
    status     text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    -- Lets memberships reference a department together with its branch.
    UNIQUE (id, branch_id)
);
CREATE UNIQUE INDEX departments_name_key ON departments (branch_id, lower(name));

CREATE TABLE memberships (
    user_id       uuid        PRIMARY KEY REFERENCES users (id),
    role          text        NOT NULL CHECK (role IN
                              ('owner', 'admin', 'branch_admin', 'department_manager', 'employee', 'customer')),
    branch_id     uuid        REFERENCES branches (id),
    department_id uuid,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    -- A department membership also names the department's own branch, so
    -- the two scopes cannot disagree.
    FOREIGN KEY (department_id, branch_id) REFERENCES departments (id, branch_id),
    CHECK (department_id IS NULL OR branch_id IS NOT NULL),
    CHECK (CASE role
        WHEN 'branch_admin'       THEN branch_id IS NOT NULL AND department_id IS NULL
        WHEN 'department_manager' THEN department_id IS NOT NULL
        WHEN 'employee'           THEN true
        ELSE branch_id IS NULL AND department_id IS NULL
    END)
);
CREATE INDEX memberships_branch_idx ON memberships (branch_id);
CREATE INDEX memberships_department_idx ON memberships (department_id);

-- +goose StatementBegin
DO $$
DECLARE
    app text := current_database() || '_app';
BEGIN
    EXECUTE format('GRANT SELECT ON branches, departments, memberships TO %I', app);
END
$$;
-- +goose StatementEnd
