-- Invitations (unit 2.4): the only way an account is created. An invitation
-- names an email, a role and its scope; its token is 256 random bits plus
-- the organization id, of which only the SHA-256 is stored. Accepting it
-- (accept_invitation) creates the account and its membership and marks the
-- invitation used, in one statement, as the schema owner: the runtime role
-- still cannot insert accounts or memberships itself.
--
-- An invitation is final once accepted or revoked; the trigger refuses any
-- later change and any change to what it grants.

-- +goose Up
CREATE TABLE invitations (
    id               uuid        PRIMARY KEY DEFAULT uuidv7(),
    email            text        NOT NULL
                                 CHECK (email = lower(email)
                                        AND char_length(email) BETWEEN 3 AND 254
                                        AND position('@' IN email) > 1
                                        AND email !~ '[[:cntrl:][:space:]]'),
    role             text        NOT NULL CHECK (role IN
                                 ('owner', 'admin', 'branch_admin', 'department_manager', 'employee', 'customer')),
    branch_id        uuid        REFERENCES branches (id),
    department_id    uuid,
    token_hash       bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    issued_by_type   text        NOT NULL CHECK (issued_by_type IN ('platform_admin', 'org_user')),
    issued_by        text        NOT NULL CHECK (char_length(issued_by) BETWEEN 1 AND 64),
    created_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz NOT NULL,
    accepted_at      timestamptz,
    accepted_user_id uuid        REFERENCES users (id),
    revoked_at       timestamptz,
    -- The same scope rules as memberships.
    FOREIGN KEY (department_id, branch_id) REFERENCES departments (id, branch_id),
    CHECK (department_id IS NULL OR branch_id IS NOT NULL),
    CHECK (CASE role
        WHEN 'branch_admin'       THEN branch_id IS NOT NULL AND department_id IS NULL
        WHEN 'department_manager' THEN department_id IS NOT NULL
        WHEN 'employee'           THEN true
        ELSE branch_id IS NULL AND department_id IS NULL
    END),
    CHECK (expires_at > created_at),
    CHECK ((accepted_at IS NULL) = (accepted_user_id IS NULL)),
    CHECK (accepted_at IS NULL OR revoked_at IS NULL)
);
CREATE INDEX invitations_pending_idx ON invitations (email) WHERE accepted_at IS NULL AND revoked_at IS NULL;

-- +goose StatementBegin
CREATE FUNCTION invitations_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.accepted_at IS NOT NULL OR OLD.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'an accepted or revoked invitation cannot be changed' USING ERRCODE = '42501';
    END IF;
    IF (NEW.id, NEW.email, NEW.role, NEW.branch_id, NEW.department_id, NEW.token_hash,
        NEW.issued_by_type, NEW.issued_by, NEW.created_at, NEW.expires_at)
       IS DISTINCT FROM
       (OLD.id, OLD.email, OLD.role, OLD.branch_id, OLD.department_id, OLD.token_hash,
        OLD.issued_by_type, OLD.issued_by, OLD.created_at, OLD.expires_at) THEN
        RAISE EXCEPTION 'what an invitation grants cannot be changed' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER invitations_guard
    BEFORE UPDATE ON invitations
    FOR EACH ROW EXECUTE FUNCTION invitations_guard();

-- accept_invitation consumes a pending, unexpired invitation (by token
-- hash) and creates its account and membership. It returns no row when
-- there is no such invitation, and fails with unique_violation when the
-- email already has an account (the invitation stays pending).
-- +goose StatementBegin
CREATE FUNCTION accept_invitation(p_token_hash bytea, p_password_hash text)
    RETURNS TABLE (new_user_id uuid, accepted_invitation_id uuid, granted_role text)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    inv invitations%ROWTYPE;
    uid uuid;
BEGIN
    SELECT * INTO inv FROM invitations
     WHERE token_hash = p_token_hash
       AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    INSERT INTO users (email, password_hash) VALUES (inv.email, p_password_hash) RETURNING id INTO uid;
    INSERT INTO memberships (user_id, role, branch_id, department_id)
         VALUES (uid, inv.role, inv.branch_id, inv.department_id);
    UPDATE invitations SET accepted_at = now(), accepted_user_id = uid WHERE id = inv.id;
    RETURN QUERY SELECT uid, inv.id, inv.role;
END
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION invitations_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION accept_invitation(bytea, text) FROM PUBLIC;

-- +goose StatementBegin
DO $$
DECLARE
    app text := current_database() || '_app';
BEGIN
    EXECUTE format('GRANT SELECT, INSERT, UPDATE (revoked_at) ON invitations TO %I', app);
    EXECUTE format('GRANT EXECUTE ON FUNCTION accept_invitation(bytea, text) TO %I', app);
END
$$;
-- +goose StatementEnd
