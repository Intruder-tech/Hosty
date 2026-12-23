-- Member administration (unit 2.6a): changing a member's role and scope,
-- disabling and enabling accounts, and resetting a member's second factor.
-- Each is a SECURITY DEFINER function, so the runtime role still cannot
-- update accounts or memberships, or delete factors, directly. Who may call
-- them for whom is decided by the application (org.members.manage and the
-- role ceiling); the functions keep the rule that must hold whatever the
-- caller: an organization always keeps at least one active owner.
--
-- A refusal by that rule raises SQLSTATE HT001.

-- +goose Up
-- +goose StatementBegin
CREATE FUNCTION admin_set_membership(p_user uuid, p_role text, p_branch uuid, p_department uuid)
    RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    old_role text;
BEGIN
    -- Lock the owners first, so concurrent changes count them one at a time.
    PERFORM 1 FROM memberships WHERE role = 'owner' FOR UPDATE;
    SELECT role INTO old_role FROM memberships WHERE user_id = p_user FOR UPDATE;
    IF old_role = 'owner' AND p_role <> 'owner' AND (
        SELECT count(*) FROM memberships m JOIN users u ON u.id = m.user_id
         WHERE m.role = 'owner' AND u.status = 'active' AND m.user_id <> p_user) = 0 THEN
        RAISE EXCEPTION 'the organization must keep an active owner' USING ERRCODE = 'HT001';
    END IF;
    INSERT INTO memberships (user_id, role, branch_id, department_id)
         VALUES (p_user, p_role, p_branch, p_department)
    ON CONFLICT (user_id) DO UPDATE
        SET role = EXCLUDED.role, branch_id = EXCLUDED.branch_id,
            department_id = EXCLUDED.department_id, updated_at = now();
    RETURN old_role;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION admin_set_user_status(p_user uuid, p_status text)
    RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    PERFORM 1 FROM memberships WHERE role = 'owner' FOR UPDATE;
    IF p_status = 'disabled' AND EXISTS (SELECT 1 FROM memberships WHERE user_id = p_user AND role = 'owner') AND (
        SELECT count(*) FROM memberships m JOIN users u ON u.id = m.user_id
         WHERE m.role = 'owner' AND u.status = 'active' AND m.user_id <> p_user) = 0 THEN
        RAISE EXCEPTION 'the organization must keep an active owner' USING ERRCODE = 'HT001';
    END IF;
    UPDATE users SET status = p_status, updated_at = now() WHERE id = p_user AND status <> p_status;
    RETURN FOUND;
END
$$;
-- +goose StatementEnd

-- admin_reset_mfa removes the member's authenticator and revokes their
-- unused recovery codes, so they enroll again at their next sign-in.
-- +goose StatementBegin
CREATE FUNCTION admin_reset_mfa(p_user uuid)
    RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    had_totp boolean;
BEGIN
    DELETE FROM user_totp WHERE user_id = p_user;
    had_totp := FOUND;
    UPDATE user_recovery_codes SET revoked_at = now()
     WHERE user_id = p_user AND used_at IS NULL AND revoked_at IS NULL;
    RETURN had_totp OR FOUND;
END
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION admin_set_membership(uuid, text, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION admin_set_user_status(uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION admin_reset_mfa(uuid) FROM PUBLIC;

-- +goose StatementBegin
DO $$
DECLARE
    app text := current_database() || '_app';
BEGIN
    EXECUTE format('GRANT EXECUTE ON FUNCTION admin_set_membership(uuid, text, uuid, uuid) TO %I', app);
    EXECUTE format('GRANT EXECUTE ON FUNCTION admin_set_user_status(uuid, text) TO %I', app);
    EXECUTE format('GRANT EXECUTE ON FUNCTION admin_reset_mfa(uuid) TO %I', app);
END
$$;
-- +goose StatementEnd
