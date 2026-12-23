package org

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/authz"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/identity"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/invitation"
)

// Sessions ends an account's live sessions; *identity.OrgService
// implements it.
type Sessions interface {
	RevokeUserSessions(ctx context.Context, orgID, userID string) (int64, error)
}

// deniedError carries what a refused administration request was decided
// on, so the refusal can be recorded after the transaction ends.
type deniedError struct {
	res  authz.Resource
	role string
}

func (deniedError) Error() string { return "org: denied" }

var errSelf = errors.New("org: cannot administer your own account")

func memberResource(orgID, id string, branch, dept *string) authz.Resource {
	r := invitationResource(orgID, id, branch, dept)
	r.Type = "member"
	return r
}

// decideMember authorizes org.members.manage on res for a member holding
// (or being given) role; the role ceiling applies to any non-empty role.
func (s *Service) decideMember(ctx context.Context, p authz.Principal, res authz.Resource, role string) error {
	d, err := s.az.Authorize(ctx, p, authz.OrgMembersManage, res)
	if err != nil {
		return err
	}
	if !d.Allow || (role != "" && !mayGrant(p, role)) {
		return deniedError{res: res, role: role}
	}
	return nil
}

// adminOp changes the locked member v in tx. It returns the audit action
// and details, and whether the member's sessions must end.
type adminOp func(ctx context.Context, tx pgx.Tx, p authz.Principal, v *memberView) (action string, details map[string]string, endSessions bool, err error)

// administer runs op on member {id} for the caller: never on themselves,
// only within org.members.manage for the member's current scope and the
// role ceiling for their current role, recorded in the organization's
// chain. Sessions end before the change commits, so it never commits while
// the member keeps a session (if the commit then fails, the member only has
// to sign in again), and once more after it commits, for a sign-in that
// read the old state in between.
func (s *Service) administer(op adminOp) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, _ := Principal(r)
		ctx := r.Context()
		id := chi.URLParam(r, "id")
		if !uuidPattern.MatchString(id) {
			httpserver.WriteProblem(w, r, http.StatusNotFound, "member not found")
			return
		}
		if id == p.ID {
			s.writeAdminError(w, r, p, errSelf)
			return
		}
		var v memberView
		endSessions := false
		err := s.withTenant(ctx, p, func(c *pgxpool.Conn) error {
			return pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
				// Locking the account serializes administration of one member.
				err := tx.QueryRow(ctx, `
					SELECT u.id::text, u.email, u.status, m.role, m.branch_id::text, m.department_id::text
					  FROM users u LEFT JOIN memberships m ON m.user_id = u.id
					 WHERE u.id = $1 FOR UPDATE OF u`, id).
					Scan(&v.ID, &v.Email, &v.Status, &v.Role, &v.BranchID, &v.DepartmentID)
				if err != nil {
					return err
				}
				role := ""
				if v.Role != nil {
					role = *v.Role
				}
				if err := s.decideMember(ctx, p, memberResource(p.OrgID, v.ID, v.BranchID, v.DepartmentID), role); err != nil {
					return err
				}
				action, details, end, err := op(ctx, tx, p, &v)
				if err != nil {
					return err
				}
				endSessions = end
				if _, err := audit.TenantChain(p.OrgID).Append(ctx, tx, audit.Entry{
					ActorType: audit.ActorOrgUser, ActorID: p.ID, IP: identity.ClientIP(r),
					Action: action, Outcome: audit.Success, TargetType: "user", TargetID: v.ID, Details: details,
				}); err != nil {
					return err
				}
				if endSessions {
					if _, err := s.sessions.RevokeUserSessions(ctx, p.OrgID, v.ID); err != nil {
						return err
					}
				}
				return nil
			})
		})
		if err != nil {
			s.writeAdminError(w, r, p, err)
			return
		}
		if endSessions {
			if _, err := s.sessions.RevokeUserSessions(ctx, p.OrgID, v.ID); err != nil {
				s.logger.ErrorContext(ctx, "member sessions not ended after commit", "organization_id", p.OrgID, "user_id", v.ID, "error", err.Error())
				httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
				return
			}
		}
		writeJSONStatus(w, http.StatusOK, v)
	}
}

func (s *Service) writeAdminError(w http.ResponseWriter, r *http.Request, p authz.Principal, err error) {
	var denied deniedError
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &denied):
		// Decided again outside the transaction, which records the refusal
		// (with reason role_ceiling when only the ceiling refused).
		if _, derr := s.decideGrant(r.Context(), p, authz.OrgMembersManage, denied.res, denied.role); derr != nil {
			httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		httpserver.WriteProblem(w, r, http.StatusForbidden, "forbidden")
	case errors.Is(err, pgx.ErrNoRows):
		httpserver.WriteProblem(w, r, http.StatusNotFound, "member not found")
	case errors.Is(err, errSelf):
		httpserver.WriteProblem(w, r, http.StatusConflict, "you cannot administer your own account")
	case errors.As(err, &pgErr) && pgErr.Code == "HT001":
		httpserver.WriteProblem(w, r, http.StatusConflict, "the organization must keep an active owner")
	case errors.As(err, &pgErr) && (pgErr.Code == "23503" || pgErr.Code == "23514"):
		writeInvitationError(w, r, invitation.ErrInvalidScope)
	default:
		s.logger.ErrorContext(r.Context(), "member administration failed", "organization_id", p.OrgID, "error", err.Error())
		httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
	}
}

type roleChange struct {
	Role         string `json:"role"`
	BranchID     string `json:"branch_id"`
	DepartmentID string `json:"department_id"`
}

func (s *Service) changeRole(w http.ResponseWriter, r *http.Request) {
	var in roleChange
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "body must be one JSON object with role, branch_id and department_id")
		return
	}
	if !slices.Contains(invitation.Roles, in.Role) {
		writeInvitationError(w, r, invitation.ErrInvalidRole)
		return
	}
	for _, id := range []string{in.BranchID, in.DepartmentID} {
		if id != "" && !uuidPattern.MatchString(id) {
			writeInvitationError(w, r, invitation.ErrInvalidScope)
			return
		}
	}
	s.administer(func(ctx context.Context, tx pgx.Tx, p authz.Principal, v *memberView) (string, map[string]string, bool, error) {
		// The new role and scope must be within the caller's reach too.
		if err := s.decideMember(ctx, p, memberResource(p.OrgID, v.ID, &in.BranchID, &in.DepartmentID), in.Role); err != nil {
			return "", nil, false, err
		}
		var old *string
		if err := tx.QueryRow(ctx, `SELECT admin_set_membership($1, $2, NULLIF($3, '')::uuid, NULLIF($4, '')::uuid)`,
			v.ID, in.Role, in.BranchID, in.DepartmentID).Scan(&old); err != nil {
			return "", nil, false, err
		}
		from := "none"
		if old != nil {
			from = *old
		}
		v.Role = &in.Role
		v.BranchID, v.DepartmentID = nilIfEmpty(in.BranchID), nilIfEmpty(in.DepartmentID)
		return "identity.member.role_changed", map[string]string{"from": from, "to": in.Role}, false, nil
	})(w, r)
}

func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// setStatus disables or enables the account; disabling ends its sessions.
func (s *Service) setStatus(status, action string) http.HandlerFunc {
	return s.administer(func(ctx context.Context, tx pgx.Tx, _ authz.Principal, v *memberView) (string, map[string]string, bool, error) {
		var changed bool
		if err := tx.QueryRow(ctx, `SELECT admin_set_user_status($1, $2)`, v.ID, status).Scan(&changed); err != nil {
			return "", nil, false, err
		}
		v.Status = status
		return action, map[string]string{"changed": boolString(changed)}, status == "disabled", nil
	})
}

// resetMFA removes the member's authenticator and unused recovery codes and
// ends their sessions; they enroll again at their next sign-in.
func (s *Service) resetMFA(w http.ResponseWriter, r *http.Request) {
	s.administer(func(ctx context.Context, tx pgx.Tx, _ authz.Principal, v *memberView) (string, map[string]string, bool, error) {
		var had bool
		if err := tx.QueryRow(ctx, `SELECT admin_reset_mfa($1)`, v.ID).Scan(&had); err != nil {
			return "", nil, false, err
		}
		return "identity.member.mfa_reset", map[string]string{"had_factors": boolString(had)}, true, nil
	})(w, r)
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
