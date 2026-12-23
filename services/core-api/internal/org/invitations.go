package org

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/authz"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/identity"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/invitation"
)

const maxBodyBytes = 4 << 10

// invitationResource is an invitation as authz sees it: its scope, from
// the request (create) or from storage (read, revoke).
func invitationResource(orgID, id string, branch, dept *string) authz.Resource {
	attrs := map[string]string{}
	if branch != nil && *branch != "" {
		attrs["branch_id"] = *branch
	}
	if dept != nil && *dept != "" {
		attrs["department_id"] = *dept
	}
	return authz.Resource{Type: "invitation", ID: id, OrgID: orgID, Attrs: attrs}
}

// mayGrant applies the role ceiling: the caller may grant role only if one
// of their roles outranks it (owners may grant any role).
func mayGrant(p authz.Principal, role string) bool {
	for _, held := range p.Roles {
		if authz.OrgRoleCeiling(held, role) {
			return true
		}
	}
	return false
}

// decideGrant authorizes action on res for a grant of role (an empty role
// skips the ceiling). A refusal is logged and recorded in the
// organization's chain; its reason picks the response (authz.WriteDenied).
// The ceiling is checked before freshness, so nobody is asked to verify
// again for a role they could not grant anyway.
func (s *Service) decideGrant(ctx context.Context, p authz.Principal, action authz.Action, res authz.Resource, role string) (authz.Reason, error) {
	d, err := s.az.Authorize(ctx, p, action, res)
	if err != nil {
		return "", err
	}
	reason := d.Reason
	if (d.Allow || d.Reason == authz.StaleAuthentication) && role != "" && !mayGrant(p, role) {
		d.Allow, reason = false, "role_ceiling"
	}
	if d.Allow {
		return authz.Allowed, nil
	}
	s.logger.InfoContext(ctx, "authz denied", "action", string(action), "reason", string(reason),
		"principal_id", p.ID, "org_id", p.OrgID, "resource_type", res.Type, "resource_id", res.ID)
	_ = tenantDenials{s}.Record(ctx, audit.Entry{
		ActorType: p.Kind, ActorID: p.ID, Action: "authz.access.denied", Outcome: audit.Denied,
		TargetType: res.Type, TargetID: res.ID,
		Details: map[string]string{"action": string(action), "reason": string(reason), "org_id": p.OrgID, "role": role},
	})
	return reason, nil
}

type issuedResponse struct {
	Invitation invitation.Issued `json:"invitation"`
	Token      string            `json:"token"` // shown once
}

func (s *Service) createInvitation(w http.ResponseWriter, r *http.Request) {
	p, _ := Principal(r)
	ctx := r.Context()
	var req invitation.Request
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "body must be one JSON object with email, role, branch_id and department_id")
		return
	}
	if err := req.Normalize(); err != nil {
		writeInvitationError(w, r, err)
		return
	}
	reason, err := s.decideGrant(ctx, p, authz.OrgInvitationsCreate, invitationResource(p.OrgID, "", &req.BranchID, &req.DepartmentID), req.Role)
	if err != nil {
		httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	if reason != authz.Allowed {
		authz.WriteDenied(w, r, reason)
		return
	}
	var inv invitation.Issued
	err = s.withTenant(ctx, p, func(c *pgxpool.Conn) error {
		return pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
			var err error
			if inv, err = invitation.Insert(ctx, tx, p.OrgID, req, p.ID, s.invitationTTL); err != nil {
				return err
			}
			_, err = audit.TenantChain(p.OrgID).Append(ctx, tx, audit.Entry{
				ActorType: audit.ActorOrgUser, ActorID: p.ID, IP: identity.ClientIP(r),
				Action: "identity.invitation.created", Outcome: audit.Success,
				TargetType: "invitation", TargetID: inv.ID, Details: map[string]string{"role": inv.Role},
			})
			return err
		})
	})
	if err != nil {
		s.writeInvitationFailure(w, r, err)
		return
	}
	writeJSONStatus(w, http.StatusCreated, issuedResponse{Invitation: inv, Token: inv.Token})
}

type invitationView struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	Role         string    `json:"role"`
	BranchID     *string   `json:"branch_id"`
	DepartmentID *string   `json:"department_id"`
	Status       string    `json:"status"`
	IssuedByType string    `json:"issued_by_type"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

const invitationColumns = `id::text, email, role, branch_id::text, department_id::text,
	CASE WHEN accepted_at IS NOT NULL THEN 'accepted'
	     WHEN revoked_at IS NOT NULL THEN 'revoked'
	     WHEN expires_at <= now() THEN 'expired'
	     ELSE 'pending' END,
	issued_by_type, created_at, expires_at`

func scanInvitation(row pgx.Row, v *invitationView) error {
	err := row.Scan(&v.ID, &v.Email, &v.Role, &v.BranchID, &v.DepartmentID, &v.Status, &v.IssuedByType, &v.CreatedAt, &v.ExpiresAt)
	v.CreatedAt, v.ExpiresAt = v.CreatedAt.UTC(), v.ExpiresAt.UTC()
	return err
}

func listInvitations(ctx context.Context, c *pgxpool.Conn, orgID, after string, limit int) ([]item, error) {
	rows, err := c.Query(ctx, `SELECT `+invitationColumns+` FROM invitations
		 WHERE $1 = '' OR id > $1::uuid ORDER BY id LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (item, error) {
		var v invitationView
		if err := scanInvitation(row, &v); err != nil {
			return item{}, err
		}
		return item{view: v, res: invitationResource(orgID, v.ID, v.BranchID, v.DepartmentID)}, nil
	})
}

var (
	errNotPending = errors.New("org: invitation is not pending")
	errDenied     = errors.New("org: denied")
)

func (s *Service) revokeInvitation(w http.ResponseWriter, r *http.Request) {
	p, _ := Principal(r)
	ctx := r.Context()
	id := chi.URLParam(r, "id")
	if !uuidPattern.MatchString(id) {
		httpserver.WriteProblem(w, r, http.StatusNotFound, "invitation not found")
		return
	}
	var v invitationView
	var res authz.Resource
	err := s.withTenant(ctx, p, func(c *pgxpool.Conn) error {
		return pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
			if err := scanInvitation(tx.QueryRow(ctx, `SELECT `+invitationColumns+` FROM invitations WHERE id = $1 FOR UPDATE`, id), &v); err != nil {
				return err
			}
			res = invitationResource(p.OrgID, v.ID, v.BranchID, v.DepartmentID)
			d, err := s.az.Authorize(ctx, p, authz.OrgInvitationsRevoke, res)
			if err != nil {
				return err
			}
			if !d.Allow || !mayGrant(p, v.Role) {
				return errDenied
			}
			if v.Status != "pending" {
				return errNotPending
			}
			if _, err := tx.Exec(ctx, `UPDATE invitations SET revoked_at = now() WHERE id = $1`, id); err != nil {
				return err
			}
			v.Status = "revoked"
			_, err = audit.TenantChain(p.OrgID).Append(ctx, tx, audit.Entry{
				ActorType: audit.ActorOrgUser, ActorID: p.ID, IP: identity.ClientIP(r),
				Action: "identity.invitation.revoked", Outcome: audit.Success,
				TargetType: "invitation", TargetID: id, Details: map[string]string{"role": v.Role},
			})
			return err
		})
	})
	switch {
	case errors.Is(err, errDenied):
		// Decided again after the transaction ended, which records the
		// refusal on its own connection.
		reason, derr := s.decideGrant(ctx, p, authz.OrgInvitationsRevoke, res, v.Role)
		if derr != nil {
			httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		authz.WriteDenied(w, r, reason)
	case errors.Is(err, pgx.ErrNoRows):
		httpserver.WriteProblem(w, r, http.StatusNotFound, "invitation not found")
	case errors.Is(err, errNotPending):
		httpserver.WriteProblem(w, r, http.StatusConflict, "invitation is no longer pending")
	case err != nil:
		s.logger.ErrorContext(ctx, "invitation revoke failed", "organization_id", p.OrgID, "error", err.Error())
		httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
	default:
		writeJSONStatus(w, http.StatusOK, v)
	}
}

func writeInvitationError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, invitation.ErrInvalidEmail):
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "email must be an address of 3-254 characters")
	case errors.Is(err, invitation.ErrInvalidRole):
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "role must be one of owner, admin, branch_admin, department_manager, employee, customer")
	default:
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "branch_id and department_id must name an existing branch and one of its departments, as the role requires")
	}
}

func (s *Service) writeInvitationFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, invitation.ErrInvalidEmail), errors.Is(err, invitation.ErrInvalidRole), errors.Is(err, invitation.ErrInvalidScope):
		writeInvitationError(w, r, err)
	case errors.Is(err, invitation.ErrAccountExists):
		httpserver.WriteProblem(w, r, http.StatusConflict, "an account with this email already exists")
	default:
		s.logger.ErrorContext(r.Context(), "invitation failed", "error", err.Error())
		httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
	}
}

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
