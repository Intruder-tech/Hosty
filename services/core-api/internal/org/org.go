// Package org serves an organization's structure and memberships (unit
// 2.3): branches, departments and each account's role, from the
// organization's own database (tenant migration 00005). It builds the
// org-realm principal that every organization route is authorized with.
//
// The principal's organization and account come from the session
// (identity.OrgService); its role and scope come from the membership row.
// Nothing about either is taken from the request.
package org

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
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

// Tenants hands out connections to the principal's organization database;
// *tenancy.Router implements it.
type Tenants interface {
	Acquire(ctx context.Context, p authz.Principal) (*pgxpool.Conn, error)
}

// Service serves the organization routes.
type Service struct {
	tenants       Tenants
	az            authz.Lister
	enf           *authz.Enforcer
	sessions      Sessions
	invitationTTL time.Duration
	logger        *slog.Logger
}

// New returns a Service. Denied requests are recorded in the
// organization's own audit chain; sessions ends a member's sessions when
// they are disabled or their second factor is reset.
func New(tenants Tenants, az authz.Lister, sessions Sessions, logger *slog.Logger) *Service {
	s := &Service{tenants: tenants, az: az, sessions: sessions, invitationTTL: invitation.DefaultTTL, logger: logger}
	s.enf = authz.NewEnforcer(az, Principal, logger).RecordDenials(tenantDenials{s})
	return s
}

type principalKey struct{}

// Principal is the authz.PrincipalFunc for organization routes: the
// principal LoadPrincipal attached.
func Principal(r *http.Request) (authz.Principal, bool) {
	p, ok := r.Context().Value(principalKey{}).(authz.Principal)
	return p, ok
}

// LoadPrincipal builds the org-realm principal from the session that
// identity.OrgService.RequireSession attached and the account's membership.
// A disabled account is refused (401); an account without a membership
// gets a principal without roles, which is denied everything.
func (s *Service) LoadPrincipal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ses, ok := identity.OrgSessionFromContext(r.Context())
		if !ok {
			httpserver.WriteProblem(w, r, http.StatusUnauthorized, "authentication required")
			return
		}
		p := ses.Principal()
		var active bool
		var role, branch, dept *string
		err := s.withTenant(r.Context(), p, func(c *pgxpool.Conn) error {
			return c.QueryRow(r.Context(), `
				SELECT u.status = 'active', m.role, m.branch_id::text, m.department_id::text
				  FROM users u LEFT JOIN memberships m ON m.user_id = u.id
				 WHERE u.id = $1`, p.ID).Scan(&active, &role, &branch, &dept)
		})
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			active = false
		case err != nil:
			s.logger.ErrorContext(r.Context(), "membership lookup failed", "organization_id", p.OrgID, "error", err.Error())
			httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		if !active {
			httpserver.WriteProblem(w, r, http.StatusUnauthorized, "authentication required")
			return
		}
		p.Attrs = map[string]string{}
		if role != nil {
			if name := authz.OrgRole(*role); name != "" {
				p.Roles = []string{name}
			}
		}
		if branch != nil {
			p.Attrs["branch_id"] = *branch
		}
		if dept != nil {
			p.Attrs["department_id"] = *dept
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	})
}

// Routes mounts the organization API behind authn (identity RequireSession
// and RequireMFA); LoadPrincipal runs after it:
//
//	GET /org/v1/authz/me        the caller's roles and unconditional permissions
//	GET /org/v1/authz/catalog   the organization catalog (org.authz_catalog.read)
//	GET /org/v1/branches        branches the caller may view
//	GET /org/v1/departments     departments the caller may view
//	GET /org/v1/members         members the caller may view
//	GET /org/v1/invitations     invitations the caller may view
//	POST /org/v1/invitations    invite someone within the caller's role and scope
//	POST /org/v1/invitations/{id}/revoke
func (s *Service) Routes(r chi.Router, authn func(http.Handler) http.Handler) {
	chain := func(h http.Handler) http.Handler { return authn(s.LoadPrincipal(h)) }
	s.enf.RoutesAt(r, "/org/v1/authz", authz.RealmOrg, authz.OrgCatalogRead, chain)
	r.Group(func(r chi.Router) {
		r.Use(chain)
		r.Get("/org/v1/branches", s.list(authz.OrgBranchesRead, "branches", listBranches))
		r.Get("/org/v1/departments", s.list(authz.OrgDepartmentsRead, "departments", listDepartments))
		r.Get("/org/v1/members", s.list(authz.OrgMembersRead, "members", listMembers))
		r.Get("/org/v1/invitations", s.list(authz.OrgInvitationsRead, "invitations", listInvitations))
		r.With(identity.CSRFGuard).Post("/org/v1/invitations", s.createInvitation)
		r.With(identity.CSRFGuard).Post("/org/v1/invitations/{id}/revoke", s.revokeInvitation)
		r.With(identity.CSRFGuard).Post("/org/v1/members/{id}/role", s.changeRole)
		r.With(identity.CSRFGuard).Post("/org/v1/members/{id}/disable", s.setStatus("disabled", "identity.member.disabled"))
		r.With(identity.CSRFGuard).Post("/org/v1/members/{id}/enable", s.setStatus("active", "identity.member.enabled"))
		r.With(identity.CSRFGuard).Post("/org/v1/members/{id}/mfa-reset", s.resetMFA)
	})
}

// item is a listed row: its JSON view and the resource it is authorized
// as (ids and scope from storage).
type item struct {
	view any
	res  authz.Resource
}

type lister func(ctx context.Context, c *pgxpool.Conn, orgID, after string, limit int) ([]item, error)

const (
	defaultPage = 50
	maxPage     = 200
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// list serves a page of rows, each authorized on its own: the caller sees
// only the rows the policy lets them view. A page can therefore hold fewer
// than limit rows; next is set whenever more rows may follow.
func (s *Service) list(action authz.Action, field string, load lister) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, _ := Principal(r)
		q := r.URL.Query()
		limit := defaultPage
		if v := q.Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > maxPage {
				httpserver.WriteProblem(w, r, http.StatusBadRequest, "limit must be between 1 and 200")
				return
			}
			limit = n
		}
		after := q.Get("after")
		if after != "" && !uuidPattern.MatchString(after) {
			httpserver.WriteProblem(w, r, http.StatusBadRequest, "after must be an id from an earlier page")
			return
		}
		var rows []item
		err := s.withTenant(r.Context(), p, func(c *pgxpool.Conn) error {
			var err error
			rows, err = load(r.Context(), c, p.OrgID, after, limit+1)
			return err
		})
		if err != nil {
			s.logger.ErrorContext(r.Context(), "organization list failed", "list", field, "organization_id", p.OrgID, "error", err.Error())
			httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		next := ""
		if len(rows) > limit {
			rows = rows[:limit]
			next = rows[limit-1].res.ID
		}
		views := []any{}
		for _, it := range rows {
			d, err := s.az.Authorize(r.Context(), p, action, it.res)
			if err != nil {
				httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
				return
			}
			if d.Allow {
				views = append(views, it.view)
			}
		}
		body := map[string]any{field: views}
		if next != "" {
			body["next"] = next
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(body)
	}
}

func (s *Service) withTenant(ctx context.Context, p authz.Principal, fn func(*pgxpool.Conn) error) error {
	conn, err := s.tenants.Acquire(ctx, p)
	if err != nil {
		return fmt.Errorf("org: organization database: %w", err)
	}
	defer conn.Release()
	return fn(conn)
}

// tenantDenials records denied organization requests in the
// organization's own chain.
type tenantDenials struct{ s *Service }

func (d tenantDenials) Record(ctx context.Context, e audit.Entry) error {
	orgID := e.Details["org_id"]
	p := authz.Principal{Realm: authz.RealmOrg, ID: e.ActorID, OrgID: orgID}
	err := d.s.withTenant(ctx, p, func(c *pgxpool.Conn) error {
		return pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
			_, err := audit.TenantChain(orgID).Append(ctx, tx, e)
			return err
		})
	})
	if err != nil {
		d.s.logger.ErrorContext(ctx, "audit record failed", "action", e.Action, "organization_id", orgID, "error", err.Error())
	}
	return err
}

type branchView struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

func listBranches(ctx context.Context, c *pgxpool.Conn, orgID, after string, limit int) ([]item, error) {
	rows, err := c.Query(ctx, `
		SELECT id::text, name, status, created_at FROM branches
		 WHERE $1 = '' OR id > $1::uuid ORDER BY id LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (item, error) {
		var v branchView
		if err := row.Scan(&v.ID, &v.Name, &v.Status, &v.CreatedAt); err != nil {
			return item{}, err
		}
		v.CreatedAt = v.CreatedAt.UTC()
		return item{view: v, res: authz.Resource{Type: "branch", ID: v.ID, OrgID: orgID}}, nil
	})
}

type departmentView struct {
	ID        string    `json:"id"`
	BranchID  string    `json:"branch_id"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

func listDepartments(ctx context.Context, c *pgxpool.Conn, orgID, after string, limit int) ([]item, error) {
	rows, err := c.Query(ctx, `
		SELECT id::text, branch_id::text, name, status, created_at FROM departments
		 WHERE $1 = '' OR id > $1::uuid ORDER BY id LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (item, error) {
		var v departmentView
		if err := row.Scan(&v.ID, &v.BranchID, &v.Name, &v.Status, &v.CreatedAt); err != nil {
			return item{}, err
		}
		v.CreatedAt = v.CreatedAt.UTC()
		return item{view: v, res: authz.Resource{Type: "department", ID: v.ID, OrgID: orgID,
			Attrs: map[string]string{"branch_id": v.BranchID}}}, nil
	})
}

type memberView struct {
	ID           string  `json:"id"`
	Email        string  `json:"email"`
	Status       string  `json:"status"`
	Role         *string `json:"role"`
	BranchID     *string `json:"branch_id"`
	DepartmentID *string `json:"department_id"`
}

func listMembers(ctx context.Context, c *pgxpool.Conn, orgID, after string, limit int) ([]item, error) {
	rows, err := c.Query(ctx, `
		SELECT u.id::text, u.email, u.status, m.role, m.branch_id::text, m.department_id::text
		  FROM users u LEFT JOIN memberships m ON m.user_id = u.id
		 WHERE $1 = '' OR u.id > $1::uuid ORDER BY u.id LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (item, error) {
		var v memberView
		if err := row.Scan(&v.ID, &v.Email, &v.Status, &v.Role, &v.BranchID, &v.DepartmentID); err != nil {
			return item{}, err
		}
		attrs := map[string]string{}
		if v.BranchID != nil {
			attrs["branch_id"] = *v.BranchID
		}
		if v.DepartmentID != nil {
			attrs["department_id"] = *v.DepartmentID
		}
		return item{view: v, res: authz.Resource{Type: "member", ID: v.ID, OrgID: orgID, Attrs: attrs}}, nil
	})
}
