package authz

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
)

// PrincipalFunc extracts the authenticated principal from a request (set
// by the authentication middleware that runs before). ok is false when the
// request is unauthenticated.
type PrincipalFunc func(*http.Request) (p Principal, ok bool)

// ResourceFunc loads the resource a request acts on from server-side state.
// It returns ErrNotFound when the resource does not exist.
type ResourceFunc func(*http.Request) (Resource, error)

// ErrNotFound reports a missing resource; Require answers 404.
var ErrNotFound = errors.New("authz: resource not found")

// Lister is an Authorizer that can also describe its policy.
type Lister interface {
	Authorizer
	Allowed(p Principal) []Action
	Catalog() []ActionSpec
}

// DenialRecorder records denied requests in the audit log.
type DenialRecorder interface {
	Record(ctx context.Context, e audit.Entry) error
}

// Enforcer applies an Authorizer to HTTP routes.
type Enforcer struct {
	az        Lister
	principal PrincipalFunc
	logger    *slog.Logger
	denials   DenialRecorder // optional
}

// NewEnforcer returns an Enforcer.
func NewEnforcer(az Lister, principal PrincipalFunc, logger *slog.Logger) *Enforcer {
	return &Enforcer{az: az, principal: principal, logger: logger}
}

// RecordDenials makes Require record every denied request with rec. The
// response does not wait on a failed record (the recorder logs it).
func (e *Enforcer) RecordDenials(rec DenialRecorder) *Enforcer {
	e.denials = rec
	return e
}

type decisionKey struct{}

// DecisionFromContext returns the decision Require attached.
func DecisionFromContext(ctx context.Context) (Decision, bool) {
	d, ok := ctx.Value(decisionKey{}).(Decision)
	return d, ok
}

// Require admits a request only if the principal may perform action on the
// resource loaded by res (nil for resource-less actions). Responses:
// 401 unauthenticated, 404 missing resource, 403 denied, 503 when the
// resource or the decision cannot be obtained (fails closed). A denied
// client learns nothing about why; the reason is logged.
func (e *Enforcer) Require(action Action, res ResourceFunc) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			p, ok := e.principal(r)
			if !ok {
				httpserver.WriteProblem(w, r, http.StatusUnauthorized, "authentication required")
				return
			}
			var resource Resource
			if res != nil {
				var err error
				resource, err = res(r)
				switch {
				case errors.Is(err, ErrNotFound):
					httpserver.WriteProblem(w, r, http.StatusNotFound, "")
					return
				case err != nil:
					e.logger.ErrorContext(ctx, "authz resource lookup failed", "action", string(action), "error", err.Error())
					httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
					return
				}
			}
			d, err := e.az.Authorize(ctx, p, action, resource)
			if err != nil || !d.Allow {
				if err != nil {
					e.logger.ErrorContext(ctx, "authz decision failed", "action", string(action), "error", err.Error())
					httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
					return
				}
				e.logger.InfoContext(ctx, "authz denied", "action", string(action), "reason", string(d.Reason),
					"principal_kind", p.Kind, "principal_id", p.ID, "org_id", p.OrgID,
					"resource_type", resource.Type, "resource_id", resource.ID)
				if e.denials != nil {
					_ = e.denials.Record(ctx, audit.Entry{
						ActorType: p.Kind, ActorID: p.ID, Action: "authz.access.denied", Outcome: audit.Denied,
						TargetType: resource.Type, TargetID: resource.ID,
						Details: map[string]string{"action": string(action), "reason": string(d.Reason), "org_id": p.OrgID},
					})
				}
				httpserver.WriteProblem(w, r, http.StatusForbidden, "forbidden")
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, decisionKey{}, d)))
		})
	}
}

type meResponse struct {
	Realm   Realm    `json:"realm"`
	Kind    string   `json:"kind"`
	Roles   []string `json:"roles"`
	Actions []Action `json:"actions"`
}

type catalogResponse struct {
	Actions []ActionSpec `json:"actions"`
}

// Routes mounts the authorization API under /platform/v1/authz behind
// authn, the platform authentication middleware (identity RequireMFA):
//
//	GET /me       the caller's roles and unconditional permissions (UI hints)
//	GET /catalog  the permission catalog (platform.authz_catalog.read)
func (e *Enforcer) Routes(r chi.Router, authn func(http.Handler) http.Handler) {
	r.Route("/platform/v1/authz", func(r chi.Router) {
		r.Use(authn)
		r.Get("/me", func(w http.ResponseWriter, r *http.Request) {
			p, ok := e.principal(r)
			if !ok {
				httpserver.WriteProblem(w, r, http.StatusUnauthorized, "authentication required")
				return
			}
			roles := p.Roles
			if roles == nil {
				roles = []string{}
			}
			actions := e.az.Allowed(p)
			if actions == nil {
				actions = []Action{}
			}
			writeJSON(w, meResponse{Realm: p.Realm, Kind: p.Kind, Roles: roles, Actions: actions})
		})
		r.With(e.Require(PlatformCatalogRead, nil)).Get("/catalog", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, catalogResponse{Actions: e.az.Catalog()})
		})
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(v)
}
