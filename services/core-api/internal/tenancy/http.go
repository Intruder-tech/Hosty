package tenancy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
)

// Middleware guards the organization routes.
type Middleware struct {
	Authn  func(http.Handler) http.Handler // platform session at aal 2
	Read   func(http.Handler) http.Handler // platform.organizations.read
	Create func(http.Handler) http.Handler // platform.organizations.create
	// Suspend guards suspension and reactivation
	// (platform.organizations.suspend).
	Suspend func(http.Handler) http.Handler
	// Evict, if set, drops this instance's cached tenant pool after a
	// suspension (Router.Forget), so routing stops at once here.
	Evict func(orgID string)
}

// ActorFunc returns the authenticated actor of a request (never client
// input).
type ActorFunc func(*http.Request) Actor

const (
	defaultPage  = 50
	maxPage      = 200
	maxBodyBytes = 4 << 10
)

// Routes mounts the platform organization API:
//
//	GET  /platform/v1/organizations?after=&limit=   list (creation order)
//	POST /platform/v1/organizations                 create; provisioning runs in the background (202)
//	GET  /platform/v1/organizations/{id}            one organization with provisioning state
//	POST /platform/v1/organizations/{id}/provision  retry a failed provisioning (202)
//	POST /platform/v1/organizations/{id}/suspend    suspend an active organization
//	POST /platform/v1/organizations/{id}/reactivate reactivate a suspended one
//
// prov may be nil (no tenant cluster configured): reads work, creating and
// retrying answer 503.
func Routes(r chi.Router, mw Middleware, store *Store, prov *Provisioner, actor ActorFunc, logger *slog.Logger) {
	h := &handlers{store: store, prov: prov, actor: actor, evict: mw.Evict, logger: logger}
	r.Route("/platform/v1/organizations", func(r chi.Router) {
		r.Use(mw.Authn, noStore)
		r.With(mw.Read).Get("/", h.list)
		r.With(mw.Create).Post("/", h.create)
		r.With(mw.Read).Get("/{id}", h.get)
		r.With(mw.Create).Post("/{id}/provision", h.retry)
		r.With(mw.Suspend).Post("/{id}/suspend", h.changeStatus(store.Suspend, true))
		r.With(mw.Suspend).Post("/{id}/reactivate", h.changeStatus(store.Reactivate, false))
	})
}

type handlers struct {
	store  *Store
	prov   *Provisioner
	actor  ActorFunc
	evict  func(orgID string)
	logger *slog.Logger
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *handlers) internal(w http.ResponseWriter, r *http.Request, msg string, err error) {
	h.logger.ErrorContext(r.Context(), msg, "error", err.Error())
	httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
}

func (h *handlers) list(w http.ResponseWriter, r *http.Request) {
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
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "after must be an organization id")
		return
	}
	orgs, err := h.store.List(r.Context(), after, limit+1)
	if err != nil {
		h.internal(w, r, "list organizations failed", err)
		return
	}
	resp := struct {
		Organizations []Organization `json:"organizations"`
		Next          string         `json:"next,omitempty"`
	}{Organizations: orgs}
	if len(orgs) > limit {
		resp.Organizations = orgs[:limit]
		resp.Next = orgs[limit-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *handlers) get(w http.ResponseWriter, r *http.Request) {
	o, err := h.store.Get(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, ErrNotFound) {
		httpserver.WriteProblem(w, r, http.StatusNotFound, "organization not found")
		return
	}
	if err != nil {
		h.internal(w, r, "get organization failed", err)
		return
	}
	writeJSON(w, http.StatusOK, o)
}

func (h *handlers) create(w http.ResponseWriter, r *http.Request) {
	if h.prov == nil {
		httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "tenant provisioning is not configured")
		return
	}
	var in struct {
		Slug        string `json:"slug"`
		DisplayName string `json:"display_name"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "body must be one JSON object with slug and display_name")
		return
	}
	if !ValidSlug(in.Slug) {
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "slug must be 3-63 lowercase letters, digits or inner hyphens")
		return
	}
	if _, ok := CleanDisplayName(in.DisplayName); !ok {
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "display_name must be 1-200 characters without control characters")
		return
	}
	o, err := h.store.Create(r.Context(), in.Slug, in.DisplayName, h.actor(r))
	switch {
	case errors.Is(err, ErrSlugTaken):
		httpserver.WriteProblem(w, r, http.StatusConflict, "slug already in use")
		return
	case err != nil:
		h.internal(w, r, "create organization failed", err)
		return
	}
	h.prov.Wake()
	w.Header().Set("Location", "/platform/v1/organizations/"+o.ID)
	writeJSON(w, http.StatusAccepted, o)
}

func (h *handlers) retry(w http.ResponseWriter, r *http.Request) {
	if h.prov == nil {
		httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "tenant provisioning is not configured")
		return
	}
	o, err := h.store.Retry(r.Context(), chi.URLParam(r, "id"), h.actor(r))
	switch {
	case errors.Is(err, ErrNotFound):
		httpserver.WriteProblem(w, r, http.StatusNotFound, "organization not found")
		return
	case errors.Is(err, ErrNotProvisionable):
		httpserver.WriteProblem(w, r, http.StatusConflict, "organization cannot be provisioned in its current state")
		return
	case err != nil:
		h.internal(w, r, "retry provisioning failed", err)
		return
	}
	if o.Status == StatusActive {
		writeJSON(w, http.StatusOK, o)
		return
	}
	h.prov.Wake()
	writeJSON(w, http.StatusAccepted, o)
}

type statusChange func(ctx context.Context, id, reason string, actor Actor) (Organization, error)

// changeStatus serves suspend and reactivate. The body is optional:
// {"reason": "..."} (at most 500 characters, recorded in the audit log).
func (h *handlers) changeStatus(change statusChange, suspend bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Reason string `json:"reason"`
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if err == nil && len(bytes.TrimSpace(body)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(body))
			dec.DisallowUnknownFields()
			if err = dec.Decode(&in); err == nil && dec.Decode(&struct{}{}) != io.EOF {
				err = errors.New("trailing data")
			}
		}
		if err != nil {
			httpserver.WriteProblem(w, r, http.StatusBadRequest, "body must be empty or one JSON object with reason")
			return
		}
		id := chi.URLParam(r, "id")
		o, err := change(r.Context(), id, in.Reason, h.actor(r))
		switch {
		case errors.Is(err, ErrNotFound):
			httpserver.WriteProblem(w, r, http.StatusNotFound, "organization not found")
			return
		case errors.Is(err, ErrInvalid):
			httpserver.WriteProblem(w, r, http.StatusBadRequest, "reason must be at most 500 characters without control characters")
			return
		case errors.Is(err, ErrWrongStatus):
			httpserver.WriteProblem(w, r, http.StatusConflict, "organization is not in a status this change applies to")
			return
		case err != nil:
			h.internal(w, r, "organization status change failed", err)
			return
		}
		if suspend && h.evict != nil {
			h.evict(o.ID)
		}
		writeJSON(w, http.StatusOK, o)
	}
}
