package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// principalFrom stands in for an authentication middleware in tests: the
// principal comes from a test-only table keyed by a header.
func principalFrom(known map[string]Principal) PrincipalFunc {
	return func(r *http.Request) (Principal, bool) {
		p, ok := known[r.Header.Get("X-Test-Principal")]
		return p, ok
	}
}

type failingAuthorizer struct{ *Evaluator }

func (failingAuthorizer) Authorize(context.Context, Principal, Action, Resource) (Decision, error) {
	return Decision{Allow: true}, errors.New("backend down") // an error must win over Allow
}

func serve(t *testing.T, h http.Handler, method, path, principal string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if principal != "" {
		req.Header.Set("X-Test-Principal", principal)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRequire(t *testing.T) {
	e := mustEvaluator(t, testPolicy())
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	known := map[string]Principal{
		"admin":  {Realm: RealmOrg, Kind: "org_member", ID: "u1", OrgID: "orgA", AAL: 2, Roles: []string{"org_admin"}},
		"nobody": {Realm: RealmOrg, Kind: "org_member", ID: "u3", OrgID: "orgA", AAL: 2},
	}
	enf := NewEnforcer(e, principalFrom(known), logger)
	// Resource loader: the org comes from "stored" data keyed by the URL id.
	stored := map[string]Resource{"t1": {Type: "task", ID: "t1", OrgID: "orgA"}, "t2": {Type: "task", ID: "t2", OrgID: "orgB"}}
	loadTask := func(r *http.Request) (Resource, error) {
		id := chi.URLParam(r, "id")
		if id == "boom" {
			return Resource{}, errors.New("db down")
		}
		res, ok := stored[id]
		if !ok {
			return Resource{}, ErrNotFound
		}
		return res, nil
	}
	reached := 0
	ok := func(w http.ResponseWriter, r *http.Request) {
		if d, found := DecisionFromContext(r.Context()); !found || !d.Allow {
			t.Error("handler reached without an allow decision in context")
		}
		reached++
		w.WriteHeader(http.StatusNoContent)
	}
	r := chi.NewRouter()
	r.With(enf.Require("org.tasks.update", loadTask)).Post("/tasks/{id}", ok)
	r.With(enf.Require("org.members.purge", nil)).Post("/purge", ok)  // not in the catalog
	r.With(enf.Require("org.members.read", nil)).Post("/members", ok) // resource-less: own organization
	failing := NewEnforcer(failingAuthorizer{e}, principalFrom(known), logger)
	r.With(failing.Require("org.tasks.update", loadTask)).Post("/failing/{id}", ok)

	for _, tc := range []struct {
		name, path, principal string
		want                  int
	}{
		{"allowed", "/tasks/t1", "admin", http.StatusNoContent},
		{"unauthenticated", "/tasks/t1", "", http.StatusUnauthorized},
		{"no grant", "/tasks/t1", "nobody", http.StatusForbidden},
		{"other tenant's resource", "/tasks/t2", "admin", http.StatusForbidden},
		{"missing resource", "/tasks/t9", "admin", http.StatusNotFound},
		{"resource lookup error fails closed", "/tasks/boom", "admin", http.StatusServiceUnavailable},
		{"uncatalogued action denied", "/purge", "admin", http.StatusForbidden},
		{"resource-less action in own organization", "/members", "admin", http.StatusNoContent},
		{"resource-less action without a grant", "/members", "nobody", http.StatusForbidden},
		{"authorizer error fails closed", "/failing/t1", "admin", http.StatusServiceUnavailable},
	} {
		reached = 0
		rec := serve(t, r, http.MethodPost, tc.path, tc.principal)
		if rec.Code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, rec.Code, tc.want)
		}
		if (reached == 1) != (tc.want == http.StatusNoContent) {
			t.Errorf("%s: handler reached=%d", tc.name, reached)
		}
		if tc.want == http.StatusForbidden && !strings.Contains(rec.Body.String(), `"detail":"forbidden"`) {
			t.Errorf("%s: deny must not explain itself: %s", tc.name, rec.Body.String())
		}
	}
	if !strings.Contains(logs.String(), `"reason":"tenant_mismatch"`) || !strings.Contains(logs.String(), `"reason":"unknown_action"`) {
		t.Errorf("denials must be logged with their reason: %s", logs.String())
	}
}

func TestRoutes(t *testing.T) {
	e := mustEvaluator(t, DefaultPolicy())
	known := map[string]Principal{
		"admin": {Realm: RealmPlatform, Kind: "platform_admin", ID: "a", AAL: 2, Roles: []string{RolePlatformAdmin}},
		"bare":  {Realm: RealmPlatform, Kind: "platform_admin", ID: "b", AAL: 2},
	}
	enf := NewEnforcer(e, principalFrom(known), slog.New(slog.NewTextHandler(io.Discard, nil)))
	authn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := known[r.Header.Get("X-Test-Principal")]; !ok {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	r := chi.NewRouter()
	enf.Routes(r, authn)

	rec := serve(t, r, http.MethodGet, "/platform/v1/authz/me", "admin")
	var me meResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &me) != nil ||
		me.Realm != RealmPlatform || len(me.Actions) != platformActions(e) || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("me: %d %s", rec.Code, rec.Body.String())
	}
	rec = serve(t, r, http.MethodGet, "/platform/v1/authz/me", "bare")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"actions":[]`) || !strings.Contains(rec.Body.String(), `"roles":[]`) {
		t.Fatalf("me without roles: %d %s", rec.Code, rec.Body.String())
	}
	if rec = serve(t, r, http.MethodGet, "/platform/v1/authz/catalog", "admin"); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"name":"platform.organizations.create"`) || strings.Contains(rec.Body.String(), `"org.`) {
		t.Fatalf("catalog: %d %s", rec.Code, rec.Body.String())
	}
	if rec = serve(t, r, http.MethodGet, "/platform/v1/authz/catalog", "bare"); rec.Code != http.StatusForbidden {
		t.Fatalf("catalog without grant: %d", rec.Code)
	}
	if rec = serve(t, r, http.MethodGet, "/platform/v1/authz/me", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("me unauthenticated: %d", rec.Code)
	}
}
