package authz

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
)

type fakeRecorder struct {
	entries []audit.Entry
	err     error
}

func (f *fakeRecorder) Record(_ context.Context, e audit.Entry) error {
	f.entries = append(f.entries, e)
	return f.err
}

// Denied requests are recorded; allowed, unauthenticated and failed ones
// are not, and a failing recorder does not change the response.
func TestRequireRecordsDenials(t *testing.T) {
	known := map[string]Principal{
		"admin":  {Realm: RealmOrg, Kind: "platform_admin", ID: "u1", OrgID: "orgA", AAL: 2, Roles: []string{"org_admin"}},
		"nobody": {Realm: RealmOrg, Kind: "platform_admin", ID: "u3", OrgID: "orgA", AAL: 2},
	}
	for _, recErr := range []error{nil, errors.New("audit down")} {
		rec := &fakeRecorder{err: recErr}
		enf := NewEnforcer(mustEvaluator(t, testPolicy()), principalFrom(known), slog.New(slog.NewTextHandler(io.Discard, nil))).RecordDenials(rec)
		load := func(*http.Request) (Resource, error) { return Resource{Type: "task", ID: "t1", OrgID: "orgA"}, nil }
		r := chi.NewRouter()
		r.With(enf.Require("org.tasks.update", load)).Post("/t", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })

		if got := serve(t, r, http.MethodPost, "/t", "admin").Code; got != http.StatusNoContent {
			t.Fatalf("allowed: %d", got)
		}
		if got := serve(t, r, http.MethodPost, "/t", "").Code; got != http.StatusUnauthorized {
			t.Fatalf("unauthenticated: %d", got)
		}
		if got := serve(t, r, http.MethodPost, "/t", "nobody").Code; got != http.StatusForbidden {
			t.Fatalf("denied: %d", got)
		}
		if len(rec.entries) != 1 {
			t.Fatalf("recorded %d entries, want 1", len(rec.entries))
		}
		got := rec.entries[0]
		if got.ActorID != "u3" || got.ActorType != "platform_admin" || got.Action != "authz.access.denied" || got.Outcome != audit.Denied ||
			got.TargetType != "task" || got.TargetID != "t1" || got.Details["action"] != "org.tasks.update" || got.Details["reason"] != string(NoGrant) {
			t.Fatalf("entry %+v", got)
		}
	}
}
