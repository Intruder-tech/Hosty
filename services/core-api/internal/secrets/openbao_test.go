package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testRole   = "role-1"
	testSecret = "approle-secret-value"
	testToken  = "s.token-value"
)

// fakeBao imitates the OpenBao endpoints core-api uses, with the response
// shapes observed on OpenBao 2.7.4.
type fakeBao struct {
	mu       sync.Mutex
	versions map[string][]map[string]any // path -> versions (index 0 = v1)
	deleted  map[string]bool             // latest version soft-deleted
	stale    map[string]bool             // latest version destroyed, but data still sent
	logins   atomic.Int32
	tokens   map[string]bool
	lease    int
	lastBody map[string]any
	reject   bool // refuse every token
}

func newFake() *fakeBao {
	return &fakeBao{versions: map[string][]map[string]any{}, deleted: map[string]bool{}, stale: map[string]bool{}, tokens: map[string]bool{}, lease: 60}
}

func (f *fakeBao) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	writeJSON := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.URL.Path == "/v1/auth/approle/login" {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in["role_id"] != testRole || in["secret_id"] != testSecret {
			writeJSON(400, map[string]any{"errors": []string{"invalid role or secret ID"}})
			return
		}
		n := f.logins.Add(1)
		tok := testToken + strconv.Itoa(int(n))
		f.tokens[tok] = true
		writeJSON(200, map[string]any{"auth": map[string]any{"client_token": tok, "lease_duration": f.lease, "renewable": true}})
		return
	}
	if f.reject || !f.tokens[r.Header.Get("X-Vault-Token")] {
		writeJSON(403, map[string]any{"errors": []string{"permission denied"}})
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/v1/secret/data/")
	if !ok {
		writeJSON(404, map[string]any{"errors": []string{}})
		return
	}
	switch r.Method {
	case http.MethodGet:
		vs := f.versions[path]
		v := len(vs)
		if q := r.URL.Query().Get("version"); q != "" {
			v, _ = strconv.Atoi(q)
		}
		if v < 1 || v > len(vs) {
			writeJSON(404, map[string]any{"errors": []string{}})
			return
		}
		meta := map[string]any{"version": v, "deletion_time": "", "destroyed": false}
		data := vs[v-1]
		if f.deleted[path] && v == len(vs) {
			meta["deletion_time"] = "2026-12-23T00:00:00Z"
			data = nil
		}
		if f.stale[path] && v == len(vs) {
			meta["destroyed"] = true
		}
		writeJSON(200, map[string]any{"data": map[string]any{"data": data, "metadata": meta}})
	case http.MethodPost:
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.lastBody = in
		if opts, ok := in["options"].(map[string]any); ok {
			if int(opts["cas"].(float64)) != len(f.versions[path]) {
				writeJSON(400, map[string]any{"errors": []string{"check-and-set parameter did not match the current version"}})
				return
			}
		}
		f.versions[path] = append(f.versions[path], in["data"].(map[string]any))
		writeJSON(200, map[string]any{"data": map[string]any{"version": len(f.versions[path])}})
	}
}

func newClient(t *testing.T, h http.Handler) *OpenBao {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	b, err := NewOpenBao(OpenBaoConfig{Addr: srv.URL, Mount: "secret", RoleID: testRole, SecretID: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func noSecrets(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, s := range []string{testSecret, testToken, "hunter"} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error leaks %q: %v", s, err)
		}
	}
}

func TestReadWriteVersions(t *testing.T) {
	f := newFake()
	b := newClient(t, f)
	ctx := context.Background()

	if _, err := b.Read(ctx, "core-api/db"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing secret: %v", err)
	}
	if v, err := b.Write(ctx, "core-api/db", map[string]string{"password": "hunter1"}, 0); err != nil || v != 1 {
		t.Fatalf("write v1: %d %v", v, err)
	}
	_, err := b.Write(ctx, "core-api/db", map[string]string{"password": "hunter2"}, 0)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("cas 0 on an existing secret: %v", err)
	}
	noSecrets(t, err)
	if v, err := b.Write(ctx, "core-api/db", map[string]string{"password": "hunter2"}, 1); err != nil || v != 2 {
		t.Fatalf("write v2: %d %v", v, err)
	}
	if _, ok := f.lastBody["options"]; !ok {
		t.Fatal("cas not sent")
	}
	if _, err := b.Write(ctx, "core-api/db", map[string]string{"password": "hunter3"}, -1); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.lastBody["options"]; ok {
		t.Fatal("cas sent for an unconditional write")
	}
	s, err := b.Read(ctx, "core-api/db")
	if err != nil || s.Version != 3 || s.Data["password"] != "hunter3" {
		t.Fatalf("latest: %+v %v", s, err)
	}
	s, err = b.ReadVersion(ctx, "core-api/db", 1)
	if err != nil || s.Version != 1 || s.Data["password"] != "hunter1" {
		t.Fatalf("v1: %+v %v", s, err)
	}
	if got := f.logins.Load(); got != 1 {
		t.Fatalf("logged in %d times, want 1 (token reuse)", got)
	}
	f.deleted["core-api/db"] = true
	if _, err := b.Read(ctx, "core-api/db"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("soft-deleted latest version: %v", err)
	}
	// Metadata wins over any data the server still sends.
	f.deleted["core-api/db"] = false
	f.stale["core-api/db"] = true
	if _, err := b.Read(ctx, "core-api/db"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("destroyed latest version: %v", err)
	}
}

func TestFieldTypes(t *testing.T) {
	f := newFake()
	f.versions["x"] = []map[string]any{{"n": 1.0}}
	f.versions["y"] = []map[string]any{{"other": "v"}}
	b := newClient(t, f)
	if _, err := b.Read(context.Background(), "x"); err == nil {
		t.Fatal("non-string field accepted")
	}
	if _, err := Field(context.Background(), b, "y", "password"); !errors.Is(err, ErrMissingField) {
		t.Fatalf("missing field: %v", err)
	}
}

func TestTokenRenewal(t *testing.T) {
	f := newFake()
	f.versions["a"] = []map[string]any{{"k": "v"}}
	b := newClient(t, f)
	clock := time.Now()
	b.now = func() time.Time { return clock }
	ctx := context.Background()
	if _, err := b.Read(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(44 * time.Second) // before 3/4 of the 60 s lease
	if _, err := b.Read(ctx, "a"); err != nil || f.logins.Load() != 1 {
		t.Fatalf("early re-login: %d %v", f.logins.Load(), err)
	}
	clock = clock.Add(2 * time.Second) // past 3/4
	if _, err := b.Read(ctx, "a"); err != nil || f.logins.Load() != 2 {
		t.Fatalf("no re-login near expiry: %d %v", f.logins.Load(), err)
	}
}

func TestRevokedTokenIsReplacedOnce(t *testing.T) {
	f := newFake()
	f.versions["a"] = []map[string]any{{"k": "v"}}
	b := newClient(t, f)
	ctx := context.Background()
	if _, err := b.Read(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.tokens = map[string]bool{} // revoked server-side
	f.mu.Unlock()
	if _, err := b.Read(ctx, "a"); err != nil || f.logins.Load() != 2 {
		t.Fatalf("revoked token not replaced: %d %v", f.logins.Load(), err)
	}
	// A refusal of a just-issued token is a real denial: no login loop.
	f.mu.Lock()
	f.reject = true
	f.mu.Unlock()
	b.mu.Lock()
	b.token = ""
	b.mu.Unlock()
	if _, err := b.Read(ctx, "a"); !errors.Is(err, ErrDenied) || f.logins.Load() != 3 {
		t.Fatalf("denial: %d %v", f.logins.Load(), err)
	}
}

func TestLoginRejected(t *testing.T) {
	srv := httptest.NewServer(newFake())
	t.Cleanup(srv.Close)
	b, err := NewOpenBao(OpenBaoConfig{Addr: srv.URL, Mount: "secret", RoleID: testRole, SecretID: "wrong-" + testSecret})
	if err != nil {
		t.Fatal(err)
	}
	_, err = b.Read(context.Background(), "a")
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("got %v", err)
	}
	noSecrets(t, err)
}

func TestInvalidPathsNeverReachTheServer(t *testing.T) {
	f := newFake()
	b := newClient(t, f)
	for _, p := range []string{"", "../sys/policy/x", "a/../b", "a//b", "/a", "a/", "Upper", "a b", "a?x=1", "a#b", "a%2f", strings.Repeat("a", 257)} {
		if _, err := b.Read(context.Background(), p); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("Read(%q) = %v", p, err)
		}
		if _, err := b.Write(context.Background(), p, map[string]string{"k": "v"}, -1); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("Write(%q) = %v", p, err)
		}
	}
	if _, err := b.ReadVersion(context.Background(), "a", -1); !errors.Is(err, ErrInvalidPath) {
		t.Error("negative version accepted")
	}
	if f.logins.Load() != 0 {
		t.Fatal("invalid paths contacted the server")
	}
}

// A redirect must not carry the token to another host.
func TestRedirectsAreNotFollowed(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "" {
			leaked.Store(true)
		}
	}))
	t.Cleanup(other.Close)
	f := newFake()
	b := newClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/approle/login" {
			f.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	if _, err := b.Read(context.Background(), "a"); err == nil {
		t.Fatal("redirect treated as success")
	}
	if leaked.Load() {
		t.Fatal("token sent to the redirect target")
	}
}

func TestOversizedResponseRejected(t *testing.T) {
	b := newClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"auth":{"client_token":"`+strings.Repeat("x", maxResponse)+`"}}`)
	}))
	if _, err := b.Read(context.Background(), "a"); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("got %v", err)
	}
}

func TestNewOpenBaoValidation(t *testing.T) {
	ok := OpenBaoConfig{Addr: "https://bao.internal:8200", Mount: "secret", RoleID: "r", SecretID: "s"}
	if _, err := NewOpenBao(ok); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*OpenBaoConfig){
		"scheme":     func(c *OpenBaoConfig) { c.Addr = "ftp://x" },
		"userinfo":   func(c *OpenBaoConfig) { c.Addr = "https://u:p@x" },
		"path":       func(c *OpenBaoConfig) { c.Addr = "https://x/v1" },
		"query":      func(c *OpenBaoConfig) { c.Addr = "https://x?a=1" },
		"mount":      func(c *OpenBaoConfig) { c.Mount = "../sys" },
		"mount nest": func(c *OpenBaoConfig) { c.Mount = "a/b" },
		"role":       func(c *OpenBaoConfig) { c.RoleID = "" },
		"secret":     func(c *OpenBaoConfig) { c.SecretID = "" },
		"ca":         func(c *OpenBaoConfig) { c.CAPEM = []byte("not a certificate") },
	} {
		c := ok
		mutate(&c)
		if _, err := NewOpenBao(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

type stubReader struct {
	val     string
	err     error
	noField bool // the secret exists without the field
}

func (s *stubReader) Read(context.Context, string) (Secret, error) {
	if s.err != nil {
		return Secret{}, s.err
	}
	if s.noField {
		return Secret{Data: map[string]string{"other": s.val}, Version: 1}, nil
	}
	return Secret{Data: map[string]string{"password": s.val}, Version: 1}, nil
}

func (s *stubReader) ReadVersion(ctx context.Context, p string, _ int) (Secret, error) {
	return s.Read(ctx, p)
}

func TestFieldSourceFallsBackOnlyOnOutage(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()
	r := &stubReader{err: errors.New("connection refused")}
	src := FieldSource(r, "p", "password", logger)
	if _, err := src(ctx); err == nil {
		t.Fatal("an outage before any successful read must fail")
	}
	r.val, r.err = "v1", nil
	if v, err := src(ctx); err != nil || v != "v1" {
		t.Fatalf("got %q %v", v, err)
	}
	r.val = "v2" // rotated: picked up at once
	if v, _ := src(ctx); v != "v2" {
		t.Fatalf("rotation not picked up: %q", v)
	}
	r.err = errors.New("connection refused")
	if v, err := src(ctx); err != nil || v != "v2" {
		t.Fatalf("outage fallback: %q %v", v, err)
	}
	for _, deliberate := range []error{ErrDenied, ErrNotFound} {
		r.err = deliberate
		if _, err := src(ctx); !errors.Is(err, deliberate) {
			t.Fatalf("%v must fail closed, got %v", deliberate, err)
		}
	}
	// A secret rewritten without the field is a misconfiguration, not an outage.
	r.err, r.noField = nil, true
	if _, err := src(ctx); !errors.Is(err, ErrMissingField) {
		t.Fatalf("missing field must fail closed, got %v", err)
	}
}
