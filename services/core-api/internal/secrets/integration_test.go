package secrets

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"
)

// Integration tests against a real OpenBao (dev mode is enough). Set
// CORE_API_TEST_OPENBAO_ADDR and CORE_API_TEST_OPENBAO_TOKEN (a root or
// admin token); otherwise they are skipped.
type baoAdmin struct {
	t     *testing.T
	addr  string
	token string
}

func newBaoAdmin(t *testing.T) *baoAdmin {
	t.Helper()
	addr, tok := os.Getenv("CORE_API_TEST_OPENBAO_ADDR"), os.Getenv("CORE_API_TEST_OPENBAO_TOKEN")
	if addr == "" || tok == "" {
		t.Skip("CORE_API_TEST_OPENBAO_ADDR / CORE_API_TEST_OPENBAO_TOKEN not set; skipping OpenBao integration test")
	}
	return &baoAdmin{t: t, addr: addr, token: tok}
}

func (a *baoAdmin) do(method, path string, body any) (int, map[string]any) {
	a.t.Helper()
	var r *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	} else {
		r = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, a.addr+"/v1/"+path, r)
	req.Header.Set("X-Vault-Token", a.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func randHex(t *testing.T) string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// setup creates a policy and AppRole limited to test-<id>/ and returns a
// client logged in as that role, plus the path prefix.
func (a *baoAdmin) setup(tokenTTL string) (*OpenBao, string) {
	t := a.t
	t.Helper()
	id := randHex(t)
	prefix, name := "test-"+id, "core-api-test-"+id
	a.do(http.MethodPost, "sys/auth/approle", map[string]string{"type": "approle"}) // 400 if already enabled
	policy := `path "secret/data/` + prefix + `/*" { capabilities = ["read"] }
path "secret/data/` + prefix + `/rw/*" { capabilities = ["create", "update", "read"] }`
	if st, _ := a.do(http.MethodPut, "sys/policy/"+name, map[string]string{"policy": policy}); st != 204 {
		t.Fatalf("policy: %d", st)
	}
	if st, _ := a.do(http.MethodPost, "auth/approle/role/"+name, map[string]any{
		"token_policies": []string{name}, "token_ttl": tokenTTL, "token_max_ttl": "1m", "token_type": "service",
	}); st != 204 {
		t.Fatalf("role: %d", st)
	}
	t.Cleanup(func() {
		a.do(http.MethodDelete, "auth/approle/role/"+name, nil)
		a.do(http.MethodDelete, "sys/policy/"+name, nil)
		for _, p := range []string{"db", "rw/x"} {
			a.do(http.MethodDelete, "secret/metadata/"+prefix+"/"+p, nil)
		}
	})
	_, rid := a.do(http.MethodGet, "auth/approle/role/"+name+"/role-id", nil)
	_, sid := a.do(http.MethodPost, "auth/approle/role/"+name+"/secret-id", nil)
	b, err := NewOpenBao(OpenBaoConfig{
		Addr: a.addr, Mount: "secret",
		RoleID:   rid["data"].(map[string]any)["role_id"].(string),
		SecretID: sid["data"].(map[string]any)["secret_id"].(string),
	})
	if err != nil {
		t.Fatal(err)
	}
	return b, prefix
}

func TestOpenBaoIntegration(t *testing.T) {
	a := newBaoAdmin(t)
	b, prefix := a.setup("3s")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	for _, pw := range []string{"v1-value", "v2-value"} {
		if st, _ := a.do(http.MethodPost, "secret/data/"+prefix+"/db", map[string]any{"data": map[string]string{"password": pw}}); st != 200 {
			t.Fatalf("admin write: %d", st)
		}
	}
	s, err := b.Read(ctx, prefix+"/db")
	if err != nil || s.Version != 2 || s.Data["password"] != "v2-value" {
		t.Fatalf("latest: %+v %v", s, err)
	}
	if s, err = b.ReadVersion(ctx, prefix+"/db", 1); err != nil || s.Data["password"] != "v1-value" {
		t.Fatalf("version 1: %+v %v", s, err)
	}
	if _, err := b.Read(ctx, prefix+"/missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	// The policy is enforced: read-only path, foreign path.
	if _, err := b.Write(ctx, prefix+"/db", map[string]string{"password": "x"}, -1); !errors.Is(err, ErrDenied) {
		t.Fatalf("write to a read-only path: %v", err)
	}
	if _, err := b.Read(ctx, "other/db"); !errors.Is(err, ErrDenied) {
		t.Fatalf("read outside the policy: %v", err)
	}
	// Check-and-set on a writable path.
	if v, err := b.Write(ctx, prefix+"/rw/x", map[string]string{"k": "1"}, 0); err != nil || v != 1 {
		t.Fatalf("cas create: %d %v", v, err)
	}
	if _, err := b.Write(ctx, prefix+"/rw/x", map[string]string{"k": "2"}, 0); !errors.Is(err, ErrConflict) {
		t.Fatalf("cas conflict: %v", err)
	}
	// After the 3 s token lease the client logs in again by itself.
	time.Sleep(3500 * time.Millisecond)
	if _, err := b.Read(ctx, prefix+"/db"); err != nil {
		t.Fatalf("read after token expiry: %v", err)
	}
	// A soft-deleted latest version is not served.
	if st, _ := a.do(http.MethodDelete, "secret/data/"+prefix+"/db", nil); st != 204 {
		t.Fatalf("admin delete: %d", st)
	}
	if _, err := b.Read(ctx, prefix+"/db"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("soft-deleted latest version: %v", err)
	}
	if s, err := b.ReadVersion(ctx, prefix+"/db", 1); err != nil || s.Data["password"] != "v1-value" {
		t.Fatalf("older version after delete: %+v %v", s, err)
	}
	// Wrong AppRole credentials are refused.
	bad, _ := NewOpenBao(OpenBaoConfig{Addr: a.addr, Mount: "secret", RoleID: "nope", SecretID: "nope"})
	if _, err := bad.Read(ctx, prefix+"/db"); !errors.Is(err, ErrDenied) {
		t.Fatalf("bad login: %v", err)
	}
}
