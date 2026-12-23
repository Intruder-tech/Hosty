package invitation_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/authz"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/health"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/identity"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/invitation"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/tenancy"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/tenanttest"
)

var (
	discard = slog.New(slog.NewTextHandler(io.Discard, nil))
	ip      = netip.MustParseAddr("192.0.2.7")
	admin   = tenancy.Actor{Type: audit.ActorPlatformAdmin, ID: "0190a000-0000-7000-8000-000000000001", SessionID: "s-1", IP: "192.0.2.1"}
)

const password = "a-new-owner-password"

func TestTokens(t *testing.T) {
	const org = "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"
	tok, hash, err := invitation.NewToken(org)
	if err != nil {
		t.Fatal(err)
	}
	got, h2, ok := invitation.ParseToken(tok)
	if !ok || got != org || !bytes.Equal(hash, h2) || !bytes.Equal(hash, invitation.Hash(tok)) {
		t.Fatalf("round trip: %v %q", ok, got)
	}
	if other, _, _ := invitation.NewToken(org); other == tok {
		t.Fatal("tokens repeat")
	}
	for _, bad := range []string{"", tok[:len(tok)-1], tok + "A", "hinx_" + tok[5:], tok[:10] + "*" + tok[11:]} {
		if _, _, ok := invitation.ParseToken(bad); ok {
			t.Errorf("parsed %q", bad)
		}
	}
	for _, bad := range []string{"", "not-a-uuid", "0190A1B2-C3D4-7E5F-8A9B-0C1D2E3F4A5B"} {
		if _, _, err := invitation.NewToken(bad); err == nil {
			t.Errorf("token for %q", bad)
		}
	}
	for email, want := range map[string]bool{
		"a@b": true, "owner@example.com": true, "@b.c": false, "a@": false, "ab": false,
		"a b@c.d": false, "a@b\x00": false, strings.Repeat("a", 250) + "@b.cd": false,
	} {
		if invitation.ValidEmail(email) != want {
			t.Errorf("ValidEmail(%q) != %v", email, want)
		}
	}
}

type env struct {
	t   *testing.T
	te  *tenanttest.Env
	inv *invitation.Service
	ids *identity.OrgService
	srv *httptest.Server
}

func newEnv(t *testing.T, ttl time.Duration) *env {
	t.Helper()
	te := tenanttest.New(t)
	h := identity.NewHasher(identity.Argon2Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}, 2)
	ids, err := identity.NewOrgService(tenanttest.Ctx(t), te.CP, te.Router, identity.OrgOptions{
		IdleTimeout: 30 * time.Minute, MaxAge: 12 * time.Hour, Hasher: h, MFAKey: []byte("0123456789abcdef0123456789abcdef"),
	}, discard)
	if err != nil {
		t.Fatal(err)
	}
	inv := invitation.New(te.CP, te.Router, ttl, discard)
	cfg, err := config.Load(func(k string) (string, bool) {
		if k == "CORE_API_CONTROL_PLANE_DATABASE_URL" {
			return "postgres://u@localhost/db", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(httpserver.NewRouter(cfg, httpserver.Deps{
		Logger: discard, Health: health.New(discard, time.Second), Mount: func(r chi.Router) {
			ids.Routes(r)
			pass := func(h http.Handler) http.Handler { return h } // platform authn and authz are tested in identity, authz and app
			invitation.Routes(r, pass, inv, func(*http.Request) tenancy.Actor { return admin }, discard)
		},
	}))
	t.Cleanup(srv.Close)
	return &env{t: t, te: te, inv: inv, ids: ids, srv: srv}
}

func (e *env) accept(tok string) (string, identity.OrgSession, error) {
	return e.ids.AcceptInvitation(tenanttest.Ctx(e.t), tok, password, ip, "test")
}

func (e *env) post(path string, body any) (*http.Response, map[string]json.RawMessage) {
	e.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]json.RawMessage
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

// The whole first-owner journey: the platform invites, the owner accepts
// and lands in a password-only session as the organization's owner.
func TestOwnerInvitationJourney(t *testing.T) {
	e := newEnv(t, 0)
	ctx := tenanttest.Ctx(t)
	org := e.te.Org(t, "acme")
	inv, err := e.inv.IssueOwner(ctx, org.ID, "  Owner@Example.COM ", admin)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Email != "owner@example.com" || inv.Role != "owner" || time.Until(inv.ExpiresAt) < 71*time.Hour || time.Until(inv.ExpiresAt) > 73*time.Hour {
		t.Fatalf("issued %+v", inv)
	}
	tok, ses, err := e.accept(inv.Token)
	if err != nil {
		t.Fatal(err)
	}
	if tok == "" || ses.AAL != 1 || ses.MFAEnrolled || ses.OrganizationID != org.ID || ses.OrganizationSlug != "acme" ||
		time.Until(ses.ExpiresAt) > 11*time.Minute {
		t.Fatalf("session %+v", ses)
	}
	su := e.te.Superuser(t, org.ID)
	var role, email string
	if err := su.QueryRow(ctx, `SELECT m.role, u.email FROM memberships m JOIN users u ON u.id = m.user_id WHERE u.id = $1`, ses.UserID).Scan(&role, &email); err != nil {
		t.Fatal(err)
	}
	if role != "owner" || email != "owner@example.com" {
		t.Fatalf("membership %s %s", role, email)
	}
	if _, _, err := e.ids.Login(ctx, "acme", "owner@example.com", password, ip, "test"); err != nil {
		t.Fatalf("login with the new password: %v", err)
	}
	// Single use, and no second owner invitation from the platform.
	if _, _, err := e.accept(inv.Token); !errors.Is(err, identity.ErrInvalidInvitation) {
		t.Fatalf("reuse: %v", err)
	}
	if _, err := e.inv.IssueOwner(ctx, org.ID, "someone@example.com", admin); !errors.Is(err, invitation.ErrOwnerExists) {
		t.Fatalf("second owner invitation: %v", err)
	}
	// Recorded in both chains, without the email or the token.
	acts := e.te.TenantActions(t, org.ID)
	if !slices.Contains(acts, "identity.invitation.created") || !slices.Contains(acts, "identity.invitation.accepted") {
		t.Fatalf("tenant chain: %v", acts)
	}
	var details string
	if err := su.QueryRow(ctx, `SELECT string_agg(details::text || coalesce(actor_id, '') || coalesce(target_id, ''), ' ') FROM audit_log`).Scan(&details); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(details, "owner@example.com") || strings.Contains(details, inv.Token) || !strings.Contains(details, inv.ID) {
		t.Fatalf("tenant audit details: %s", details)
	}
	var n int
	if err := e.te.ControlPlaneSuperuser(t).QueryRow(ctx,
		`SELECT count(*) FROM platform_audit_log WHERE action = 'tenancy.organization.owner_invited' AND target_id = $1 AND details::jsonb->>'invitation_id' = $2`,
		org.ID, inv.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("platform record: %d %v", n, err)
	}
}

func TestOwnerInvitationRules(t *testing.T) {
	e := newEnv(t, 0)
	ctx := tenanttest.Ctx(t)
	acme := e.te.Org(t, "acme")
	globex := e.te.Org(t, "globex")

	// Issuing again revokes the earlier link.
	first, err := e.inv.IssueOwner(ctx, acme.ID, "a@example.com", admin)
	if err != nil {
		t.Fatal(err)
	}
	second, err := e.inv.IssueOwner(ctx, acme.ID, "b@example.com", admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.accept(first.Token); !errors.Is(err, identity.ErrInvalidInvitation) {
		t.Fatalf("revoked link accepted: %v", err)
	}
	// A token re-addressed to another organization does not exist there.
	raw, err := base64.RawURLEncoding.DecodeString(second.Token[len("hinv_"):])
	if err != nil {
		t.Fatal(err)
	}
	gid, _ := hex.DecodeString(strings.ReplaceAll(globex.ID, "-", ""))
	copy(raw, gid)
	moved := "hinv_" + base64.RawURLEncoding.EncodeToString(raw)
	if org, _, ok := invitation.ParseToken(moved); !ok || org != globex.ID {
		t.Fatalf("moved token does not name globex: %v %s", ok, org)
	}
	if _, _, err := e.accept(moved); !errors.Is(err, identity.ErrInvalidInvitation) {
		t.Fatalf("cross-organization token: %v", err)
	}
	if _, ses, err := e.accept(second.Token); err != nil || ses.OrganizationID != acme.ID {
		t.Fatalf("accept: %v %+v", err, ses)
	}

	// Unknown and inactive organizations, bad emails.
	if _, err := e.inv.IssueOwner(ctx, "0190a000-0000-7000-8000-00000000dead", "x@example.com", admin); !errors.Is(err, tenancy.ErrNotFound) {
		t.Fatalf("unknown organization: %v", err)
	}
	if _, err := e.inv.IssueOwner(ctx, "nope", "x@example.com", admin); !errors.Is(err, tenancy.ErrNotFound) {
		t.Fatalf("malformed id: %v", err)
	}
	if _, err := e.inv.IssueOwner(ctx, globex.ID, "not an email", admin); !errors.Is(err, invitation.ErrInvalidEmail) {
		t.Fatalf("bad email: %v", err)
	}
	pending, err := e.inv.IssueOwner(ctx, globex.ID, "g@example.com", admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.te.ControlPlaneSuperuser(t).Exec(ctx, `UPDATE organizations SET status = 'suspended' WHERE id = $1`, globex.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.inv.IssueOwner(ctx, globex.ID, "g@example.com", admin); !errors.Is(err, invitation.ErrNotActive) {
		t.Fatalf("suspended organization: %v", err)
	}
	if _, _, err := e.accept(pending.Token); !errors.Is(err, identity.ErrInvalidInvitation) {
		t.Fatalf("accepted into a suspended organization: %v", err)
	}
}

func TestInvitationExpiresAndConflicts(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	ctx := tenanttest.Ctx(t)
	org := e.te.Org(t, "acme")
	inv, err := e.inv.IssueOwner(ctx, org.ID, "late@example.com", admin)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	if _, _, err := e.accept(inv.Token); !errors.Is(err, identity.ErrInvalidInvitation) {
		t.Fatalf("expired: %v", err)
	}

	// An email that already has an account: 409, invitation kept.
	org2 := e.te.Org(t, "beta")
	su := e.te.Superuser(t, org2.ID)
	if _, err := su.Exec(ctx, `INSERT INTO users (email, password_hash) VALUES ('taken@example.com', '$argon2id$placeholder')`); err != nil {
		t.Fatal(err)
	}
	long := invitation.New(e.te.CP, e.te.Router, 0, discard)
	inv2, err := long.IssueOwner(ctx, org2.ID, "taken@example.com", admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.accept(inv2.Token); !errors.Is(err, identity.ErrAccountExists) {
		t.Fatalf("existing account: %v", err)
	}
	var accepted *time.Time
	if err := su.QueryRow(ctx, `SELECT accepted_at FROM invitations WHERE id = $1`, inv2.ID).Scan(&accepted); err != nil || accepted != nil {
		t.Fatalf("invitation consumed: %v %v", accepted, err)
	}
	if _, _, err := e.ids.AcceptInvitation(ctx, inv2.Token, "short", ip, "test"); !errors.Is(err, identity.ErrPasswordPolicy) {
		t.Fatalf("weak password: %v", err)
	}
}

// Concurrent owner invitations leave exactly one pending link.
func TestOwnerInvitationsSerialize(t *testing.T) {
	e := newEnv(t, 0)
	ctx := tenanttest.Ctx(t)
	org := e.te.Org(t, "acme")
	var wg sync.WaitGroup
	for i := range 10 { // more than the control-plane (4) and tenant (5) pools
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.inv.IssueOwner(ctx, org.ID, string(rune('a'+i))+"@example.com", admin); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	var pending int
	if err := e.te.Superuser(t, org.ID).QueryRow(ctx,
		`SELECT count(*) FROM invitations WHERE accepted_at IS NULL AND revoked_at IS NULL`).Scan(&pending); err != nil || pending != 1 {
		t.Fatalf("%d pending owner invitations (%v), want 1", pending, err)
	}
}

func TestAcceptLockout(t *testing.T) {
	e := newEnv(t, 0)
	ctx := tenanttest.Ctx(t)
	org := e.te.Org(t, "acme")
	inv, err := e.inv.IssueOwner(ctx, org.ID, "owner@example.com", admin)
	if err != nil {
		t.Fatal(err)
	}
	wrong, _, _ := invitation.NewToken(org.ID)
	for range 20 {
		if _, _, err := e.accept(wrong); !errors.Is(err, identity.ErrInvalidInvitation) {
			t.Fatalf("wrong token: %v", err)
		}
	}
	if _, _, err := e.accept(inv.Token); !errors.Is(err, identity.ErrThrottled) {
		t.Fatalf("after 20 failures: %v", err)
	}
	if _, _, err := e.ids.AcceptInvitation(ctx, inv.Token, password, netip.MustParseAddr("198.51.100.9"), "test"); err != nil {
		t.Fatalf("other address: %v", err)
	}
}

// The runtime role cannot create accounts, memberships or accepted
// invitations itself, nor change what an invitation grants; a final
// invitation is frozen for every role.
func TestInvitationStorageLimits(t *testing.T) {
	e := newEnv(t, 0)
	ctx := tenanttest.Ctx(t)
	org := e.te.Org(t, "acme")
	inv, err := e.inv.IssueOwner(ctx, org.ID, "owner@example.com", admin)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := e.te.Router.Acquire(ctx, authz.Principal{Realm: authz.RealmOrg, ID: "x", OrgID: org.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	for _, q := range []string{
		`INSERT INTO users (email, password_hash) VALUES ('evil@example.com', '$argon2id$x')`,
		`INSERT INTO memberships (user_id, role) SELECT id, 'owner' FROM users LIMIT 1`,
		`UPDATE invitations SET role = 'owner'`,
		`UPDATE invitations SET accepted_at = now()`,
		`UPDATE invitations SET expires_at = expires_at + interval '1 year'`,
		`DELETE FROM invitations`,
	} {
		if _, err := conn.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("runtime role %s: %v", q, err)
		}
	}
	su := e.te.Superuser(t, org.ID)
	if _, err := su.Exec(ctx, `UPDATE invitations SET email = 'other@example.com' WHERE id = $1`, inv.ID); err == nil {
		t.Error("an invitation's email changed")
	}
	// Issuing again revokes inv; a revoked invitation stays as it was.
	next, err := e.inv.IssueOwner(ctx, org.ID, "owner@example.com", admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := su.Exec(ctx, `UPDATE invitations SET revoked_at = now() WHERE id = $1`, inv.ID); err == nil {
		t.Error("a revoked invitation changed")
	}
	inv = next
	if _, _, err := e.accept(inv.Token); err != nil {
		t.Fatal(err)
	}
	if _, err := su.Exec(ctx, `UPDATE invitations SET revoked_at = now() WHERE id = $1`, inv.ID); err == nil {
		t.Error("an accepted invitation changed")
	}
}

func TestInvitationHTTP(t *testing.T) {
	e := newEnv(t, 0)
	org := e.te.Org(t, "acme")
	path := "/platform/v1/organizations/" + org.ID + "/owner-invitation"
	for body, want := range map[string]int{`{"email":"x"}`: 400, `{"email":"a@b.c","role":"admin"}`: 400, `[]`: 400} {
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: %d", body, resp.StatusCode)
		}
	}
	if resp, _ := e.post("/platform/v1/organizations/0190a000-0000-7000-8000-00000000dead/owner-invitation", map[string]string{"email": "a@b.c"}); resp.StatusCode != 404 {
		t.Errorf("unknown organization: %d", resp.StatusCode)
	}
	resp, body := e.post(path, map[string]string{"email": "owner@example.com"})
	if resp.StatusCode != http.StatusCreated || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("issue: %d %v", resp.StatusCode, body)
	}
	var tok string
	_ = json.Unmarshal(body["token"], &tok)
	if !strings.Contains(string(body["invitation"]), `"role":"owner"`) || strings.Contains(string(body["invitation"]), "hinv_") {
		t.Fatalf("invitation view: %s", body["invitation"])
	}
	if resp, _ := e.post("/org/v1/auth/invitations/accept", map[string]string{"token": tok, "password": "short"}); resp.StatusCode != 400 {
		t.Fatalf("weak password: %d", resp.StatusCode)
	}
	resp, body = e.post("/org/v1/auth/invitations/accept", map[string]string{"token": tok, "password": password})
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Set-Cookie"), identity.OrgCookieName+"=") ||
		!strings.Contains(string(body["session"]), `"aal":1`) || !strings.Contains(string(body["session"]), `"mfa_required":true`) {
		t.Fatalf("accept: %d %v", resp.StatusCode, body)
	}
	if resp, _ := e.post("/org/v1/auth/invitations/accept", map[string]string{"token": tok, "password": password}); resp.StatusCode != 401 {
		t.Fatalf("reuse: %d", resp.StatusCode)
	}
	if resp, _ := e.post(path, map[string]string{"email": "second@example.com"}); resp.StatusCode != 409 {
		t.Fatalf("owner exists: %d", resp.StatusCode)
	}
	if resp, _ := e.post("/org/v1/auth/invitations/accept", map[string]string{"token": tok}); resp.StatusCode != 400 {
		t.Fatalf("missing password: %d", resp.StatusCode)
	}
}
