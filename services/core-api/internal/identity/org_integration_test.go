package identity

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/authz"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/health"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/ratelimit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/tenancy"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/tenanttest"
)

type orgEnv struct {
	t   *testing.T
	te  *tenanttest.Env
	svc *OrgService
	h   *Hasher
	srv *httptest.Server

	clock time.Time // the service's TOTP clock
}

var orgIP = netip.MustParseAddr("192.0.2.10")

func newOrgEnv(t *testing.T, limits Lockouts) *orgEnv {
	t.Helper()
	te := tenanttest.New(t)
	h := NewHasher(testParams, 2)
	svc, err := NewOrgService(tenanttest.Ctx(t), te.CP, te.Router, OrgOptions{
		IdleTimeout: 30 * time.Minute, MaxAge: 12 * time.Hour, Hasher: h, Limits: limits,
		MFAKey: testOrgMFAKey,
	}, discard)
	if err != nil {
		t.Fatal(err)
	}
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
		Logger: discard, Health: health.New(discard, time.Second), Mount: func(r chi.Router) { svc.Routes(r) },
	}))
	t.Cleanup(srv.Close)
	e := &orgEnv{t: t, te: te, svc: svc, h: h, srv: srv, clock: time.Now().Truncate(time.Second)}
	svc.now = func() time.Time { return e.clock }
	return e
}

var testOrgMFAKey = []byte("0123456789abcdef0123456789abcdef")

// addUser creates an account as the superuser: the runtime role cannot
// create accounts (that arrives with invitations, unit 2.4).
func (e *orgEnv) addUser(orgID, email, password, status string) string {
	e.t.Helper()
	ctx := tenanttest.Ctx(e.t)
	hash, err := e.h.Hash(ctx, password)
	if err != nil {
		e.t.Fatal(err)
	}
	var id string
	if err := e.te.Superuser(e.t, orgID).QueryRow(ctx,
		`INSERT INTO users (email, password_hash, status) VALUES ($1, $2, $3) RETURNING id::text`, email, hash, status).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *orgEnv) failureReasons(orgID string) []string {
	e.t.Helper()
	rows, err := e.te.Superuser(e.t, orgID).Query(tenanttest.Ctx(e.t),
		`SELECT details::jsonb->>'reason' FROM audit_log WHERE action = 'identity.login.failed' ORDER BY seq`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		e.t.Fatal(err)
	}
	return out
}

func (e *orgEnv) liveSessions() int {
	e.t.Helper()
	var n int
	if err := e.te.CP.QueryRow(tenanttest.Ctx(e.t), `SELECT count(*) FROM org_sessions WHERE revoked_at IS NULL`).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

const (
	acmePassword   = "alice-password-at-acme"
	globexPassword = "alice-password-at-globex"
)

func TestOrgLoginIsBoundToItsOrganization(t *testing.T) {
	e := newOrgEnv(t, nil)
	ctx := tenanttest.Ctx(t)
	acme, globex := e.te.Org(t, "acme"), e.te.Org(t, "globex")
	ua := e.addUser(acme.ID, "alice@example.com", acmePassword, "active")
	ub := e.addUser(globex.ID, "alice@example.com", globexPassword, "active")

	// A User-Agent with invalid UTF-8 past the stored length is stored
	// clipped and valid, not refused.
	tok, ses, err := e.svc.Login(ctx, " ACME ", " Alice@Example.com ", acmePassword, orgIP, strings.Repeat("\xff", 600))
	if err != nil {
		t.Fatal(err)
	}
	if ses.OrganizationID != acme.ID || ses.OrganizationSlug != "acme" || ses.UserID != ua || ses.AAL != 1 || ses.ID == "" || ses.MFAEnrolled {
		t.Fatalf("session: %+v", ses)
	}
	got, err := e.svc.Authenticate(ctx, tok)
	if err != nil || got.ID != ses.ID || got.OrganizationID != acme.ID || got.UserID != ua || got.OrganizationSlug != "acme" {
		t.Fatalf("authenticate: %+v %v", got, err)
	}
	// The session's principal reaches its own organization's database only.
	p := got.Principal()
	if p.Realm != authz.RealmOrg || p.OrgID != acme.ID || p.ID != ua || p.AAL != 1 {
		t.Fatalf("principal: %+v", p)
	}
	conn, err := e.te.Router.Acquire(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	var reached string
	err = conn.QueryRow(ctx, `SELECT organization_id::text FROM tenant_identity`).Scan(&reached)
	conn.Release()
	if err != nil || reached != acme.ID {
		t.Fatalf("principal reached %q %v", reached, err)
	}

	// One organization's password does not open another's account.
	if _, _, err := e.svc.Login(ctx, "globex", "alice@example.com", acmePassword, orgIP, "test"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("acme password at globex: %v", err)
	}
	tok2, ses2, err := e.svc.Login(ctx, "globex", "alice@example.com", globexPassword, orgIP, "test")
	if err != nil || ses2.OrganizationID != globex.ID || ses2.UserID != ub || tok2 == tok {
		t.Fatalf("globex: %+v %v", ses2, err)
	}
	if got, err := e.svc.Authenticate(ctx, tok); err != nil || got.OrganizationID != acme.ID {
		t.Fatalf("acme session after globex sign-in: %+v %v", got, err)
	}

	// Each sign-in is recorded in its organization's own chain.
	if a := e.te.TenantActions(t, acme.ID); len(a) != 1 || a[0] != "identity.login.password_accepted" {
		t.Fatalf("acme chain: %v", a)
	}
	if a := e.te.TenantActions(t, globex.ID); len(a) != 2 || a[0] != "identity.login.failed" || a[1] != "identity.login.password_accepted" {
		t.Fatalf("globex chain: %v", a)
	}
	// The sign-in time is recorded once MFA completes; a password-only
	// session is short.
	su := e.te.Superuser(t, acme.ID)
	var lastLogin *time.Time
	if err := su.QueryRow(ctx, `SELECT last_login_at FROM users WHERE id = $1`, ua).Scan(&lastLogin); err != nil || lastLogin != nil {
		t.Fatalf("last_login_at after the password: %v %v", lastLogin, err)
	}
	if until := time.Until(ses.ExpiresAt); until > pendingMaxAge || until < pendingMaxAge-time.Minute {
		t.Fatalf("password-only session lasts %v", until)
	}
	var entry string
	if err := su.QueryRow(ctx, `SELECT concat_ws(' ', actor_type, actor_id, target_id, details::text) FROM audit_log`).Scan(&entry); err != nil ||
		!strings.Contains(entry, ses.ID) || !strings.Contains(entry, ua) || strings.Contains(entry, "alice") || strings.Contains(entry, tok) {
		t.Fatalf("audit entry %q %v", entry, err)
	}
	// Only the token's hash is stored.
	var stored []byte
	if err := e.te.CP.QueryRow(ctx, `SELECT token_hash FROM org_sessions WHERE id = $1`, ses.ID).Scan(&stored); err != nil ||
		len(stored) != 32 || string(stored) == tok {
		t.Fatalf("stored token: %v", err)
	}
}

// Platform-admin and organization sessions are separate realms: neither
// token opens the other.
func TestOrgAndAdminSessionsDoNotMix(t *testing.T) {
	e := newOrgEnv(t, nil)
	ctx := tenanttest.Ctx(t)
	acme := e.te.Org(t, "acme")
	e.addUser(acme.ID, "alice@example.com", acmePassword, "active")
	tok, _, err := e.svc.Login(ctx, "acme", "alice@example.com", acmePassword, orgIP, "test")
	if err != nil {
		t.Fatal(err)
	}
	ids, err := NewService(ctx, e.te.CP, Options{IdleTimeout: time.Hour, MaxAge: time.Hour, Argon2: testParams, MFAKey: make([]byte, MFAKeyLen)}, discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ids.Authenticate(ctx, tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("organization token accepted as an admin session: %v", err)
	}
	su := e.te.ControlPlaneSuperuser(t)
	if _, err := CreateAdmin(ctx, su, NewHasher(testParams, 1), "ops@hosty.example", adminPassword); err != nil {
		t.Fatal(err)
	}
	adminTok, _, err := ids.Login(ctx, "ops@hosty.example", adminPassword, orgIP, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(ctx, adminTok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("admin token accepted as an organization session: %v", err)
	}
	if resp := e.req(http.MethodGet, "/org/v1/auth/session", "", OrgCookieName+"="+adminTok); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("admin token in the organization cookie: %d", resp.StatusCode)
	}
}

func TestOrgLoginFailuresLookAlike(t *testing.T) {
	e := newOrgEnv(t, nil)
	ctx := tenanttest.Ctx(t)
	acme := e.te.Org(t, "acme")
	e.addUser(acme.ID, "alice@example.com", acmePassword, "active")
	e.addUser(acme.ID, "bob@example.com", acmePassword, "disabled")
	for _, tc := range []struct{ org, email, password string }{
		{"nope", "alice@example.com", acmePassword},
		{"-bad-", "alice@example.com", acmePassword},
		{"acme", "carol@example.com", acmePassword},
		{"acme", "alice@example.com", "wrong-password-for-alice"},
		{"acme", "bob@example.com", acmePassword},
		{"acme", strings.Repeat("a", 250) + "@example.com", acmePassword},
	} {
		if _, _, err := e.svc.Login(ctx, tc.org, tc.email, tc.password, netip.MustParseAddr("192.0.2.20"), "test"); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	got := e.failureReasons(acme.ID)
	want := []string{"unknown_account", "wrong_password", "account_disabled"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("recorded reasons %v; want %v (unknown organizations and invalid input are only logged)", got, want)
	}
	if e.liveSessions() != 0 {
		t.Fatal("a failed sign-in opened a session")
	}
	// A suspended organization cannot be signed in to.
	if _, err := e.te.ControlPlaneSuperuser(t).Exec(ctx, `UPDATE organizations SET status = 'suspended' WHERE id = $1`, acme.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Login(ctx, "acme", "alice@example.com", acmePassword, netip.MustParseAddr("192.0.2.21"), "test"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("suspended organization: %v", err)
	}
}

func TestOrgLoginLockouts(t *testing.T) {
	e := newOrgEnv(t, nil)
	ctx := tenanttest.Ctx(t)
	acme, globex := e.te.Org(t, "acme"), e.te.Org(t, "globex")
	e.addUser(acme.ID, "alice@example.com", acmePassword, "active")
	e.addUser(globex.ID, "alice@example.com", globexPassword, "active")
	ip := netip.MustParseAddr("192.0.2.30")
	for range orgAccountLockout.Max {
		if _, _, err := e.svc.Login(ctx, "acme", "alice@example.com", "wrong-password-for-alice", ip, "test"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
	}
	if _, _, err := e.svc.Login(ctx, "acme", "alice@example.com", acmePassword, ip, "test"); !errors.Is(err, ErrThrottled) {
		t.Fatalf("locked account: %v", err)
	}
	// The lockout is per organization and account.
	if _, _, err := e.svc.Login(ctx, "globex", "alice@example.com", globexPassword, ip, "test"); err != nil {
		t.Fatalf("same email in another organization: %v", err)
	}
	// Per client address, across accounts and organizations.
	ip2 := netip.MustParseAddr("192.0.2.31")
	for i := range orgIPLockout.Max {
		_, _, _ = e.svc.Login(ctx, "acme", "spray"+string(rune('a'+i))+"@example.com", "wrong-password-for-spray", ip2, "test")
	}
	if _, _, err := e.svc.Login(ctx, "globex", "alice@example.com", globexPassword, ip2, "test"); !errors.Is(err, ErrThrottled) {
		t.Fatalf("locked address: %v", err)
	}
	// A success clears the account's count.
	ip3 := netip.MustParseAddr("192.0.2.32")
	for range 2 {
		for range orgAccountLockout.Max - 1 {
			_, _, _ = e.svc.Login(ctx, "globex", "alice@example.com", "wrong-password-for-alice", ip3, "test")
		}
		if _, _, err := e.svc.Login(ctx, "globex", "alice@example.com", globexPassword, ip3, "test"); err != nil {
			t.Fatalf("count not cleared by a success: %v", err)
		}
	}
}

func TestOrgUncountedFailureFailsClosed(t *testing.T) {
	e := newOrgEnv(t, &uncounted{})
	ctx := tenanttest.Ctx(t)
	acme := e.te.Org(t, "acme")
	e.addUser(acme.ID, "alice@example.com", acmePassword, "active")
	for _, org := range []string{"acme", "nope"} {
		if _, _, err := e.svc.Login(ctx, org, "alice@example.com", "wrong-password-for-alice", orgIP, "test"); !errors.Is(err, ratelimit.ErrUnavailable) {
			t.Fatalf("%s: uncounted failure: %v", org, err)
		}
	}
	resp := e.post("/org/v1/auth/login", `{"organization":"acme","email":"alice@example.com","password":"wrong-password-for-alice"}`, "")
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "1" {
		t.Fatalf("login answered %d", resp.StatusCode)
	}
	if _, _, err := e.svc.Login(ctx, "acme", "alice@example.com", acmePassword, orgIP, "test"); err != nil {
		t.Fatalf("right password: %v", err)
	}
}

func TestOrgSessionEnds(t *testing.T) {
	e := newOrgEnv(t, nil)
	ctx := tenanttest.Ctx(t)
	acme := e.te.Org(t, "acme")
	e.addUser(acme.ID, "alice@example.com", acmePassword, "active")
	cp := e.te.ControlPlaneSuperuser(t)
	login := func() (string, OrgSession) {
		t.Helper()
		tok, ses, err := e.svc.Login(ctx, "acme", "alice@example.com", acmePassword, orgIP, "test")
		if err != nil {
			t.Fatal(err)
		}
		return tok, ses
	}

	tok, _ := login()
	if _, err := cp.Exec(ctx, `UPDATE organizations SET status = 'suspended' WHERE id = $1`, acme.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(ctx, tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("session of a suspended organization: %v", err)
	}
	if _, err := cp.Exec(ctx, `UPDATE organizations SET status = 'active' WHERE id = $1`, acme.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(ctx, tok); err != nil {
		t.Fatalf("reactivated: %v", err)
	}

	tok, ses := login()
	if _, err := cp.Exec(ctx, `UPDATE org_sessions SET idle_expires_at = now() - interval '1 second' WHERE id = $1`, ses.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(ctx, tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("idle-expired session: %v", err)
	}
	tok, ses = login()
	if _, err := cp.Exec(ctx, `UPDATE org_sessions SET idle_expires_at = now() - interval '2 seconds', expires_at = now() - interval '1 second' WHERE id = $1`, ses.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(ctx, tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expired session: %v", err)
	}

	tok, ses = login()
	if err := e.svc.Logout(ctx, ses, orgIP); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(ctx, tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("after logout: %v", err)
	}
	if a := e.te.TenantActions(t, acme.ID); a[len(a)-1] != "identity.session.logout" {
		t.Fatalf("chain: %v", a)
	}
	for _, bad := range []string{"", "short", strings.Repeat("A", 43)} {
		if _, err := e.svc.Authenticate(ctx, bad); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("token %q: %v", bad, err)
		}
	}
}

// A sign-in that cannot be recorded in the organization's chain does not
// leave a session behind.
func TestOrgSignInRecordFailsClosed(t *testing.T) {
	e := newOrgEnv(t, nil)
	ctx := tenanttest.Ctx(t)
	acme := e.te.Org(t, "acme")
	e.addUser(acme.ID, "alice@example.com", acmePassword, "active")
	n, err := tenancy.NamesFor(acme.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.te.Superuser(t, acme.ID).Exec(ctx, `REVOKE INSERT ON audit_log FROM `+n.App); err != nil {
		t.Fatal(err)
	}
	_, _, err = e.svc.Login(ctx, "acme", "alice@example.com", acmePassword, orgIP, "test")
	if err == nil || errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unrecorded sign-in: %v", err)
	}
	if e.liveSessions() != 0 {
		t.Fatal("an unrecorded sign-in left a live session")
	}
	var lastLogin *time.Time
	if err := e.te.Superuser(t, acme.ID).QueryRow(ctx, `SELECT last_login_at FROM users`).Scan(&lastLogin); err != nil || lastLogin != nil {
		t.Fatalf("last_login_at changed without a record: %v %v", lastLogin, err)
	}
}

// The runtime role can check and refresh credentials but not create
// accounts or change their email or status.
func TestOrgRuntimeRoleCannotManageAccounts(t *testing.T) {
	e := newOrgEnv(t, nil)
	ctx := tenanttest.Ctx(t)
	acme := e.te.Org(t, "acme")
	e.addUser(acme.ID, "alice@example.com", acmePassword, "active")
	conn, err := e.te.Router.AcquireForSignIn(ctx, acme.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	for _, q := range []string{
		`INSERT INTO users (email, password_hash) VALUES ('mallory@example.com', '$argon2id$x')`,
		`UPDATE users SET status = 'active'`,
		`UPDATE users SET email = 'mallory@example.com'`,
		`DELETE FROM users`,
	} {
		if _, err := conn.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: %v", q, err)
		}
	}
	for _, q := range []string{
		`UPDATE org_sessions SET user_id = gen_random_uuid()`,
		`UPDATE org_sessions SET organization_id = gen_random_uuid()`,
		`UPDATE org_sessions SET expires_at = now() + interval '1 year'`,
		`UPDATE org_sessions SET aal = 2`,
		`DELETE FROM org_sessions`,
	} {
		if _, err := e.te.CP.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("control plane: %s: %v", q, err)
		}
	}
}

func TestOrgLoginRehashesWeakHashes(t *testing.T) {
	e := newOrgEnv(t, nil)
	ctx := tenanttest.Ctx(t)
	acme := e.te.Org(t, "acme")
	weak, err := NewHasher(Argon2Params{MemoryKiB: 8 * 1024, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}, 1).Hash(ctx, acmePassword)
	if err != nil {
		t.Fatal(err)
	}
	su := e.te.Superuser(t, acme.ID)
	if _, err := su.Exec(ctx, `INSERT INTO users (email, password_hash) VALUES ('alice@example.com', $1)`, weak); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Login(ctx, "acme", "alice@example.com", acmePassword, orgIP, "test"); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := su.QueryRow(ctx, `SELECT password_hash FROM users`).Scan(&stored); err != nil || stored == weak || e.h.NeedsRehash(stored) {
		t.Fatalf("hash not upgraded: %v", err)
	}
	if _, _, err := e.svc.Login(ctx, "acme", "alice@example.com", acmePassword, orgIP, "test"); err != nil {
		t.Fatalf("upgraded hash: %v", err)
	}
}

func (e *orgEnv) post(path, body, cookie string, hdr ...string) *http.Response {
	e.t.Helper()
	return e.req(http.MethodPost, path, body, cookie, append([]string{"Content-Type", "application/json"}, hdr...)...)
}

func (e *orgEnv) req(method, path, body, cookie string, hdr ...string) *http.Response {
	e.t.Helper()
	r, err := http.NewRequest(method, e.srv.URL+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func orgCookie(t *testing.T, resp *http.Response) *http.Cookie {
	t.Helper()
	for _, c := range resp.Cookies() {
		if c.Name == OrgCookieName {
			return c
		}
	}
	t.Fatalf("no %s cookie", OrgCookieName)
	return nil
}

func TestOrgAuthHTTP(t *testing.T) {
	e := newOrgEnv(t, nil)
	acme := e.te.Org(t, "acme")
	ua := e.addUser(acme.ID, "alice@example.com", acmePassword, "active")
	body := `{"organization":"acme","email":"alice@example.com","password":"` + acmePassword + `"}`

	resp := e.post("/org/v1/auth/login", body, "")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("login: %d", resp.StatusCode)
	}
	c := orgCookie(t, resp)
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" || c.MaxAge <= 0 {
		t.Fatalf("cookie attributes: %+v", c)
	}
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), `"id":"`+ua+`"`) || !strings.Contains(string(b), `"slug":"acme"`) || strings.Contains(string(b), c.Value) {
		t.Fatalf("login body: %s", b)
	}
	cookie := OrgCookieName + "=" + c.Value

	if resp := e.req(http.MethodGet, "/org/v1/auth/session", "", cookie); resp.StatusCode != http.StatusOK {
		t.Fatalf("session: %d", resp.StatusCode)
	}
	// The token under the admin cookie name is not an organization session.
	if resp := e.req(http.MethodGet, "/org/v1/auth/session", "", CookieName+"="+c.Value); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("admin cookie name: %d", resp.StatusCode)
	}
	for name, tc := range map[string]struct {
		body string
		hdr  []string
		want int
	}{
		"unknown field":  {`{"organization":"acme","email":"a@b.c","password":"x","admin":true}`, nil, http.StatusBadRequest},
		"missing org":    {`{"email":"alice@example.com","password":"x"}`, nil, http.StatusBadRequest},
		"trailing data":  {body + `{}`, nil, http.StatusBadRequest},
		"cross-site":     {body, []string{"Sec-Fetch-Site", "cross-site"}, http.StatusForbidden},
		"wrong password": {`{"organization":"acme","email":"alice@example.com","password":"wrong-password-for-alice"}`, nil, http.StatusUnauthorized},
		"unknown org":    {`{"organization":"nope","email":"alice@example.com","password":"wrong-password-for-alice"}`, nil, http.StatusUnauthorized},
	} {
		if resp := e.post("/org/v1/auth/login", tc.body, "", tc.hdr...); resp.StatusCode != tc.want {
			t.Errorf("%s: %d, want %d", name, resp.StatusCode, tc.want)
		}
	}
	if resp := e.req(http.MethodPost, "/org/v1/auth/login", body, "", "Content-Type", "text/plain"); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain: %d", resp.StatusCode)
	}
	if resp := e.post("/org/v1/auth/logout", "", cookie, "Sec-Fetch-Site", "cross-site"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site logout: %d", resp.StatusCode)
	}

	resp = e.post("/org/v1/auth/logout", "", cookie)
	if resp.StatusCode != http.StatusNoContent || orgCookie(t, resp).MaxAge >= 0 {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	resp = e.req(http.MethodGet, "/org/v1/auth/session", "", cookie)
	if resp.StatusCode != http.StatusUnauthorized || orgCookie(t, resp).MaxAge >= 0 {
		t.Fatalf("session after logout: %d", resp.StatusCode)
	}
}
