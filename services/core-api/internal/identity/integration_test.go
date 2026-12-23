package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/authz"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/health"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/migrate"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/testdb"
	"github.com/Intruder-tech/Hosty/services/core-api/migrations"
)

const (
	adminEmail    = "ops@hosty.example"
	adminPassword = "integration-test-password-1"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

type env struct {
	t     *testing.T
	srv   *httptest.Server
	ids   *Service
	admin *pgx.Conn     // schema owner
	app   *pgxpool.Pool // runtime role
	h     *Hasher

	clock      time.Time // the service's TOTP clock
	totpSecret []byte    // set once the test admin enrolled
}

func testCtx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return c
}

// newEnv migrates a fresh database, connects the service as a role holding
// only cp_app_rw (as in production) and creates one admin.
func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, nil)
}

// newEnvWith is newEnv with the service options adjusted by opt.
func newEnvWith(t *testing.T, opt func(*Options)) *env {
	t.Helper()
	ctx := testCtx(t)
	dbURL := testdb.New(t)
	sqlDB, err := sql.Open("pgx", dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	if _, err := migrate.Up(ctx, sqlDB, migrations.ControlPlane(), discard); err != nil {
		t.Fatal(err)
	}

	adminURL := testdb.AdminURL(t)
	role, pw := testdb.RandomName(t, "app"), testdb.RandomName(t, "pw")
	cfg, _ := pgx.ParseConfig(dbURL)
	testdb.Exec(t, adminURL, "CREATE ROLE "+role+" LOGIN PASSWORD '"+pw+"' IN ROLE cp_app_rw")
	testdb.Exec(t, adminURL, "GRANT CONNECT ON DATABASE "+cfg.Database+" TO "+role)

	pool, err := pgxpool.New(ctx, testdb.WithUser(t, dbURL, role, pw))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	// Cleanups run LIFO: close connections, then drop the database (which
	// holds the role's CONNECT grant), then the role.
	t.Cleanup(func() {
		testdb.Exec(t, adminURL, "DROP DATABASE IF EXISTS "+cfg.Database+" WITH (FORCE)")
		testdb.Exec(t, adminURL, "DROP ROLE IF EXISTS "+role)
	})
	t.Cleanup(func() { pool.Close(); _ = owner.Close(context.Background()) })

	mfaKey := make([]byte, MFAKeyLen)
	if _, err := rand.Read(mfaKey); err != nil {
		t.Fatal(err)
	}
	opts := Options{
		IdleTimeout: 30 * time.Minute, MaxAge: 12 * time.Hour, Argon2: testParams, MFAKey: mfaKey,
		WebAuthnRPID: testRPID, WebAuthnOrigins: []string{testOrigin},
	}
	if opt != nil {
		opt(&opts)
	}
	ids, err := NewService(ctx, pool, opts, discard)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHasher(testParams, 2)
	if _, err := CreateAdmin(ctx, owner, h, "  OPS@Hosty.Example ", adminPassword); err != nil {
		t.Fatal(err)
	}

	appCfg, err := config.Load(func(k string) (string, bool) {
		if k == "CORE_API_CONTROL_PLANE_DATABASE_URL" {
			return "postgres://u@localhost/db", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	router := httpserver.NewRouter(appCfg, httpserver.Deps{
		Logger: discard, Health: health.New(discard, time.Second), Mount: func(r chi.Router) {
			ids.Routes(r)
			az, err := authz.NewEvaluator(authz.DefaultPolicy())
			if err != nil {
				t.Fatal(err)
			}
			enf := authz.NewEnforcer(az, PlatformPrincipal, discard).RecordDenials(audit.NewRecorder(pool, discard))
			enf.Routes(r, ids.RequireMFA)
			audit.Routes(r, ids.RequireMFA, enf.Require(authz.PlatformAuditLogRead, nil), pool, discard)
		},
	})
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)
	e := &env{t: t, srv: srv, ids: ids, admin: owner, app: pool, h: h, clock: time.Now().Truncate(time.Second)}
	ids.now = func() time.Time { return e.clock }
	return e
}

func (e *env) do(method, path, body, cookie string, hdr ...string) *http.Response {
	e.t.Helper()
	req, err := http.NewRequest(method, e.srv.URL+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: CookieName, Value: cookie})
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func loginBody(email, password string) string {
	b, _ := json.Marshal(loginRequest{Email: email, Password: password})
	return string(b)
}

// login returns the session token from Set-Cookie.
func (e *env) login(password string) string {
	e.t.Helper()
	resp := e.do(http.MethodPost, "/platform/v1/auth/login", loginBody(adminEmail, password), "")
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("login: status %d", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == CookieName {
			return c.Value
		}
	}
	e.t.Fatal("login: no session cookie")
	return ""
}

func (e *env) status(path, cookie string) int {
	e.t.Helper()
	return e.do(http.MethodGet, path, "", cookie).StatusCode
}

func detail(t *testing.T, resp *http.Response) string {
	t.Helper()
	var p httpserver.Problem
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		t.Fatal(err)
	}
	return p.Detail
}

func TestLoginIssuesHardenedCookieAndStoresOnlyTokenHash(t *testing.T) {
	e := newEnv(t)
	resp := e.do(http.MethodPost, "/platform/v1/auth/login", loginBody("Ops@Hosty.example", adminPassword), "",
		"User-Agent", "integration-test")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	sc := resp.Header.Get("Set-Cookie")
	for _, want := range []string{CookieName + "=", "Path=/", "Secure", "HttpOnly", "SameSite=Strict", "Max-Age="} {
		if !strings.Contains(sc, want) {
			t.Errorf("Set-Cookie %q missing %q", sc, want)
		}
	}
	if strings.Contains(strings.ToLower(sc), "domain=") {
		t.Errorf("__Host- cookie must not set Domain: %q", sc)
	}

	var body sessionResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Admin.Email != adminEmail || body.Session.AAL != 1 || !body.Session.MFARequired || body.Admin.MFAEnrolled {
		t.Fatalf("unexpected body %+v", body)
	}
	if d := time.Until(body.Session.ExpiresAt); d < 9*time.Minute || d > 10*time.Minute+time.Minute {
		t.Errorf("password-only session expires %v away, want ~10m", d)
	}

	tok := resp.Cookies()[0].Value
	sum := sha256.Sum256([]byte(tok))
	var n int
	var ua string
	if err := e.admin.QueryRow(testCtx(t),
		`SELECT count(*), max(user_agent) FROM platform_admin_sessions WHERE token_hash = $1`, sum[:]).Scan(&n, &ua); err != nil {
		t.Fatal(err)
	}
	if n != 1 || ua != "integration-test" {
		t.Fatalf("want one session row with UA, got n=%d ua=%q", n, ua)
	}
	if err := e.admin.QueryRow(testCtx(t),
		`SELECT count(*) FROM platform_admin_sessions WHERE position(convert_to($1, 'UTF8') in token_hash) > 0`, tok).Scan(&n); err != nil || n != 0 {
		t.Fatalf("raw token must not be stored (n=%d err=%v)", n, err)
	}

	if got := e.status("/platform/v1/auth/session", tok); got != http.StatusOK {
		t.Fatalf("session with cookie: %d", got)
	}
}

func TestFailedLoginsAreIndistinguishable(t *testing.T) {
	e := newEnv(t)
	if _, err := CreateAdmin(testCtx(t), e.admin, e.h, "gone@hosty.example", adminPassword); err != nil {
		t.Fatal(err)
	}
	if err := SetAdminStatus(testCtx(t), e.admin, "gone@hosty.example", false); err != nil {
		t.Fatal(err)
	}
	var details []string
	for _, c := range []struct{ email, pw string }{
		{adminEmail, "wrong-password-but-long"},
		{"nobody@hosty.example", adminPassword},
		{"gone@hosty.example", adminPassword},
	} {
		resp := e.do(http.MethodPost, "/platform/v1/auth/login", loginBody(c.email, c.pw), "")
		if resp.StatusCode != http.StatusUnauthorized || len(resp.Cookies()) != 0 {
			t.Fatalf("%s: status %d cookies %d", c.email, resp.StatusCode, len(resp.Cookies()))
		}
		details = append(details, detail(t, resp))
	}
	if details[0] != details[1] || details[1] != details[2] {
		t.Fatalf("failure responses differ: %q", details)
	}
}

func TestRequestValidationAndCSRF(t *testing.T) {
	e := newEnv(t)
	cases := []struct {
		name string
		hdr  []string
		body string
		want int
	}{
		{"form content type", []string{"Content-Type", "application/x-www-form-urlencoded"}, "email=a&password=b", http.StatusUnsupportedMediaType},
		{"cross-site", []string{"Sec-Fetch-Site", "cross-site"}, loginBody(adminEmail, adminPassword), http.StatusForbidden},
		{"same-site sibling", []string{"Sec-Fetch-Site", "same-site"}, loginBody(adminEmail, adminPassword), http.StatusForbidden},
		{"unknown field", nil, `{"email":"a@b","password":"x","admin":true}`, http.StatusBadRequest},
		{"trailing data", nil, loginBody(adminEmail, adminPassword) + `{}`, http.StatusBadRequest},
		{"missing password", nil, `{"email":"a@b"}`, http.StatusBadRequest},
		{"same-origin ok", []string{"Sec-Fetch-Site", "same-origin"}, loginBody(adminEmail, adminPassword), http.StatusOK},
	}
	for _, c := range cases {
		if got := e.do(http.MethodPost, "/platform/v1/auth/login", c.body, "", c.hdr...).StatusCode; got != c.want {
			t.Errorf("%s: status %d, want %d", c.name, got, c.want)
		}
	}
	tok := e.login(adminPassword)
	if got := e.do(http.MethodPost, "/platform/v1/auth/logout", "", tok, "Content-Type", "text/plain").StatusCode; got != http.StatusUnsupportedMediaType {
		t.Errorf("logout as text/plain: %d", got)
	}
	if got := e.status("/platform/v1/auth/session", tok); got != http.StatusOK {
		t.Errorf("rejected logout must not revoke: %d", got)
	}
}

func TestUnauthenticatedRequestsAreRejected(t *testing.T) {
	e := newEnv(t)
	for name, cookie := range map[string]string{
		"no cookie":   "",
		"garbage":     "not-a-token",
		"well-formed": strings.Repeat("A", 43),
	} {
		if got := e.status("/platform/v1/auth/session", cookie); got != http.StatusUnauthorized {
			t.Errorf("%s: status %d", name, got)
		}
		if got := e.do(http.MethodPost, "/platform/v1/auth/logout-all", "", cookie).StatusCode; got != http.StatusUnauthorized {
			t.Errorf("%s logout-all: status %d", name, got)
		}
	}
}

func TestLogoutAndLogoutAll(t *testing.T) {
	e := newEnv(t)
	a, b, c := e.login(adminPassword), e.loginMFA(), e.login(adminPassword)

	resp := e.do(http.MethodPost, "/platform/v1/auth/logout", "", a)
	if resp.StatusCode != http.StatusNoContent || !strings.Contains(resp.Header.Get("Set-Cookie"), "Max-Age=0") {
		t.Fatalf("logout: %d %q", resp.StatusCode, resp.Header.Get("Set-Cookie"))
	}
	if e.status("/platform/v1/auth/session", a) != http.StatusUnauthorized || e.status("/platform/v1/auth/session", b) != http.StatusOK {
		t.Fatal("logout must revoke only its own session")
	}

	if got := e.do(http.MethodPost, "/platform/v1/auth/logout-all", "", b).StatusCode; got != http.StatusNoContent {
		t.Fatalf("logout-all: %d", got)
	}
	for _, tok := range []string{b, c} {
		if e.status("/platform/v1/auth/session", tok) != http.StatusUnauthorized {
			t.Fatal("logout-all must revoke every session")
		}
	}
}

func TestSessionExpiry(t *testing.T) {
	e := newEnv(t)
	for name, stmt := range map[string]string{
		"idle":     `UPDATE platform_admin_sessions SET idle_expires_at = now() - interval '1 second' WHERE token_hash = $1`,
		"absolute": `UPDATE platform_admin_sessions SET idle_expires_at = now() - interval '2 second', expires_at = now() - interval '1 second' WHERE token_hash = $1`,
	} {
		tok := e.login(adminPassword)
		sum := sha256.Sum256([]byte(tok))
		if _, err := e.admin.Exec(testCtx(t), stmt, sum[:]); err != nil {
			t.Fatal(err)
		}
		if got := e.status("/platform/v1/auth/session", tok); got != http.StatusUnauthorized {
			t.Errorf("%s-expired session: status %d", name, got)
		}
	}

	tok := e.loginMFA()
	sum := sha256.Sum256([]byte(tok))
	if _, err := e.admin.Exec(testCtx(t),
		`UPDATE platform_admin_sessions SET idle_expires_at = now() + interval '1 minute' WHERE token_hash = $1`, sum[:]); err != nil {
		t.Fatal(err)
	}
	if e.status("/platform/v1/auth/session", tok) != http.StatusOK {
		t.Fatal("live session rejected")
	}
	var secs int64
	if err := e.admin.QueryRow(testCtx(t),
		`SELECT extract(epoch FROM idle_expires_at - now())::bigint FROM platform_admin_sessions WHERE token_hash = $1`,
		sum[:]).Scan(&secs); err != nil {
		t.Fatal(err)
	}
	if secs < 29*60 {
		t.Fatalf("activity must slide idle expiry to ~30m, got %ds", secs)
	}
}

func TestAccountChangesRevokeSessions(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)

	tok := e.login(adminPassword)
	if err := SetAdminPassword(ctx, e.admin, e.h, adminEmail, "a-brand-new-password-2"); err != nil {
		t.Fatal(err)
	}
	if e.status("/platform/v1/auth/session", tok) != http.StatusUnauthorized {
		t.Fatal("password change must revoke sessions")
	}
	if got := e.do(http.MethodPost, "/platform/v1/auth/login", loginBody(adminEmail, adminPassword), "").StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("old password accepted: %d", got)
	}
	tok = e.login("a-brand-new-password-2")

	if err := SetAdminStatus(ctx, e.admin, adminEmail, false); err != nil {
		t.Fatal(err)
	}
	if e.status("/platform/v1/auth/session", tok) != http.StatusUnauthorized {
		t.Fatal("disabling must revoke sessions")
	}
	if err := SetAdminStatus(ctx, e.admin, adminEmail, true); err != nil {
		t.Fatal(err)
	}
	e.login("a-brand-new-password-2")

	if _, err := CreateAdmin(ctx, e.admin, e.h, adminEmail, adminPassword); !errors.Is(err, ErrAdminExists) {
		t.Fatalf("duplicate admin: %v", err)
	}
	if err := SetAdminStatus(ctx, e.admin, "missing@hosty.example", false); !errors.Is(err, ErrAdminNotFound) {
		t.Fatalf("missing admin: %v", err)
	}
	if _, err := CreateAdmin(ctx, e.admin, e.h, "short@hosty.example", "too-short"); !errors.Is(err, ErrPasswordPolicy) {
		t.Fatalf("weak password accepted: %v", err)
	}
}

func TestLoginThrottling(t *testing.T) {
	e := newEnv(t)
	for range emailLockout.Max {
		e.do(http.MethodPost, "/platform/v1/auth/login", loginBody(adminEmail, "wrong-password-but-long"), "")
	}
	resp := e.do(http.MethodPost, "/platform/v1/auth/login", loginBody(adminEmail, adminPassword), "")
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("want 429 with Retry-After after %d failures, got %d", emailLockout.Max, resp.StatusCode)
	}
}

func TestRehashOnLogin(t *testing.T) {
	e := newEnv(t)
	weak := Argon2Params{MemoryKiB: 8 * 1024, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}
	if err := SetAdminPassword(testCtx(t), e.admin, NewHasher(weak, 1), adminEmail, adminPassword); err != nil {
		t.Fatal(err)
	}
	e.login(adminPassword)
	var enc string
	if err := e.admin.QueryRow(testCtx(t), `SELECT password_hash FROM platform_admins WHERE email = $1`, adminEmail).Scan(&enc); err != nil {
		t.Fatal(err)
	}
	if e.h.NeedsRehash(enc) {
		t.Fatalf("hash not upgraded to current params: %s", enc[:30])
	}
}

func TestRuntimeRoleCannotAdministerAccounts(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	for name, stmt := range map[string]string{
		"create admin":   `INSERT INTO platform_admins (email, password_hash) VALUES ('x@y.z', '$argon2id$x')`,
		"enable admin":   `UPDATE platform_admins SET status = 'active'`,
		"change email":   `UPDATE platform_admins SET email = 'evil@y.z'`,
		"delete admin":   `DELETE FROM platform_admins`,
		"delete session": `DELETE FROM platform_admin_sessions`,
		"move session":   `UPDATE platform_admin_sessions SET admin_id = admin_id`,
		"extend session": `UPDATE platform_admin_sessions SET expires_at = now() + interval '10 years'`,
	} {
		_, err := e.app.Exec(ctx, stmt)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Errorf("%s: want insufficient_privilege (42501), got %v", name, err)
		}
	}
}
