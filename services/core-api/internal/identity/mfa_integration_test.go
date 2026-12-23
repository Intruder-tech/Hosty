package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// MFA integration tests. They share newEnv (integration_test.go) and are
// skipped without CORE_API_TEST_DATABASE_URL.

func (e *env) post(path, body, cookie string) *http.Response {
	e.t.Helper()
	return e.do(http.MethodPost, path, body, cookie)
}

func sessionCookie(t *testing.T, resp *http.Response) string {
	t.Helper()
	for _, c := range resp.Cookies() {
		if c.Name == CookieName && c.Value != "" {
			return c.Value
		}
	}
	t.Fatalf("no session cookie (status %d)", resp.StatusCode)
	return ""
}

func codeBody(code string) string {
	b, _ := json.Marshal(codeRequest{Code: code})
	return string(b)
}

// code advances the clock one TOTP step and returns the current code, so
// consecutive codes are never replays.
func (e *env) code() string {
	e.clock = e.clock.Add(totpPeriod * time.Second)
	return hotp(e.totpSecret, uint64(totpStep(e.clock)), totpDigits)
}

// wrongCode returns a well-formed code that matches no step in the window.
func (e *env) wrongCode() string {
	valid := map[string]bool{}
	if e.totpSecret != nil {
		for d := int64(-totpSkew); d <= totpSkew; d++ {
			valid[hotp(e.totpSecret, uint64(totpStep(e.clock)+d), totpDigits)] = true
		}
	}
	for i := 0; ; i++ {
		if c := fmt.Sprintf("%06d", i); !valid[c] {
			return c
		}
	}
}

// enroll runs TOTP enrollment on an aal 1 session and returns the new aal 2
// token and the recovery codes.
func (e *env) enroll(tok string) (string, []string) {
	e.t.Helper()
	resp := e.post("/platform/v1/auth/mfa/totp/enrollment", "{}", tok)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("enrollment: %d", resp.StatusCode)
	}
	var en enrollmentResponse
	if err := json.NewDecoder(resp.Body).Decode(&en); err != nil {
		e.t.Fatal(err)
	}
	secret, err := b32.DecodeString(en.Secret)
	if err != nil || len(secret) != totpSecretBytes {
		e.t.Fatalf("secret: %v", err)
	}
	e.totpSecret = secret
	resp = e.post("/platform/v1/auth/mfa/totp/enrollment/confirm", codeBody(e.code()), tok)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("confirm: %d", resp.StatusCode)
	}
	body := decodeSession(e.t, resp)
	return sessionCookie(e.t, resp), body.RecoveryCodes
}

// loginMFA signs in with password and TOTP (enrolling on first use) and
// returns an aal 2 token.
func (e *env) loginMFA() string {
	e.t.Helper()
	tok := e.login(adminPassword)
	if e.totpSecret == nil {
		full, _ := e.enroll(tok)
		return full
	}
	resp := e.post("/platform/v1/auth/mfa/totp/verify", codeBody(e.code()), tok)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("verify: %d", resp.StatusCode)
	}
	return sessionCookie(e.t, resp)
}

func decodeSession(t *testing.T, resp *http.Response) mfaResponse {
	t.Helper()
	var body mfaResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return body
}

// The roadmap exit criterion: privileged access is impossible without MFA.
func TestPrivilegedRoutesRequireMFA(t *testing.T) {
	e := newEnv(t)
	pending := e.login(adminPassword)

	resp := e.do(http.MethodGet, "/platform/v1/auth/session", "", pending)
	body := decodeSession(t, resp)
	if resp.StatusCode != http.StatusOK || body.Session.AAL != 1 || !body.Session.MFARequired || body.Admin.MFAEnrolled {
		t.Fatalf("aal1 session view: %d %+v", resp.StatusCode, body)
	}
	for _, path := range []string{"/platform/v1/auth/logout-all", "/platform/v1/auth/mfa/recovery-codes"} {
		resp := e.post(path, codeBody("000000"), pending)
		if resp.StatusCode != http.StatusForbidden || detail(t, resp) != "multi-factor authentication required" {
			t.Errorf("%s with aal1 session: %d", path, resp.StatusCode)
		}
	}

	// RequireMFA is the middleware for every future privileged route.
	h := e.ids.RequireMFA(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	serve := func(tok string) int {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		if tok != "" {
			req.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := serve(""); got != http.StatusUnauthorized {
		t.Errorf("RequireMFA without session: %d", got)
	}
	if got := serve(pending); got != http.StatusForbidden {
		t.Errorf("RequireMFA with aal1: %d", got)
	}
	if got := serve(e.loginMFA()); got != http.StatusTeapot {
		t.Fatalf("RequireMFA with aal2: %d", got)
	}

	// Without the second factor a pending session cannot step up.
	for path, code := range map[string]string{
		"/platform/v1/auth/mfa/totp/verify":           e.wrongCode(),
		"/platform/v1/auth/mfa/recovery-codes/verify": "aaaa-bbbb-cccc-dddd",
	} {
		resp := e.post(path, codeBody(code), e.login(adminPassword))
		if resp.StatusCode != http.StatusUnauthorized || len(resp.Cookies()) != 0 {
			t.Errorf("%s with wrong code: %d", path, resp.StatusCode)
		}
	}
}

func TestTOTPEnrollment(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	pending := e.login(adminPassword)

	if got := e.post("/platform/v1/auth/mfa/totp/enrollment/confirm", codeBody("123456"), pending).StatusCode; got != http.StatusConflict {
		t.Fatalf("confirm before enrollment: %d", got)
	}
	// A second enrollment request replaces the pending secret.
	first := e.post("/platform/v1/auth/mfa/totp/enrollment", "{}", pending)
	var en1 enrollmentResponse
	if err := json.NewDecoder(first.Body).Decode(&en1); err != nil {
		t.Fatal(err)
	}
	full, codes := e.enroll(pending)
	if en1.Secret == b32.EncodeToString(e.totpSecret) {
		t.Fatal("re-enrollment must issue a new secret")
	}
	if len(codes) != recoveryCodeCount {
		t.Fatalf("recovery codes: %d", len(codes))
	}

	// Step-up rotated the token: the pending one is dead, the new one is aal2.
	if e.status("/platform/v1/auth/session", pending) != http.StatusUnauthorized {
		t.Fatal("pending token must be revoked by step-up")
	}
	body := decodeSession(t, e.do(http.MethodGet, "/platform/v1/auth/session", "", full))
	if body.Session.AAL != 2 || body.Session.MFARequired || !body.Admin.MFAEnrolled {
		t.Fatalf("aal2 view: %+v", body)
	}
	if d := time.Until(body.Session.ExpiresAt); d < 11*time.Hour {
		t.Fatalf("aal2 session lifetime %v, want ~12h", d)
	}

	// Only ciphertext and keyed hashes are stored.
	var sealed []byte
	if err := e.admin.QueryRow(ctx, `SELECT secret_ciphertext FROM platform_admin_totp`).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, e.totpSecret) || bytes.Contains(sealed, []byte(b32.EncodeToString(e.totpSecret))) {
		t.Fatal("TOTP secret stored in clear")
	}
	for _, c := range codes {
		norm, _ := normalizeRecoveryCode(c)
		var n int
		if err := e.admin.QueryRow(ctx,
			`SELECT count(*) FROM platform_admin_recovery_codes
			  WHERE position(convert_to($1, 'UTF8') in code_hash) > 0 OR position(convert_to($2, 'UTF8') in code_hash) > 0`,
			c, norm).Scan(&n); err != nil || n != 0 {
			t.Fatalf("recovery code stored in clear (n=%d err=%v)", n, err)
		}
	}

	// A confirmed authenticator cannot be replaced through the API.
	for name, tok := range map[string]string{"aal1": e.login(adminPassword), "aal2": full} {
		if got := e.post("/platform/v1/auth/mfa/totp/enrollment", "{}", tok).StatusCode; got != http.StatusConflict {
			t.Errorf("enrollment over confirmed factor (%s): %d", name, got)
		}
	}
}

func TestTOTPVerifyAndReplay(t *testing.T) {
	e := newEnv(t)
	e.loginMFA()

	code := e.code()
	resp := e.post("/platform/v1/auth/mfa/totp/verify", codeBody(code), e.login(adminPassword))
	if resp.StatusCode != http.StatusOK || decodeSession(t, resp).Session.AAL != 2 {
		t.Fatalf("verify: %d", resp.StatusCode)
	}

	// The same code is a replay, even on another session; so is the code of
	// an earlier step that is still inside the skew window.
	pending := e.login(adminPassword)
	if got := e.post("/platform/v1/auth/mfa/totp/verify", codeBody(code), pending).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("replayed code: %d", got)
	}
	prev := hotp(e.totpSecret, uint64(totpStep(e.clock)-1), totpDigits)
	if got := e.post("/platform/v1/auth/mfa/totp/verify", codeBody(prev), pending).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("older code: %d", got)
	}
	if got := e.post("/platform/v1/auth/mfa/totp/verify", codeBody(e.code()), pending).StatusCode; got != http.StatusOK {
		t.Fatalf("fresh code: %d", got)
	}
	for _, bad := range []string{`{}`, `{"code":123456}`, `{"code":"123456","x":1}`, codeBody("123456") + "{}"} {
		if got := e.post("/platform/v1/auth/mfa/totp/verify", bad, e.login(adminPassword)).StatusCode; got != http.StatusBadRequest {
			t.Errorf("body %s: %d", bad, got)
		}
	}
}

func TestTOTPLockoutAndRecovery(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	_, codes := e.enroll(e.login(adminPassword))

	// One failure short of the persistent limit, then one more.
	if _, err := e.admin.Exec(ctx, `UPDATE platform_admin_totp SET failed_attempts = $1`, totpLockout-1); err != nil {
		t.Fatal(err)
	}
	pending := e.login(adminPassword)
	if got := e.post("/platform/v1/auth/mfa/totp/verify", codeBody(e.wrongCode()), pending).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d", got)
	}
	if got := e.post("/platform/v1/auth/mfa/totp/verify", codeBody(e.code()), pending).StatusCode; got != http.StatusForbidden {
		t.Fatalf("locked factor must refuse even a correct code: %d", got)
	}

	// A recovery code still works, unlocks TOTP and is single use.
	resp := e.post("/platform/v1/auth/mfa/recovery-codes/verify", codeBody(" "+codes[0]+" "), pending)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("recovery code: %d", resp.StatusCode)
	}
	body := decodeSession(t, resp)
	if body.Session.AAL != 2 || body.RecoveryCodesRemaining == nil || *body.RecoveryCodesRemaining != recoveryCodeCount-1 {
		t.Fatalf("recovery response: %+v", body)
	}
	if got := e.post("/platform/v1/auth/mfa/recovery-codes/verify", codeBody(codes[0]), e.login(adminPassword)).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("reused recovery code: %d", got)
	}
	e.loginMFA() // TOTP works again
}

func TestRecoveryCodeRegeneration(t *testing.T) {
	e := newEnv(t)
	full, old := e.enroll(e.login(adminPassword))

	if got := e.post("/platform/v1/auth/mfa/recovery-codes", codeBody(e.wrongCode()), full).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("regeneration with wrong TOTP: %d", got)
	}
	resp := e.post("/platform/v1/auth/mfa/recovery-codes", codeBody(e.code()), full)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("regenerate: %d", resp.StatusCode)
	}
	var out struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || len(out.RecoveryCodes) != recoveryCodeCount {
		t.Fatalf("new codes: %v %d", err, len(out.RecoveryCodes))
	}
	if got := e.post("/platform/v1/auth/mfa/recovery-codes/verify", codeBody(old[1]), e.login(adminPassword)).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("revoked code accepted: %d", got)
	}
	if got := e.post("/platform/v1/auth/mfa/recovery-codes/verify", codeBody(out.RecoveryCodes[0]), e.login(adminPassword)).StatusCode; got != http.StatusOK {
		t.Fatalf("new code rejected: %d", got)
	}
}

func TestMFAThrottling(t *testing.T) {
	e := newEnv(t)
	e.loginMFA()
	pending := e.login(adminPassword)
	for range mfaLockout.Max {
		e.post("/platform/v1/auth/mfa/totp/verify", codeBody(e.wrongCode()), pending)
	}
	resp := e.post("/platform/v1/auth/mfa/totp/verify", codeBody(e.code()), pending)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("want 429 after %d failures, got %d", mfaLockout.Max, resp.StatusCode)
	}
}

func TestPendingSessionIsShortLived(t *testing.T) {
	e := newEnv(t)
	pending := e.login(adminPassword)
	if e.status("/platform/v1/auth/session", pending) != http.StatusOK {
		t.Fatal("pending session rejected")
	}
	var secs int64
	if err := e.admin.QueryRow(testCtx(t),
		`SELECT extract(epoch FROM max(expires_at) - now())::bigint FROM platform_admin_sessions WHERE aal = 1`).Scan(&secs); err != nil {
		t.Fatal(err)
	}
	if secs > int64(pendingMaxAge/time.Second) {
		t.Fatalf("pending session lives %ds, want <= %v even after activity", secs, pendingMaxAge)
	}
}

func TestResetAdminMFA(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	full := e.loginMFA()

	if err := ResetAdminMFA(ctx, e.admin, " OPS@hosty.example"); err != nil {
		t.Fatal(err)
	}
	if e.status("/platform/v1/auth/session", full) != http.StatusUnauthorized {
		t.Fatal("reset must revoke sessions")
	}
	var n int
	if err := e.admin.QueryRow(ctx,
		`SELECT (SELECT count(*) FROM platform_admin_totp) + (SELECT count(*) FROM platform_admin_recovery_codes)`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("factors left after reset: %d %v", n, err)
	}
	e.totpSecret = nil
	e.loginMFA() // enrolls again
	if err := ResetAdminMFA(ctx, e.admin, "missing@hosty.example"); !errors.Is(err, ErrAdminNotFound) {
		t.Fatalf("missing admin: %v", err)
	}
}

func TestRuntimeRoleCannotTamperWithFactors(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	_, codes := e.enroll(e.login(adminPassword))
	if got := e.post("/platform/v1/auth/mfa/recovery-codes/verify", codeBody(codes[0]), e.login(adminPassword)).StatusCode; got != http.StatusOK {
		t.Fatalf("use recovery code: %d", got)
	}
	for name, stmt := range map[string]string{
		"delete totp":           `DELETE FROM platform_admin_totp`,
		"replace confirmed":     `UPDATE platform_admin_totp SET secret_ciphertext = secret_ciphertext || '\x00'::bytea`,
		"unconfirm":             `UPDATE platform_admin_totp SET confirmed_at = NULL`,
		"rewind replay marker":  `UPDATE platform_admin_totp SET last_used_step = last_used_step - 1`,
		"clear replay marker":   `UPDATE platform_admin_totp SET last_used_step = NULL`,
		"move totp":             `UPDATE platform_admin_totp SET admin_id = admin_id`,
		"delete recovery codes": `DELETE FROM platform_admin_recovery_codes`,
		"rewrite recovery hash": `UPDATE platform_admin_recovery_codes SET code_hash = code_hash`,
		"move recovery code":    `UPDATE platform_admin_recovery_codes SET admin_id = admin_id`,
		"restore used code":     `UPDATE platform_admin_recovery_codes SET used_at = NULL WHERE used_at IS NOT NULL`,
		"raise session aal":     `UPDATE platform_admin_sessions SET aal = 2`,
	} {
		_, err := e.app.Exec(ctx, stmt)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Errorf("%s: want insufficient_privilege (42501), got %v", name, err)
		}
	}
}
