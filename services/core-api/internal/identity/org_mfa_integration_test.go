package identity

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/tenancy"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/tenanttest"
)

// orgAccount is a signed-up account in one organization of an orgEnv.
type orgAccount struct {
	e      *orgEnv
	org    tenancy.Organization
	userID string
	email  string
	secret []byte // set once enrolled
}

func (e *orgEnv) account(slug, email string) *orgAccount {
	e.t.Helper()
	org := e.te.Org(e.t, slug)
	return &orgAccount{e: e, org: org, email: email, userID: e.addUser(org.ID, email, acmePassword, "active")}
}

// login signs in with the password: an aal 1 session.
func (a *orgAccount) login() (string, OrgSession) {
	a.e.t.Helper()
	tok, ses, err := a.e.svc.Login(tenanttest.Ctx(a.e.t), a.org.Slug, a.email, acmePassword, orgIP, "test")
	if err != nil {
		a.e.t.Fatal(err)
	}
	return tok, ses
}

// code returns the next time step's code.
func (a *orgAccount) code() string {
	a.e.clock = a.e.clock.Add(totpPeriod * time.Second)
	return hotp(a.secret, uint64(totpStep(a.e.clock)), totpDigits)
}

// enroll signs in, enrolls an authenticator and returns the aal 2 result.
func (a *orgAccount) enroll() OrgMFAResult {
	a.e.t.Helper()
	ctx := tenanttest.Ctx(a.e.t)
	_, ses := a.login()
	secret, uri, err := a.e.svc.BeginTOTPEnrollment(ctx, ses)
	if err != nil {
		a.e.t.Fatal(err)
	}
	if !strings.HasPrefix(uri, "otpauth://totp/Hosty:"+a.org.Slug+":"+a.email+"?") {
		a.e.t.Fatalf("provisioning URI %q does not name the organization and account", uri)
	}
	if a.secret, err = b32.DecodeString(secret); err != nil || len(a.secret) != totpSecretBytes {
		a.e.t.Fatalf("secret: %v", err)
	}
	res, err := a.e.svc.ConfirmTOTPEnrollment(ctx, ses, a.code(), orgIP, "test")
	if err != nil {
		a.e.t.Fatal(err)
	}
	return res
}

// verified signs in with the password and a TOTP code.
func (a *orgAccount) verified() OrgMFAResult {
	a.e.t.Helper()
	_, ses := a.login()
	res, err := a.e.svc.VerifyTOTP(tenanttest.Ctx(a.e.t), ses, a.code(), orgIP, "test")
	if err != nil {
		a.e.t.Fatal(err)
	}
	return res
}

func (e *orgEnv) liveAAL2Sessions() int {
	e.t.Helper()
	var n int
	if err := e.te.CP.QueryRow(tenanttest.Ctx(e.t), `SELECT count(*) FROM org_sessions WHERE revoked_at IS NULL AND aal = 2`).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestOrgMFAEnrollAndVerify(t *testing.T) {
	e := newOrgEnv(t, nil)
	ctx := tenanttest.Ctx(t)
	a := e.account("acme", "alice@example.com")
	oldTok, ses := a.login()
	if _, err := e.svc.VerifyTOTP(ctx, ses, "123456", orgIP, "test"); !errors.Is(err, ErrMFANotEnrolled) {
		t.Fatalf("verify before enrollment: %v", err)
	}
	if _, err := e.svc.RegenerateRecoveryCodes(ctx, ses, "123456"); !errors.Is(err, ErrMFARequired) {
		t.Fatalf("regenerate at aal 1: %v", err)
	}
	// A repeat enrollment replaces the pending secret.
	if _, _, err := e.svc.BeginTOTPEnrollment(ctx, ses); err != nil {
		t.Fatal(err)
	}
	secret, _, err := e.svc.BeginTOTPEnrollment(ctx, ses)
	if err != nil {
		t.Fatal(err)
	}
	a.secret, _ = b32.DecodeString(secret)
	if _, err := e.svc.ConfirmTOTPEnrollment(ctx, ses, "000000", orgIP, "test"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wrong first code: %v", err)
	}
	res, err := e.svc.ConfirmTOTPEnrollment(ctx, ses, a.code(), orgIP, "test")
	if err != nil {
		t.Fatal(err)
	}
	if res.Session.AAL != 2 || res.Session.ID == ses.ID || res.Session.OrganizationID != a.org.ID || res.Session.UserID != a.userID ||
		!res.Session.MFAEnrolled || len(res.RecoveryCodes) != recoveryCodeCount || res.Token == oldTok {
		t.Fatalf("step-up result: %+v", res)
	}
	if until := time.Until(res.Session.ExpiresAt); until < 11*time.Hour {
		t.Fatalf("aal 2 session lasts %v", until)
	}
	// The password-only token stops working; the new one has aal 2.
	if _, err := e.svc.Authenticate(ctx, oldTok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("old token: %v", err)
	}
	got, err := e.svc.Authenticate(ctx, res.Token)
	if err != nil || got.AAL != 2 || got.Principal().AAL != 2 {
		t.Fatalf("new token: %+v %v", got, err)
	}
	// Enrolled: a second authenticator cannot be added.
	if _, _, err := e.svc.BeginTOTPEnrollment(ctx, got); !errors.Is(err, ErrMFAEnrolled) {
		t.Fatalf("second enrollment: %v", err)
	}

	_, ses2 := a.login()
	if !ses2.MFAEnrolled {
		t.Fatal("sign-in does not report the enrolled authenticator")
	}
	if _, err := e.svc.ConfirmTOTPEnrollment(ctx, ses2, a.code(), orgIP, "test"); !errors.Is(err, ErrMFAEnrolled) {
		t.Fatalf("confirm when enrolled: %v", err)
	}
	if _, err := e.svc.VerifyTOTP(ctx, ses2, "000000", orgIP, "test"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wrong code: %v", err)
	}
	code := a.code()
	if _, err := e.svc.VerifyTOTP(ctx, ses2, code, orgIP, "test"); err != nil {
		t.Fatal(err)
	}
	// The same time step is accepted once, also from another session.
	_, ses3 := a.login()
	if _, err := e.svc.VerifyTOTP(ctx, ses3, code, orgIP, "test"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("replayed code: %v", err)
	}
	// A session that was already stepped up cannot be stepped up again.
	if _, err := e.svc.VerifyTOTP(ctx, ses2, a.code(), orgIP, "test"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("revoked session stepped up: %v", err)
	}

	want := []string{
		"identity.login.password_accepted", "identity.mfa.totp_enrollment_started", "identity.mfa.totp_enrollment_started",
		"identity.mfa.failed", "identity.mfa.verified",
		"identity.login.password_accepted", "identity.mfa.failed", "identity.mfa.verified",
		"identity.login.password_accepted", "identity.mfa.failed",
	}
	if got := e.te.TenantActions(t, a.org.ID); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("chain:\n got %v\nwant %v", got, want)
	}
	var lastLogin *time.Time
	if err := e.te.Superuser(t, a.org.ID).QueryRow(ctx, `SELECT last_login_at FROM users`).Scan(&lastLogin); err != nil || lastLogin == nil {
		t.Fatalf("last_login_at: %v %v", lastLogin, err)
	}
}

func TestOrgMFARecoveryCodes(t *testing.T) {
	e := newOrgEnv(t, nil)
	ctx := tenanttest.Ctx(t)
	a := e.account("acme", "alice@example.com")
	codes := a.enroll().RecoveryCodes
	su := e.te.Superuser(t, a.org.ID)

	// A locked authenticator refuses even the right code.
	if _, err := su.Exec(ctx, `UPDATE user_totp SET failed_attempts = $1`, totpLockout); err != nil {
		t.Fatal(err)
	}
	_, ses := a.login()
	if _, err := e.svc.VerifyTOTP(ctx, ses, a.code(), orgIP, "test"); !errors.Is(err, ErrMFALocked) {
		t.Fatalf("locked: %v", err)
	}
	if _, err := e.svc.VerifyRecoveryCode(ctx, ses, "not-a-code", orgIP, "test"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("malformed recovery code: %v", err)
	}
	res, err := e.svc.VerifyRecoveryCode(ctx, ses, " "+strings.ToUpper(codes[0])+" ", orgIP, "test")
	if err != nil {
		t.Fatal(err)
	}
	if res.Session.AAL != 2 || res.RecoveryCodesRemaining == nil || *res.RecoveryCodesRemaining != recoveryCodeCount-1 {
		t.Fatalf("recovery result: %+v", res)
	}
	// The code unlocked the authenticator and is spent.
	if r := a.verified(); r.Session.AAL != 2 {
		t.Fatal("not unlocked")
	}
	_, ses = a.login()
	if _, err := e.svc.VerifyRecoveryCode(ctx, ses, codes[0], orgIP, "test"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("spent code: %v", err)
	}

	// Regeneration needs aal 2 and a current code; old unused codes stop
	// working.
	full := a.verified()
	if _, err := e.svc.RegenerateRecoveryCodes(ctx, full.Session, "000000"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("regenerate with a wrong code: %v", err)
	}
	fresh, err := e.svc.RegenerateRecoveryCodes(ctx, full.Session, a.code())
	if err != nil || len(fresh) != recoveryCodeCount {
		t.Fatalf("regenerate: %v", err)
	}
	_, ses = a.login()
	if _, err := e.svc.VerifyRecoveryCode(ctx, ses, codes[1], orgIP, "test"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("revoked code: %v", err)
	}
	if _, err := e.svc.VerifyRecoveryCode(ctx, ses, fresh[0], orgIP, "test"); err != nil {
		t.Fatalf("new code: %v", err)
	}
	if a := e.te.TenantActions(t, a.org.ID); !strings.Contains(strings.Join(a, ","), "identity.mfa.recovery_codes_regenerated") {
		t.Fatalf("regeneration not recorded: %v", a)
	}
}

// Factors are bound to their organization: a sealed secret or recovery
// code copied to another organization, even for the same account id, does
// not verify.
func TestOrgMFAFactorsAreBoundToTheirOrganization(t *testing.T) {
	e := newOrgEnv(t, nil)
	ctx := tenanttest.Ctx(t)
	a := e.account("acme", "alice@example.com")
	codes := a.enroll().RecoveryCodes
	globex := e.te.Org(t, "globex")
	hash, err := e.h.Hash(ctx, acmePassword)
	if err != nil {
		t.Fatal(err)
	}
	// The same account id in another organization, with acme's factors
	// copied over by someone with database access.
	var sealed []byte
	if err := e.te.Superuser(t, a.org.ID).QueryRow(ctx, `SELECT secret_ciphertext FROM user_totp`).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	rows, err := e.te.Superuser(t, a.org.ID).Query(ctx, `SELECT code_hash FROM user_recovery_codes`)
	if err != nil {
		t.Fatal(err)
	}
	var hashes [][]byte
	for rows.Next() {
		var h []byte
		if err := rows.Scan(&h); err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, h)
	}
	rows.Close()
	g := e.te.Superuser(t, globex.ID)
	if _, err := g.Exec(ctx, `INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3)`, a.userID, a.email, hash); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Exec(ctx, `INSERT INTO user_totp (user_id, secret_ciphertext, confirmed_at) VALUES ($1, $2, now())`, a.userID, sealed); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Exec(ctx, `INSERT INTO user_recovery_codes (user_id, code_hash) SELECT $1, h FROM unnest($2::bytea[]) AS h`, a.userID, hashes); err != nil {
		t.Fatal(err)
	}
	_, ses, err := e.svc.Login(ctx, "globex", a.email, acmePassword, orgIP, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.VerifyTOTP(ctx, ses, a.code(), orgIP, "test"); err == nil {
		t.Fatal("a secret sealed for acme verified in globex")
	}
	if _, err := e.svc.VerifyRecoveryCode(ctx, ses, codes[0], orgIP, "test"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("acme recovery code in globex: %v", err)
	}
	if e.liveAAL2Sessions() != 1 { // acme's enrollment session only
		t.Fatalf("%d aal 2 sessions", e.liveAAL2Sessions())
	}
}

func TestOrgMFALockouts(t *testing.T) {
	e := newOrgEnv(t, nil)
	ctx := tenanttest.Ctx(t)
	a := e.account("acme", "alice@example.com")
	a.enroll()
	_, ses := a.login()
	for range orgMFALockout.Max {
		if _, err := e.svc.VerifyTOTP(ctx, ses, "000000", orgIP, "test"); !errors.Is(err, ErrInvalidCode) {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.VerifyTOTP(ctx, ses, a.code(), orgIP, "test"); !errors.Is(err, ErrThrottled) {
		t.Fatalf("after %d failures: %v", orgMFALockout.Max, err)
	}
	if _, err := e.svc.VerifyRecoveryCode(ctx, ses, "aaaa-aaaa-aaaa-aaaa", orgIP, "test"); !errors.Is(err, ErrThrottled) {
		t.Fatalf("recovery code while throttled: %v", err)
	}
	// A completed step-up clears the count.
	c := e.account("initech", "carol@example.com")
	c.enroll()
	for range 2 {
		_, cs := c.login()
		for range orgMFALockout.Max - 1 {
			if _, err := e.svc.VerifyTOTP(ctx, cs, "000000", orgIP, "test"); !errors.Is(err, ErrInvalidCode) {
				t.Fatal(err)
			}
		}
		if _, err := e.svc.VerifyTOTP(ctx, cs, c.code(), orgIP, "test"); err != nil {
			t.Fatalf("count not cleared by a success: %v", err)
		}
	}
	// Uncounted failures fail closed.
	u := newOrgEnv(t, &uncounted{})
	b := u.account("globex", "bob@example.com")
	b.enroll()
	_, bs := b.login()
	if _, err := u.svc.VerifyTOTP(ctx, bs, "000000", orgIP, "test"); err == nil || errors.Is(err, ErrInvalidCode) {
		t.Fatalf("uncounted failure: %v", err)
	}
}

// A step-up that cannot be recorded, or of an account disabled meanwhile,
// issues no session and leaves the password-only session as it was.
func TestOrgStepUpFailsClosed(t *testing.T) {
	e := newOrgEnv(t, nil)
	ctx := tenanttest.Ctx(t)
	a := e.account("acme", "alice@example.com")
	a.enroll()
	n, _ := tenancy.NamesFor(a.org.ID)
	su := e.te.Superuser(t, a.org.ID)
	before := e.liveAAL2Sessions()

	tok, ses := a.login()
	if _, err := su.Exec(ctx, `REVOKE INSERT ON audit_log FROM `+n.App); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.VerifyTOTP(ctx, ses, a.code(), orgIP, "test"); err == nil {
		t.Fatal("unrecorded step-up succeeded")
	}
	if e.liveAAL2Sessions() != before {
		t.Fatal("an unrecorded step-up issued a session")
	}
	if got, err := e.svc.Authenticate(ctx, tok); err != nil || got.AAL != 1 {
		t.Fatalf("password-only session after a failed step-up: %+v %v", got, err)
	}
	if _, err := su.Exec(ctx, `GRANT INSERT ON audit_log TO `+n.App); err != nil {
		t.Fatal(err)
	}

	// A session handed in with another account's session id (never possible
	// through Authenticate) is refused, and the other session survives.
	other := e.account("globex", "bob@example.com")
	otherTok, otherSes := other.login()
	_, ses = a.login()
	forged := ses
	forged.ID = otherSes.ID
	if _, err := e.svc.VerifyTOTP(ctx, forged, a.code(), orgIP, "test"); err == nil {
		t.Fatal("stepped up through another account's session")
	}
	if e.liveAAL2Sessions() != before {
		t.Fatal("a forged step-up issued a session")
	}
	if _, err := e.svc.Authenticate(ctx, otherTok); err != nil {
		t.Fatalf("the other account's session was revoked: %v", err)
	}

	_, ses = a.login()
	if _, err := su.Exec(ctx, `UPDATE users SET status = 'disabled'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.VerifyTOTP(ctx, ses, a.code(), orgIP, "test"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("disabled account stepped up: %v", err)
	}
	if e.liveAAL2Sessions() != before {
		t.Fatal("a disabled account got a session")
	}
}

// The runtime role can enroll, verify and consume factors but cannot
// delete them, replace a confirmed secret, rewind the replay marker or
// restore a spent recovery code.
func TestOrgMFARuntimeRoleLimits(t *testing.T) {
	e := newOrgEnv(t, nil)
	ctx := tenanttest.Ctx(t)
	a := e.account("acme", "alice@example.com")
	a.enroll()
	_, ses := a.login()
	if _, err := e.te.Superuser(t, a.org.ID).Exec(ctx, `UPDATE user_recovery_codes SET used_at = now() WHERE id = (SELECT id FROM user_recovery_codes ORDER BY id LIMIT 1)`); err != nil {
		t.Fatal(err)
	}
	conn, err := e.te.Router.Acquire(ctx, ses.Principal())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	for q, want := range map[string]string{
		`DELETE FROM user_totp`:           "permission denied",
		`DELETE FROM user_recovery_codes`: "permission denied",
		`UPDATE user_totp SET secret_ciphertext = secret_ciphertext || '\x00'::bytea`: "cannot be changed",
		`UPDATE user_totp SET confirmed_at = NULL`:                                    "cannot be changed",
		`UPDATE user_totp SET last_used_step = 0`:                                     "cannot move backwards",
		`UPDATE user_recovery_codes SET used_at = NULL WHERE used_at IS NOT NULL`:     "cannot be restored",
		`UPDATE user_recovery_codes SET code_hash = code_hash`:                        "permission denied",
		`UPDATE user_totp SET user_id = gen_random_uuid()`:                            "permission denied",
	} {
		if _, err := conn.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v (want %q)", q, err, want)
		}
	}
}

func TestOrgMFAHTTP(t *testing.T) {
	e := newOrgEnv(t, nil)
	a := e.account("acme", "alice@example.com")
	resp := e.post("/org/v1/auth/login", `{"organization":"acme","email":"alice@example.com","password":"`+acmePassword+`"}`, "")
	var v orgMFAResponse
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil || resp.StatusCode != http.StatusOK || v.User.MFAEnrolled || !v.Session.MFARequired {
		t.Fatalf("login: %d %+v %v", resp.StatusCode, v, err)
	}
	pending := OrgCookieName + "=" + orgCookie(t, resp).Value

	resp = e.post("/org/v1/auth/mfa/totp/enrollment", "{}", pending)
	var en enrollmentResponse
	if err := json.NewDecoder(resp.Body).Decode(&en); err != nil || resp.StatusCode != http.StatusOK || !strings.HasPrefix(en.OTPAuthURI, "otpauth://totp/") {
		t.Fatalf("enrollment: %d %v", resp.StatusCode, err)
	}
	a.secret, _ = b32.DecodeString(en.Secret)
	if resp := e.post("/org/v1/auth/mfa/totp/enrollment/confirm", `{"code":"000000"}`, pending); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d", resp.StatusCode)
	}
	if resp := e.post("/org/v1/auth/mfa/totp/enrollment/confirm", `{"code":"1","extra":1}`, pending); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad body: %d", resp.StatusCode)
	}
	resp = e.post("/org/v1/auth/mfa/totp/enrollment/confirm", `{"code":"`+a.code()+`"}`, pending)
	v = orgMFAResponse{}
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil || resp.StatusCode != http.StatusOK ||
		v.Session.AAL != 2 || v.Session.MFARequired || !v.User.MFAEnrolled || len(v.RecoveryCodes) != recoveryCodeCount {
		t.Fatalf("confirm: %d %+v %v", resp.StatusCode, v, err)
	}
	full := OrgCookieName + "=" + orgCookie(t, resp).Value
	if resp := e.req(http.MethodGet, "/org/v1/auth/session", "", pending); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("pending cookie after step-up: %d", resp.StatusCode)
	}
	resp = e.req(http.MethodGet, "/org/v1/auth/session", "", full)
	v = orgMFAResponse{}
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil || resp.StatusCode != http.StatusOK || !v.User.MFAEnrolled || v.Session.AAL != 2 {
		t.Fatalf("session: %d %+v %v", resp.StatusCode, v, err)
	}
	if resp := e.post("/org/v1/auth/mfa/totp/enrollment", "{}", full); resp.StatusCode != http.StatusConflict {
		t.Fatalf("second enrollment: %d", resp.StatusCode)
	}
	if resp := e.post("/org/v1/auth/mfa/recovery-codes", `{"code":"`+a.code()+`"}`, full); resp.StatusCode != http.StatusOK {
		t.Fatalf("regenerate: %d", resp.StatusCode)
	}
	if resp := e.post("/org/v1/auth/mfa/totp/verify", `{"code":"`+a.code()+`"}`, full, "Sec-Fetch-Site", "cross-site"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site verify: %d", resp.StatusCode)
	}

	// RequireMFA admits aal 2 only.
	r := chi.NewRouter()
	r.With(e.svc.RequireSession, e.svc.RequireMFA).Get("/probe", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	probe := httptest.NewServer(r)
	t.Cleanup(probe.Close)
	tok, _ := a.login()
	for cookie, want := range map[string]int{"": http.StatusUnauthorized, OrgCookieName + "=" + tok: http.StatusForbidden, full: http.StatusNoContent} {
		req, _ := http.NewRequest(http.MethodGet, probe.URL+"/probe", nil)
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("probe with %q: %d, want %d", cookie, resp.StatusCode, want)
		}
	}
}

func TestOrgMFARealmKeysDiffer(t *testing.T) {
	platform, err := newRealmKeys(testOrgMFAKey, platformMFARealm)
	if err != nil {
		t.Fatal(err)
	}
	org, err := newRealmKeys(testOrgMFAKey, orgMFARealm)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := platform.seal("x", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := org.open("x", sealed); err == nil {
		t.Fatal("a platform-sealed secret opened with the organization keys")
	}
	if string(platform.recoveryHash("x", "CODE")) == string(org.recoveryHash("x", "CODE")) {
		t.Fatal("recovery hashes are equal across realms")
	}
}
