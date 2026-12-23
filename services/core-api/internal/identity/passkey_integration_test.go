package identity

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5/pgconn"
)

// Passkey integration tests, driven by a software authenticator
// (passkey_test.go). Skipped without CORE_API_TEST_DATABASE_URL.

const pk = "/platform/v1/auth/mfa/passkeys"

func readAll(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func registrationBody(code, name string) string {
	b, _ := json.Marshal(passkeyRegistrationRequest{Code: code, Name: name})
	return string(b)
}

func storedCred(t *testing.T, record []byte) webauthn.Credential {
	t.Helper()
	var c webauthn.Credential
	if err := json.Unmarshal(record, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func issuesSession(resp *http.Response) bool {
	for _, c := range resp.Cookies() {
		if c.Name == CookieName && c.Value != "" {
			return true
		}
	}
	return false
}

// registerPasskey registers a on the aal 2 session tok and returns its id.
func (e *env) registerPasskey(tok string, a *softAuthenticator, name string) string {
	e.t.Helper()
	resp := e.post(pk+"/registration", registrationBody(e.code(), name), tok)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("registration begin: %d %s", resp.StatusCode, readAll(e.t, resp))
	}
	resp = e.post(pk+"/registration/finish", a.register(readAll(e.t, resp)), tok)
	if resp.StatusCode != http.StatusCreated {
		e.t.Fatalf("registration finish: %d %s", resp.StatusCode, readAll(e.t, resp))
	}
	var info PasskeyInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		e.t.Fatal(err)
	}
	return info.ID
}

// assertion runs an assertion ceremony on tok with a and returns the finish
// response.
func (e *env) assertion(tok string, a *softAuthenticator) *http.Response {
	e.t.Helper()
	resp := e.post(pk+"/assertion", "{}", tok)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("assertion begin: %d %s", resp.StatusCode, readAll(e.t, resp))
	}
	return e.post(pk+"/assertion/finish", a.assert(readAll(e.t, resp)), tok)
}

func TestPasskeyRegistrationAndLogin(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	full := e.loginMFA()

	// The registration options carry the configured RP, require user
	// verification and ask for no attestation.
	resp := e.post(pk+"/registration", registrationBody(e.code(), "Laptop"), full)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("registration begin: %d", resp.StatusCode)
	}
	opts := readAll(t, resp)
	var cc struct {
		PublicKey struct {
			RP struct {
				ID string `json:"id"`
			} `json:"rp"`
			Attestation string `json:"attestation"`
			AuthSel     struct {
				UserVerification string `json:"userVerification"`
			} `json:"authenticatorSelection"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(opts, &cc); err != nil {
		t.Fatal(err)
	}
	if cc.PublicKey.RP.ID != testRPID || cc.PublicKey.Attestation != "none" || cc.PublicKey.AuthSel.UserVerification != "required" {
		t.Fatalf("registration options: %s", opts)
	}
	a := newSoftAuthenticator(t)
	resp = e.post(pk+"/registration/finish", a.register(opts), full)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("registration finish: %d %s", resp.StatusCode, readAll(t, resp))
	}

	// The stored key is the authenticator's COSE key, in its own column.
	var pub []byte
	if err := e.admin.QueryRow(ctx, `SELECT public_key FROM platform_admin_passkeys`).Scan(&pub); err != nil || !bytes.Equal(pub, a.coseKey()) {
		t.Fatalf("stored public key mismatch: %v", err)
	}

	// Password + passkey signs in at aal 2 and rotates the token.
	pending := e.login(adminPassword)
	resp = e.assertion(pending, a)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("assertion: %d %s", resp.StatusCode, readAll(t, resp))
	}
	body := decodeSession(t, resp)
	if body.Session.AAL != 2 || !body.Admin.PasskeyEnrolled || !body.Admin.MFAEnrolled || body.RecoveryCodes != nil {
		t.Fatalf("session after passkey: %+v", body.sessionResponse)
	}
	full2 := sessionCookie(t, resp)
	if e.status("/platform/v1/auth/session", pending) != http.StatusUnauthorized {
		t.Fatal("pending token must be revoked by step-up")
	}

	// The counter and last use are written back.
	var used bool
	var record []byte
	if err := e.admin.QueryRow(ctx,
		`SELECT last_used_at IS NOT NULL, record FROM platform_admin_passkeys`).Scan(&used, &record); err != nil {
		t.Fatal(err)
	}
	if !used || storedCred(t, record).Authenticator.SignCount != 1 {
		t.Fatalf("record not updated: used=%v %s", used, record)
	}

	// Listing returns names, never key material.
	resp = e.do(http.MethodGet, pk, "", full2)
	list := readAll(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(list), `"name":"Laptop"`) ||
		strings.Contains(string(list), "public") || strings.Contains(string(list), b64u.EncodeToString(a.credID)) {
		t.Fatalf("list: %d %s", resp.StatusCode, list)
	}
	if e.post("/platform/v1/auth/logout-all", "{}", full2).StatusCode != http.StatusNoContent {
		t.Fatal("passkey session must be aal 2")
	}
}

func TestPasskeyRegistrationRequiresStepUp(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	full := e.loginMFA()
	pending := e.login(adminPassword)
	a := newSoftAuthenticator(t)

	if got := e.post(pk+"/registration", registrationBody(e.code(), "x"), pending).StatusCode; got != http.StatusForbidden {
		t.Fatalf("aal 1 registration: %d, want 403", got)
	}
	if got := e.post(pk+"/registration", registrationBody(e.wrongCode(), "x"), full).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("registration without a valid code: %d, want 401", got)
	}
	if got := e.post(pk+"/registration", registrationBody(e.code(), "bad\nname"), full).StatusCode; got != http.StatusBadRequest {
		t.Fatalf("invalid name: %d, want 400", got)
	}
	if got := e.post(pk+"/registration/finish", `{"id":"AA"}`, full).StatusCode; got != http.StatusConflict {
		t.Fatalf("finish without a ceremony: %d, want 409", got)
	}

	// A ceremony is answered once.
	resp := e.post(pk+"/registration", registrationBody(e.code(), "Key"), full)
	opts := readAll(t, resp)
	answer := a.register(opts)
	if got := e.post(pk+"/registration/finish", answer, full).StatusCode; got != http.StatusCreated {
		t.Fatalf("finish: %d", got)
	}
	if got := e.post(pk+"/registration/finish", answer, full).StatusCode; got != http.StatusConflict {
		t.Fatalf("replayed finish: %d, want 409", got)
	}

	// An expired ceremony is refused.
	resp = e.post(pk+"/registration", registrationBody(e.code(), "Other"), full)
	opts = readAll(t, resp)
	if _, err := e.admin.Exec(ctx, `UPDATE platform_admin_webauthn_ceremonies SET expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	if got := e.post(pk+"/registration/finish", newSoftAuthenticator(t).register(opts), full).StatusCode; got != http.StatusConflict {
		t.Fatalf("expired ceremony: %d, want 409", got)
	}

	// The same credential cannot be registered twice.
	resp = e.post(pk+"/registration", registrationBody(e.code(), "Again"), full)
	if got := e.post(pk+"/registration/finish", a.register(readAll(t, resp)), full).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("duplicate credential: %d, want 401", got)
	}
	var n int
	if err := e.admin.QueryRow(ctx, `SELECT count(*) FROM platform_admin_passkeys`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("passkeys stored: %d %v", n, err)
	}
}

func TestPasskeyAssertionRejections(t *testing.T) {
	e := newEnv(t)
	full := e.loginMFA()
	a := newSoftAuthenticator(t)
	e.registerPasskey(full, a, "Key")
	pending := e.login(adminPassword)

	other := newSoftAuthenticator(t)
	cases := []struct {
		name   string
		mutate func() (restore func())
	}{
		{"foreign origin", func() func() { a.origin = "https://evil.example"; return func() { a.origin = testOrigin } }},
		{"foreign rp id", func() func() { a.rpID = "evil.example"; return func() { a.rpID = testRPID } }},
		{"user not verified", func() func() { a.flags = flagUP; return func() { a.flags = flagUP | flagUV } }},
		{"forged signature", func() func() { a.signKey = other.key; return func() { a.signKey = a.key } }},
		{"unknown credential", func() func() { id := a.credID; a.credID = other.credID; return func() { a.credID = id } }},
	}
	for _, c := range cases {
		restore := c.mutate()
		resp := e.assertion(pending, a)
		restore()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", c.name, resp.StatusCode)
		}
		if issuesSession(resp) {
			t.Errorf("%s: a failed assertion must not issue a session", c.name)
		}
	}
	// Five failures throttle the session's second factor.
	if got := e.post(pk+"/assertion", "{}", pending).StatusCode; got != http.StatusTooManyRequests {
		t.Fatalf("after %d failures: %d, want 429", mfaLockout.Max, got)
	}
}

func TestPasskeyAssertionIsSingleUseAndDetectsClones(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	full := e.loginMFA()
	a := newSoftAuthenticator(t)
	e.registerPasskey(full, a, "Key")

	pending := e.login(adminPassword)
	resp := e.post(pk+"/assertion", "{}", pending)
	answer := a.assert(readAll(t, resp))
	if got := e.post(pk+"/assertion/finish", answer, pending).StatusCode; got != http.StatusOK {
		t.Fatalf("assertion: %d", got)
	}
	// Replaying the answer: the ceremony is gone, and against a new
	// ceremony the challenge no longer matches.
	pending = e.login(adminPassword)
	if got := e.post(pk+"/assertion/finish", answer, pending).StatusCode; got != http.StatusConflict {
		t.Fatalf("replay without ceremony: %d, want 409", got)
	}
	e.post(pk+"/assertion", "{}", pending)
	if got := e.post(pk+"/assertion/finish", answer, pending).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("replay against a new challenge: %d, want 401", got)
	}

	// A counter that does not advance indicates a cloned authenticator.
	a.counter-- // assert() increments it back to the stored value
	if got := e.assertion(pending, a).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("cloned authenticator: %d, want 401", got)
	}
	var record []byte
	if err := e.admin.QueryRow(ctx, `SELECT record FROM platform_admin_passkeys`).Scan(&record); err != nil {
		t.Fatal(err)
	}
	if c := storedCred(t, record); c.Authenticator.SignCount != 1 || c.Authenticator.CloneWarning {
		t.Fatalf("a rejected assertion must not be written back: %s", record)
	}
}

func TestPasskeyRevocation(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	full := e.loginMFA()
	id := e.registerPasskey(full, newSoftAuthenticator(t), "Key")
	pending := e.login(adminPassword)

	if got := e.post(pk+"/"+id+"/revoke", "{}", pending).StatusCode; got != http.StatusForbidden {
		t.Fatalf("aal 1 revoke: %d, want 403", got)
	}
	// Another admin cannot revoke it.
	ses, err := e.ids.Authenticate(ctx, full)
	if err != nil {
		t.Fatal(err)
	}
	stranger := ses
	stranger.AdminID = "00000000-0000-7000-8000-000000000000"
	if err := e.ids.RevokePasskey(ctx, stranger, id); !errors.Is(err, ErrPasskeyNotFound) {
		t.Fatalf("revoke by another admin: %v", err)
	}
	for _, bad := range []string{"not-a-uuid", "00000000-0000-7000-8000-000000000000"} {
		if got := e.post(pk+"/"+bad+"/revoke", "{}", full).StatusCode; got != http.StatusNotFound {
			t.Fatalf("revoke %s: %d, want 404", bad, got)
		}
	}
	if got := e.post(pk+"/"+id+"/revoke", "{}", full).StatusCode; got != http.StatusNoContent {
		t.Fatalf("revoke: %d", got)
	}
	if got := e.post(pk+"/"+id+"/revoke", "{}", full).StatusCode; got != http.StatusNotFound {
		t.Fatalf("second revoke: %d, want 404", got)
	}
	if got := e.post(pk+"/assertion", "{}", pending).StatusCode; got != http.StatusConflict {
		t.Fatalf("assertion with only revoked passkeys: %d, want 409", got)
	}
}

// The runtime role may rewrite the credential record (it holds the
// counter), so a key swapped into the record must be ignored in favour of
// the immutable public_key column.
func TestRewrittenRecordCannotSwapKey(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	a := newSoftAuthenticator(t)
	e.registerPasskey(e.loginMFA(), a, "Key")

	attacker := newSoftAuthenticator(t)
	if _, err := e.app.Exec(ctx,
		`UPDATE platform_admin_passkeys SET record = jsonb_set(record, '{publicKey}', to_jsonb($1::text))`,
		base64.StdEncoding.EncodeToString(attacker.coseKey())); err != nil {
		t.Fatal(err)
	}
	pending := e.login(adminPassword)
	a.signKey = attacker.key
	if got := e.assertion(pending, a).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("assertion signed by a key swapped into the record: %d, want 401", got)
	}
	a.signKey = a.key
	if got := e.assertion(pending, a).StatusCode; got != http.StatusOK {
		t.Fatalf("assertion with the registered key: %d, want 200", got)
	}
}

func TestPasskeyLimit(t *testing.T) {
	e := newEnv(t)
	full := e.loginMFA()
	for i := range maxPasskeys {
		e.registerPasskey(full, newSoftAuthenticator(t), "Key "+string(rune('A'+i)))
	}
	if got := e.post(pk+"/registration", registrationBody(e.code(), "One more"), full).StatusCode; got != http.StatusConflict {
		t.Fatalf("registration past the limit: %d, want 409", got)
	}
}

func TestPasskeysDisabledWithoutRelyingParty(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	ids, err := NewService(ctx, e.app, Options{
		IdleTimeout: 30 * time.Minute, MaxAge: 12 * time.Hour, Argon2: testParams, MFAKey: make([]byte, MFAKeyLen),
	}, discard)
	if err != nil {
		t.Fatal(err)
	}
	if ids.PasskeysEnabled() {
		t.Fatal("passkeys must be off without an RP ID")
	}
	if _, err := ids.BeginPasskeyAssertion(ctx, Session{AdminID: "x"}); !errors.Is(err, ErrPasskeysDisabled) {
		t.Fatalf("assertion: %v", err)
	}
	if ok, err := ids.PasskeyEnrolled(ctx, "x"); ok || err != nil {
		t.Fatalf("enrolled: %v %v", ok, err)
	}
}

func TestResetAdminMFARemovesPasskeys(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	e.registerPasskey(e.loginMFA(), newSoftAuthenticator(t), "Key")
	if err := ResetAdminMFA(ctx, e.admin, adminEmail); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.admin.QueryRow(ctx, `SELECT count(*) FROM platform_admin_passkeys`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("passkeys left after reset: %d %v", n, err)
	}
}

func TestRuntimeRoleCannotTamperWithPasskeys(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	full := e.loginMFA()
	id := e.registerPasskey(full, newSoftAuthenticator(t), "Revoked")
	e.registerPasskey(full, newSoftAuthenticator(t), "Live")
	if got := e.post(pk+"/"+id+"/revoke", "{}", full).StatusCode; got != http.StatusNoContent {
		t.Fatalf("revoke: %d", got)
	}
	for name, stmt := range map[string]string{
		"delete passkeys":       `DELETE FROM platform_admin_passkeys`,
		"replace public key":    `UPDATE platform_admin_passkeys SET public_key = public_key`,
		"replace credential id": `UPDATE platform_admin_passkeys SET credential_id = credential_id`,
		"move passkey":          `UPDATE platform_admin_passkeys SET admin_id = admin_id`,
		"flip backup flag":      `UPDATE platform_admin_passkeys SET backup_eligible = NOT backup_eligible`,
		"rename passkey":        `UPDATE platform_admin_passkeys SET name = 'x'`,
		"restore revoked":       `UPDATE platform_admin_passkeys SET revoked_at = NULL WHERE revoked_at IS NOT NULL`,
		"replace user handle":   `UPDATE platform_admin_webauthn_users SET handle = handle`,
		"delete user handle":    `DELETE FROM platform_admin_webauthn_users`,
	} {
		_, err := e.app.Exec(ctx, stmt)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Errorf("%s: want insufficient_privilege (42501), got %v", name, err)
		}
	}
}
