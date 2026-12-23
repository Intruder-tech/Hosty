package identity

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/ratelimit"
)

// sharedLimiter returns a limiter over the test Valkey, or skips.
func sharedLimiter(t *testing.T) *ratelimit.Limiter {
	t.Helper()
	addr := os.Getenv("CORE_API_TEST_VALKEY_ADDR")
	if addr == "" {
		t.Skip("CORE_API_TEST_VALKEY_ADDR not set")
	}
	o := ratelimit.ValkeyOptions{Addr: addr}
	if p := os.Getenv("CORE_API_TEST_VALKEY_PASSWORD"); p != "" {
		o.Password = func(context.Context) (string, error) { return p, nil }
	}
	v, err := ratelimit.NewValkey(testCtx(t), o, discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	// A round trip can exceed the 250 ms default under -race with parallel
	// test packages (CI run 51436458565).
	return ratelimit.New(v, discard).WithCallTimeout(5 * time.Second)
}

// unreachableLimiter imitates a Valkey outage.
func unreachableLimiter(t *testing.T) *ratelimit.Limiter {
	t.Helper()
	v, err := ratelimit.NewValkey(testCtx(t), ratelimit.ValkeyOptions{Addr: "127.0.0.1:1"}, discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return ratelimit.New(v, discard)
}

// uniqueAdmin creates an admin whose email and client address no earlier run
// used, since shared lockouts outlive a test for their window.
func uniqueAdmin(t *testing.T, e *env) (string, netip.Addr) {
	t.Helper()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	email := "lockout-" + hex.EncodeToString(b) + "@hosty.example"
	if _, err := CreateAdmin(testCtx(t), e.admin, e.h, email, adminPassword); err != nil {
		t.Fatal(err)
	}
	return email, netip.AddrFrom4([4]byte{198, 18, b[0], b[1]})
}

// Failures counted by one instance lock the account on every instance, and a
// success on one clears it for all.
func TestLoginLockoutIsSharedAcrossInstances(t *testing.T) {
	l1, l2 := sharedLimiter(t), sharedLimiter(t)
	e := newEnvWith(t, func(o *Options) { o.Limits = l1 })
	other, err := NewService(testCtx(t), e.app, Options{
		IdleTimeout: e.ids.opts.IdleTimeout, MaxAge: e.ids.opts.MaxAge, Argon2: testParams,
		MFAKey: e.ids.opts.MFAKey, Limits: l2,
	}, discard)
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCtx(t)
	email, ip := uniqueAdmin(t, e)

	for i := range emailLockout.Max - 1 {
		ids := e.ids
		if i%2 == 1 {
			ids = other
		}
		if _, _, err := ids.Login(ctx, email, "wrong-password-but-long", ip, "test"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("failure %d: %v", i, err)
		}
	}
	// One short of the limit: a correct password still signs in, and the
	// success clears the count for both instances.
	if _, _, err := other.Login(ctx, email, adminPassword, ip, "test"); err != nil {
		t.Fatalf("below the limit: %v", err)
	}
	for i := range emailLockout.Max {
		ids := e.ids
		if i%2 == 1 {
			ids = other
		}
		if _, _, err := ids.Login(ctx, email, "wrong-password-but-long", ip, "test"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("failure %d after reset: %v", i, err)
		}
	}
	for name, ids := range map[string]*Service{"first": e.ids, "second": other} {
		if _, _, err := ids.Login(ctx, email, adminPassword, ip, "test"); !errors.Is(err, ErrThrottled) {
			t.Fatalf("%s instance after %d shared failures: %v", name, emailLockout.Max, err)
		}
	}
	// Another account from another address is unaffected.
	email2, ip2 := uniqueAdmin(t, e)
	if _, _, err := e.ids.Login(ctx, email2, adminPassword, ip2, "test"); err != nil {
		t.Fatalf("unrelated account: %v", err)
	}
}

// With the lockout store unreachable, sign-in fails closed with 503 instead
// of verifying passwords without counting failures.
func TestLoginFailsClosedWithoutLockoutStore(t *testing.T) {
	e := newEnvWith(t, func(o *Options) { o.Limits = unreachableLimiter(t) })
	if _, _, err := e.ids.Login(testCtx(t), adminEmail, adminPassword, netip.MustParseAddr("192.0.2.1"), "test"); !errors.Is(err, ratelimit.ErrUnavailable) {
		t.Fatalf("Login: %v", err)
	}
	resp := e.do(http.MethodPost, "/platform/v1/auth/login", loginBody(adminEmail, adminPassword), "")
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "1" {
		t.Fatalf("login with the lockout store down: %d Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if len(resp.Cookies()) != 0 {
		t.Fatal("no session may be issued")
	}
}

// uncounted passes every check but cannot record failures, like a Valkey
// that answers reads while refusing writes (out of memory).
type uncounted struct{ fails int }

func (*uncounted) Blocked(context.Context, ratelimit.Lockout, string) (bool, error) {
	return false, nil
}
func (u *uncounted) Fail(context.Context, ratelimit.Lockout, string) error {
	u.fails++
	return ratelimit.ErrUnavailable
}
func (*uncounted) Reset(context.Context, ratelimit.Lockout, string) error { return nil }

// A failure that cannot be counted is never reported as a plain wrong
// password or code, so an attacker cannot keep guessing uncounted.
func TestUncountedFailuresFailClosed(t *testing.T) {
	u := &uncounted{}
	e := newEnvWith(t, func(o *Options) { o.Limits = u })
	ctx := testCtx(t)
	if _, _, err := e.ids.Login(ctx, adminEmail, "wrong-password-but-long", netip.MustParseAddr("192.0.2.1"), "test"); !errors.Is(err, ratelimit.ErrUnavailable) {
		t.Fatalf("wrong password, failure not counted: %v", err)
	}
	resp := e.do(http.MethodPost, "/platform/v1/auth/login", loginBody(adminEmail, "wrong-password-but-long"), "")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("login answered %d; want 503", resp.StatusCode)
	}
	// The right password still signs in: nothing needs counting.
	_, ses, err := e.ids.Login(ctx, adminEmail, adminPassword, netip.MustParseAddr("192.0.2.1"), "test")
	if err != nil {
		t.Fatalf("right password: %v", err)
	}
	if _, _, err := e.ids.BeginTOTPEnrollment(ctx, ses); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ids.ConfirmTOTPEnrollment(ctx, ses, "000000", netip.Addr{}, "test"); !errors.Is(err, ratelimit.ErrUnavailable) {
		t.Fatalf("wrong code, failure not counted: %v", err)
	}
	if u.fails < 3 {
		t.Fatalf("%d failures attempted; want each one counted", u.fails)
	}
}

func TestUncountedPasskeyFailureFailsClosed(t *testing.T) {
	e := newEnvWith(t, func(o *Options) { o.Limits = &uncounted{} })
	tok := e.loginMFA()
	resp := e.post("/platform/v1/auth/mfa/passkeys/registration", registrationBody(e.code(), "laptop"), tok)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("registration begin: %d", resp.StatusCode)
	}
	resp = e.post("/platform/v1/auth/mfa/passkeys/registration/finish", "{}", tok)
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "1" {
		t.Fatalf("rejected passkey, failure not counted: %d; want 503", resp.StatusCode)
	}
}
