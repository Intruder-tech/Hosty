package identity

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/authz"
)

// Privileged platform actions need a second factor proved within
// authz.RecentAuthWindow (unit 2.7b): an older aal 2 session is told to
// verify again, verifying replaces it, and the same request then succeeds.
func TestPlatformPrivilegedActionsNeedRecentMFA(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	az, err := authz.NewEvaluator(authz.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	enf := authz.NewEnforcer(az, PlatformPrincipal, discard)
	teapot := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	serve := func(action authz.Action, tok string) (int, string) {
		h := e.ids.RequireSession(e.ids.RequireMFA(enf.Require(action, nil)(teapot)))
		req := httptest.NewRequest(http.MethodPost, "/x", nil)
		req.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// AuthAt is the second factor's time: none below aal 2.
	pending := e.login(adminPassword)
	full := e.loginMFA()
	for tok, wantZero := range map[string]bool{pending: true, full: false} {
		ses, err := e.ids.Authenticate(ctx, tok)
		if err != nil {
			t.Fatal(err)
		}
		if ses.AuthAt.IsZero() != wantZero || (!wantZero && time.Since(ses.AuthAt) > time.Minute) {
			t.Fatalf("aal %d session: AuthAt %v", ses.AAL, ses.AuthAt)
		}
	}
	privileged := []authz.Action{authz.PlatformOrganizationsCreate, authz.PlatformOrganizationsSusp, authz.PlatformOrganizationsInviteOwner}
	for _, a := range privileged {
		if code, _ := serve(a, full); code != http.StatusTeapot {
			t.Fatalf("fresh %s: %d", a, code)
		}
	}

	if _, err := e.admin.Exec(ctx, `UPDATE platform_admin_sessions SET created_at = now() - make_interval(secs => $1)
		WHERE revoked_at IS NULL`, (authz.RecentAuthWindow + time.Minute).Seconds()); err != nil {
		t.Fatal(err)
	}
	for _, a := range privileged {
		if code, body := serve(a, full); code != http.StatusForbidden || !strings.Contains(body, authz.RecentAuthRequired) {
			t.Errorf("stale %s: %d %s", a, code, body)
		}
	}
	// Reading needs no fresh factor, and the caller still holds the
	// privileged actions (they verify again before use).
	if code, _ := serve(authz.PlatformOrganizationsRead, full); code != http.StatusTeapot {
		t.Errorf("stale read: %d", code)
	}
	me := e.do(http.MethodGet, "/platform/v1/authz/me", "", full)
	b, _ := io.ReadAll(me.Body)
	me.Body.Close()
	if me.StatusCode != http.StatusOK || !strings.Contains(string(b), string(authz.PlatformOrganizationsCreate)) {
		t.Errorf("me lost a held action: %d %s", me.StatusCode, b)
	}

	resp := e.post("/platform/v1/auth/mfa/totp/verify", codeBody(e.code()), full)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify again: %d", resp.StatusCode)
	}
	fresh := sessionCookie(t, resp)
	for _, a := range privileged {
		if code, _ := serve(a, fresh); code != http.StatusTeapot {
			t.Errorf("after verifying %s: %d", a, code)
		}
	}
	if code, _ := serve(authz.PlatformOrganizationsCreate, full); code != http.StatusUnauthorized {
		t.Errorf("replaced session: %d", code)
	}
}
