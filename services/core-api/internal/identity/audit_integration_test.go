package identity

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
)

type auditRow struct {
	ActorType, ActorID, Action, Outcome, TargetID, IP, Details string
}

func (e *env) auditRows() []auditRow {
	e.t.Helper()
	rows, err := e.app.Query(testCtx(e.t), `SELECT actor_type, actor_id, action, outcome, target_id, ip, details FROM platform_audit_log ORDER BY seq`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var r auditRow
		if err := rows.Scan(&r.ActorType, &r.ActorID, &r.Action, &r.Outcome, &r.TargetID, &r.IP, &r.Details); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func actions(rows []auditRow) string {
	var s []string
	for _, r := range rows {
		s = append(s, r.Action+":"+r.Outcome)
	}
	return strings.Join(s, ",")
}

// Security events land in the hash chain with the acting admin, and the
// chain verifies. Secrets never appear in it.
func TestSecurityEventsAreAudited(t *testing.T) {
	e := newEnv(t)
	var adminID string
	if err := e.app.QueryRow(testCtx(t), `SELECT id::text FROM platform_admins`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}

	// Failed logins: unknown account (no target) and wrong password.
	e.do(http.MethodPost, "/platform/v1/auth/login", `{"email":"nobody@hosty.example","password":"wrong-password-123456"}`, "")
	e.do(http.MethodPost, "/platform/v1/auth/login", `{"email":"`+adminEmail+`","password":"wrong-password-123456"}`, "")
	full := e.loginMFA() // password accepted, enrollment started, MFA verified
	if r := e.post("/platform/v1/auth/mfa/totp/verify", codeBody(e.wrongCode()), e.login(adminPassword)); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d", r.StatusCode)
	}
	if r := e.post("/platform/v1/auth/logout", "{}", full); r.StatusCode != http.StatusNoContent {
		t.Fatalf("logout: %d", r.StatusCode)
	}

	rows := e.auditRows()
	want := "identity.login.failed:failure,identity.login.failed:failure," +
		"identity.login.password_accepted:success,identity.mfa.totp_enrollment_started:success,identity.mfa.verified:success," +
		"identity.login.password_accepted:success,identity.mfa.failed:failure,identity.session.logout:success"
	if got := actions(rows); got != want {
		t.Fatalf("audit actions:\n got %s\nwant %s", got, want)
	}
	if rows[0].ActorType != audit.ActorAnonymous || rows[0].TargetID != "" || !strings.Contains(rows[0].Details, "unknown_account") {
		t.Fatalf("unknown-account entry: %+v", rows[0])
	}
	if rows[1].TargetID != adminID || !strings.Contains(rows[1].Details, "wrong_password") || rows[1].IP == "" {
		t.Fatalf("wrong-password entry: %+v", rows[1])
	}
	if v := rows[4]; v.ActorType != audit.ActorPlatformAdmin || v.ActorID != adminID || !strings.Contains(v.Details, `"factor":"totp_enrollment"`) {
		t.Fatalf("mfa entry: %+v", v)
	}
	for _, r := range rows {
		for _, secret := range []string{adminEmail, "nobody@hosty.example", adminPassword, "wrong-password", full} {
			if strings.Contains(r.Details+r.ActorID+r.TargetID, secret) {
				t.Fatalf("audit entry %s leaks %q", r.Action, secret)
			}
		}
	}
	if _, err := audit.Verify(testCtx(t), e.app, nil); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

// A failed audit write rolls back the step-up it records: no aal 2
// session exists without its audit entry.
func TestStepUpFailsClosedWithoutAudit(t *testing.T) {
	e := newEnv(t)
	tok := e.login(adminPassword)
	// Revoke the runtime role's right to append, as a broken audit table would.
	if _, err := e.admin.Exec(testCtx(t), `REVOKE INSERT ON platform_audit_log FROM cp_app_rw`); err != nil {
		t.Fatal(err)
	}
	resp := e.post("/platform/v1/auth/mfa/totp/enrollment", "{}", tok)
	var en enrollmentResponse
	if err := json.NewDecoder(resp.Body).Decode(&en); err != nil {
		t.Fatal(err)
	}
	e.totpSecret, _ = b32.DecodeString(en.Secret)
	if r := e.post("/platform/v1/auth/mfa/totp/enrollment/confirm", codeBody(e.code()), tok); r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("confirm without audit: %d, want 503", r.StatusCode)
	}
	var n int
	if err := e.app.QueryRow(testCtx(t), `SELECT count(*) FROM platform_admin_sessions WHERE aal = 2`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("aal 2 sessions: %d %v", n, err)
	}
	var adminID string
	if err := e.app.QueryRow(testCtx(t), `SELECT id::text FROM platform_admins`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	if enrolled, err := e.ids.MFAEnrolled(testCtx(t), adminID); err != nil || enrolled {
		t.Fatalf("TOTP confirmed without its audit entry: %v %v", enrolled, err)
	}
}

// The audit API is a privileged route: aal 2 and platform.audit_log.read.
func TestAuditAPI(t *testing.T) {
	e := newEnv(t)
	pending := e.login(adminPassword)
	for _, path := range []string{"/platform/v1/audit/entries", "/platform/v1/audit/head"} {
		if got := e.status(path, ""); got != http.StatusUnauthorized {
			t.Fatalf("%s unauthenticated: %d", path, got)
		}
		if got := e.status(path, pending); got != http.StatusForbidden {
			t.Fatalf("%s aal 1: %d", path, got)
		}
	}
	full := e.loginMFA()
	resp := e.do(http.MethodGet, "/platform/v1/audit/entries?limit=200", "", full)
	var page struct {
		Entries []struct {
			Seq    int64  `json:"seq"`
			Action string `json:"action"`
			Hash   string `json:"hash"`
		} `json:"entries"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil || resp.StatusCode != http.StatusOK || len(page.Entries) == 0 {
		t.Fatalf("entries: %d %v %+v", resp.StatusCode, err, page)
	}
	resp = e.do(http.MethodGet, "/platform/v1/audit/head", "", full)
	var head struct {
		Seq  int64  `json:"seq"`
		Hash string `json:"hash"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&head); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("head: %d %v", resp.StatusCode, err)
	}
	last := page.Entries[len(page.Entries)-1]
	if head.Seq != last.Seq || head.Hash != last.Hash {
		t.Fatalf("head %+v does not match last entry %+v", head, last)
	}
}
