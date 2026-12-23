package org

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/authz"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/health"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/identity"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/tenancy"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/tenanttest"
)

var (
	discard = slog.New(slog.NewTextHandler(io.Discard, nil))
	testIP  = netip.MustParseAddr("192.0.2.1")
)

const password = "organization-test-password"

type env struct {
	t   *testing.T
	te  *tenanttest.Env
	ids *identity.OrgService
	// secrets holds each enrolled account's TOTP secret, by name.
	secrets map[string][]byte
	srv     *httptest.Server
	h       *identity.Hasher
}

func newEnv(t *testing.T) *env {
	t.Helper()
	te := tenanttest.New(t)
	h := identity.NewHasher(identity.Argon2Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}, 2)
	ids, err := identity.NewOrgService(tenanttest.Ctx(t), te.CP, te.Router, identity.OrgOptions{
		IdleTimeout: 30 * time.Minute, MaxAge: 12 * time.Hour, Hasher: h, MFAKey: []byte("0123456789abcdef0123456789abcdef"),
	}, discard)
	if err != nil {
		t.Fatal(err)
	}
	az, err := authz.NewEvaluator(authz.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	svc := New(te.Router, az, ids, discard)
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
			svc.Routes(r, func(h http.Handler) http.Handler { return ids.RequireSession(ids.RequireMFA(h)) })
		},
	}))
	t.Cleanup(srv.Close)
	return &env{t: t, te: te, ids: ids, srv: srv, h: h, secrets: map[string][]byte{}}
}

// structure is one organization with two branches, three departments and
// an account for every role.
type structure struct {
	org        tenancy.Organization
	b1, b2     string
	d1, d2, d3 string // d1, d2 in b1; d3 in b2
	users      map[string]string
}

func (e *env) build(slug string) *structure {
	e.t.Helper()
	ctx := tenanttest.Ctx(e.t)
	s := &structure{org: e.te.Org(e.t, slug), users: map[string]string{}}
	su := e.te.Superuser(e.t, s.org.ID)
	q := func(sql string, args ...any) string {
		e.t.Helper()
		var id string
		if err := su.QueryRow(ctx, sql, args...).Scan(&id); err != nil {
			e.t.Fatalf("%s: %v", sql, err)
		}
		return id
	}
	s.b1 = q(`INSERT INTO branches (name) VALUES ('North') RETURNING id::text`)
	s.b2 = q(`INSERT INTO branches (name) VALUES ('South') RETURNING id::text`)
	s.d1 = q(`INSERT INTO departments (branch_id, name) VALUES ($1, 'Cardiology') RETURNING id::text`, s.b1)
	s.d2 = q(`INSERT INTO departments (branch_id, name) VALUES ($1, 'Radiology') RETURNING id::text`, s.b1)
	s.d3 = q(`INSERT INTO departments (branch_id, name) VALUES ($1, 'Cardiology') RETURNING id::text`, s.b2)
	hash, err := e.h.Hash(ctx, password)
	if err != nil {
		e.t.Fatal(err)
	}
	add := func(name, role string, branch, dept any) {
		e.t.Helper()
		id := q(`INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id::text`, name+"@example.com", hash)
		s.users[name] = id
		if role != "" {
			if _, err := su.Exec(ctx, `INSERT INTO memberships (user_id, role, branch_id, department_id) VALUES ($1, $2, $3, $4)`,
				id, role, branch, dept); err != nil {
				e.t.Fatalf("membership %s: %v", name, err)
			}
		}
	}
	add("owner", "owner", nil, nil)
	add("admin", "admin", nil, nil)
	add("branchadmin", "branch_admin", s.b1, nil)
	add("manager", "department_manager", s.b1, s.d1)
	add("employee", "employee", s.b1, s.d1)
	add("peer", "employee", s.b1, s.d2)
	add("south", "employee", s.b2, s.d3)
	add("customer", "customer", nil, nil)
	add("nomember", "", nil, nil)
	return s
}

// totp computes the RFC 6238 code (SHA-1, 30 s, 6 digits) for secret at t.
func totp(secret []byte, t time.Time) string {
	m := hmac.New(sha1.New, secret)
	_ = binary.Write(m, binary.BigEndian, uint64(t.Unix()/30))
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

// session signs an account in with its password and enrolls TOTP. It
// returns an aal 2 cookie and a fresh password-only (aal 1) cookie.
func (e *env) session(s *structure, name string) (full, pending string) {
	e.t.Helper()
	ctx := tenanttest.Ctx(e.t)
	_, ses, err := e.ids.Login(ctx, s.org.Slug, name+"@example.com", password, testIP, "test")
	if err != nil {
		e.t.Fatalf("login %s: %v", name, err)
	}
	secret, _, err := e.ids.BeginTOTPEnrollment(ctx, ses)
	if err != nil {
		e.t.Fatal(err)
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		e.t.Fatal(err)
	}
	res, err := e.ids.ConfirmTOTPEnrollment(ctx, ses, totp(raw, time.Now()), testIP, "test")
	if err != nil {
		e.t.Fatalf("enroll %s: %v", name, err)
	}
	e.secrets[name] = raw
	tok, _, err := e.ids.Login(ctx, s.org.Slug, name+"@example.com", password, testIP, "test")
	if err != nil {
		e.t.Fatal(err)
	}
	return identity.OrgCookieName + "=" + res.Token, identity.OrgCookieName + "=" + tok
}

func (e *env) get(path, cookie string) (int, map[string]json.RawMessage) {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+path, nil)
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]json.RawMessage
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body
}

// rowIDs lists the sorted "id" of each element of body[field].
func rowIDs(t *testing.T, body map[string]json.RawMessage, field string) []string {
	t.Helper()
	var rows []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body[field], &rows); err != nil {
		t.Fatalf("%s: %v (%s)", field, err, body[field])
	}
	out := []string{}
	for _, r := range rows {
		out = append(out, r.ID)
	}
	slices.Sort(out)
	return out
}

func sorted(v ...string) []string {
	out := append([]string{}, v...)
	slices.Sort(out)
	return out
}

func TestRolesSeeTheirScope(t *testing.T) {
	e := newEnv(t)
	s := e.build("acme")
	other := e.build("globex")
	u := s.users
	everyone := sorted(u["owner"], u["admin"], u["branchadmin"], u["manager"], u["employee"], u["peer"], u["south"], u["customer"], u["nomember"])
	want := map[string]struct{ branches, departments, members []string }{
		"owner":       {sorted(s.b1, s.b2), sorted(s.d1, s.d2, s.d3), everyone},
		"admin":       {sorted(s.b1, s.b2), sorted(s.d1, s.d2, s.d3), everyone},
		"branchadmin": {sorted(s.b1), sorted(s.d1, s.d2), sorted(u["branchadmin"], u["manager"], u["employee"], u["peer"])},
		"manager":     {sorted(s.b1), sorted(s.d1), sorted(u["manager"], u["employee"])},
		"employee":    {sorted(s.b1), sorted(s.d1), sorted(u["employee"])},
		"customer":    {sorted(), sorted(), sorted(u["customer"])},
		"nomember":    {sorted(), sorted(), sorted()},
	}
	for name, w := range want {
		cookie, _ := e.session(s, name)
		for _, c := range []struct {
			path, field string
			want        []string
		}{{"/org/v1/branches", "branches", w.branches}, {"/org/v1/departments", "departments", w.departments}, {"/org/v1/members", "members", w.members}} {
			code, body := e.get(c.path, cookie)
			if code != http.StatusOK {
				t.Fatalf("%s %s: %d", name, c.path, code)
			}
			if got := rowIDs(t, body, c.field); !slices.Equal(got, c.want) {
				t.Errorf("%s %s:\n got %v\nwant %v", name, c.path, got, c.want)
			}
		}
		code, _ := e.get("/org/v1/authz/catalog", cookie)
		wantCode := http.StatusForbidden
		if name == "owner" || name == "admin" {
			wantCode = http.StatusOK
		}
		if code != wantCode {
			t.Errorf("%s catalog: %d, want %d", name, code, wantCode)
		}
		code, me := e.get("/org/v1/authz/me", cookie)
		var roles []string
		_ = json.Unmarshal(me["roles"], &roles)
		if code != http.StatusOK || (name == "nomember") != (len(roles) == 0) {
			t.Errorf("%s me: %d roles %v", name, code, roles)
		}
	}
	// Nothing of the other organization is visible across the boundary.
	cookie, _ := e.session(other, "owner")
	_, body := e.get("/org/v1/members", cookie)
	globex := rowIDs(t, body, "members")
	if len(globex) != len(other.users) {
		t.Fatalf("globex owner sees %d members, want %d", len(globex), len(other.users))
	}
	for _, id := range globex {
		if slices.Contains(everyone, id) {
			t.Fatalf("globex owner sees acme member %s", id)
		}
	}
	_, body = e.get("/org/v1/authz/catalog", cookie)
	if !strings.Contains(string(body["actions"]), `"org.members.read"`) || strings.Contains(string(body["actions"]), `"platform.`) {
		t.Fatalf("catalog: %s", body["actions"])
	}
	// Each refused catalog request is in acme's own chain, none in globex's.
	count := func(orgID string) int {
		n := 0
		for _, a := range e.te.TenantActions(t, orgID) {
			if a == "authz.access.denied" {
				n++
			}
		}
		return n
	}
	if n := count(s.org.ID); n != 5 { // branchadmin, manager, employee, customer, nomember
		t.Fatalf("%d denials in acme's chain, want 5", n)
	}
	if n := count(other.org.ID); n != 0 {
		t.Fatalf("%d denials in globex's chain, want 0", n)
	}
}

func TestOrgRoutesNeedMFAAndAnActiveAccount(t *testing.T) {
	e := newEnv(t)
	s := e.build("acme")
	full, pending := e.session(s, "owner")
	for _, path := range []string{"/org/v1/members", "/org/v1/branches", "/org/v1/departments", "/org/v1/authz/me", "/org/v1/authz/catalog"} {
		if code, _ := e.get(path, ""); code != http.StatusUnauthorized {
			t.Errorf("%s without a session: %d", path, code)
		}
		if code, _ := e.get(path, pending); code != http.StatusForbidden {
			t.Errorf("%s with a password-only session: %d", path, code)
		}
		if code, _ := e.get(path, full); code != http.StatusOK {
			t.Errorf("%s with an aal 2 session: %d", path, code)
		}
	}
	if _, err := e.te.Superuser(t, s.org.ID).Exec(tenanttest.Ctx(t), `UPDATE users SET status = 'disabled' WHERE id = $1`, s.users["owner"]); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.get("/org/v1/members", full); code != http.StatusUnauthorized {
		t.Fatalf("disabled account: %d", code)
	}
}

func TestListsPage(t *testing.T) {
	e := newEnv(t)
	s := e.build("acme")
	cookie, _ := e.session(s, "admin")
	var seen []string
	after := ""
	for pages := 0; ; pages++ {
		if pages > 10 {
			t.Fatal("paging does not end")
		}
		path := "/org/v1/members?limit=4"
		if after != "" {
			path += "&after=" + after
		}
		code, body := e.get(path, cookie)
		if code != http.StatusOK {
			t.Fatalf("%s: %d", path, code)
		}
		seen = append(seen, rowIDs(t, body, "members")...)
		if body["next"] == nil {
			break
		}
		_ = json.Unmarshal(body["next"], &after)
	}
	slices.Sort(seen)
	if len(seen) != len(s.users) || len(slices.Compact(slices.Clone(seen))) != len(seen) {
		t.Fatalf("paged %v, want each of %d members once", seen, len(s.users))
	}
	for _, q := range []string{"limit=0", "limit=201", "limit=x", "after=nope"} {
		if code, _ := e.get("/org/v1/members?"+q, cookie); code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, code)
		}
	}
	// A scoped role gets short pages but still a next cursor.
	cookie, _ = e.session(s, "employee")
	if code, body := e.get("/org/v1/members?limit=2", cookie); code != http.StatusOK || body["next"] == nil {
		t.Fatalf("scoped page: %d %v", code, body)
	}
}

// The membership table keeps scopes consistent, and the runtime role can
// only read the structure.
func TestMembershipConstraints(t *testing.T) {
	e := newEnv(t)
	s := e.build("acme")
	ctx := tenanttest.Ctx(t)
	su := e.te.Superuser(t, s.org.ID)
	id := s.users["nomember"]
	for name, args := range map[string][]any{
		"branch admin without a branch":  {"branch_admin", nil, nil},
		"branch admin with a department": {"branch_admin", s.b1, s.d1},
		"manager without a department":   {"department_manager", s.b1, nil},
		"department in another branch":   {"department_manager", s.b2, s.d1},
		"department without its branch":  {"employee", nil, s.d1},
		"owner with a branch":            {"owner", s.b1, nil},
		"customer with a department":     {"customer", s.b1, s.d1},
		"unknown role":                   {"superuser", nil, nil},
		"unknown branch":                 {"branch_admin", "00000000-0000-4000-8000-000000000000", nil},
	} {
		if _, err := su.Exec(ctx, `INSERT INTO memberships (user_id, role, branch_id, department_id) VALUES ($1, $2, $3, $4)`,
			append([]any{id}, args...)...); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A valid one is accepted, and only one per account.
	if _, err := su.Exec(ctx, `INSERT INTO memberships (user_id, role, branch_id, department_id) VALUES ($1, 'employee', $2, $3)`, id, s.b1, s.d2); err != nil {
		t.Fatalf("valid membership: %v", err)
	}
	if _, err := su.Exec(ctx, `INSERT INTO memberships (user_id, role) VALUES ($1, 'owner')`, id); err == nil {
		t.Error("second membership accepted")
	}
	conn, err := e.te.Router.Acquire(ctx, authz.Principal{Realm: authz.RealmOrg, ID: id, OrgID: s.org.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	for _, q := range []string{
		`UPDATE memberships SET role = 'owner'`,
		`INSERT INTO branches (name) VALUES ('East')`,
		`UPDATE departments SET name = name`,
		`UPDATE branches SET status = 'archived'`,
	} {
		if _, err := conn.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: %v", q, err)
		}
	}
}

func (e *env) post(path, cookie string, body any) (int, map[string]json.RawMessage) {
	e.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]json.RawMessage
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

type invite struct {
	Email        string `json:"email"`
	Role         string `json:"role"`
	BranchID     string `json:"branch_id,omitempty"`
	DepartmentID string `json:"department_id,omitempty"`
}

// TestInvitationsByRole: who may invite whom, where; validation; and the
// refusals recorded in the organization's chain.
func TestInvitationsByRole(t *testing.T) {
	e := newEnv(t)
	s := e.build("acme")
	cookies := map[string]string{}
	for _, name := range []string{"owner", "admin", "branchadmin", "manager", "employee", "customer", "nomember"} {
		cookies[name], _ = e.session(s, name)
	}
	n := 0
	email := func() string { n++; return fmt.Sprintf("new%d@example.com", n) }
	for _, c := range []struct {
		by   string
		inv  invite
		want int
	}{
		{"owner", invite{Role: "owner"}, 201},
		{"owner", invite{Role: "admin"}, 201},
		{"admin", invite{Role: "admin"}, 403}, // ceiling
		{"admin", invite{Role: "owner"}, 403},
		{"admin", invite{Role: "branch_admin", BranchID: s.b2}, 201},
		{"admin", invite{Role: "customer"}, 201},
		{"branchadmin", invite{Role: "department_manager", BranchID: s.b1, DepartmentID: s.d1}, 201},
		{"branchadmin", invite{Role: "employee", BranchID: s.b1, DepartmentID: s.d2}, 201},
		{"branchadmin", invite{Role: "employee", BranchID: s.b1}, 201},
		{"branchadmin", invite{Role: "employee", BranchID: s.b2, DepartmentID: s.d3}, 403}, // other branch
		{"branchadmin", invite{Role: "branch_admin", BranchID: s.b1}, 403},                 // ceiling
		{"branchadmin", invite{Role: "customer"}, 403},                                     // outside any branch
		{"manager", invite{Role: "employee", BranchID: s.b1, DepartmentID: s.d1}, 201},
		{"manager", invite{Role: "employee", BranchID: s.b1, DepartmentID: s.d2}, 403},
		{"manager", invite{Role: "employee", BranchID: s.b1}, 403},
		{"manager", invite{Role: "department_manager", BranchID: s.b1, DepartmentID: s.d1}, 403},
		{"employee", invite{Role: "customer"}, 403},
		{"employee", invite{Role: "employee", BranchID: s.b1, DepartmentID: s.d1}, 403},
		{"customer", invite{Role: "customer"}, 403},
		{"nomember", invite{Role: "customer"}, 403},
		// Validation (by the owner, who may invite anywhere).
		{"owner", invite{Role: "superuser"}, 400},
		{"owner", invite{Role: "employee", BranchID: s.b1, DepartmentID: s.d3}, 400}, // department of another branch
		{"owner", invite{Role: "branch_admin", BranchID: s.b1, DepartmentID: s.d1}, 400},
		{"owner", invite{Role: "department_manager", BranchID: s.b1}, 400},
		{"owner", invite{Role: "branch_admin", BranchID: "0190a000-0000-7000-8000-00000000dead"}, 400},
		{"owner", invite{Role: "employee", BranchID: "nope"}, 400},
		{"owner", invite{Email: "not an email", Role: "employee"}, 400},
		{"owner", invite{Email: "employee@example.com", Role: "employee"}, 409},
	} {
		inv := c.inv
		if inv.Email == "" {
			inv.Email = email()
		}
		code, body := e.post("/org/v1/invitations", cookies[c.by], inv)
		if code != c.want {
			t.Errorf("%s invites %+v: %d %v, want %d", c.by, inv, code, body, c.want)
			continue
		}
		if code == 201 {
			var tok string
			_ = json.Unmarshal(body["token"], &tok)
			if !strings.HasPrefix(tok, "hinv_") || !strings.Contains(string(body["invitation"]), `"role":"`+inv.Role+`"`) {
				t.Errorf("%s invites %+v: %v", c.by, inv, body)
			}
		}
	}
	// The refusals are in acme's chain, the ceiling ones with their reason.
	var ceiling, denied int
	if err := e.te.Superuser(t, s.org.ID).QueryRow(tenanttest.Ctx(t), `
		SELECT count(*) FILTER (WHERE details::jsonb->>'reason' = 'role_ceiling'), count(*)
		  FROM audit_log WHERE action = 'authz.access.denied' AND details::jsonb->>'action' = 'org.invitations.create'`).Scan(&ceiling, &denied); err != nil {
		t.Fatal(err)
	}
	if ceiling != 4 || denied != 12 {
		t.Fatalf("recorded %d ceiling and %d total denials, want 4 and 12", ceiling, denied)
	}
	// Cross-site and non-JSON requests are refused before anything else.
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/org/v1/invitations", strings.NewReader(`{}`))
	req.Header.Set("Cookie", cookies["owner"])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("non-JSON invitation: %d", resp.StatusCode)
	}
}

func TestInvitationListRevokeAccept(t *testing.T) {
	e := newEnv(t)
	s := e.build("acme")
	owner, _ := e.session(s, "owner")
	admin, _ := e.session(s, "admin")
	branchadmin, _ := e.session(s, "branchadmin")
	manager, _ := e.session(s, "manager")
	employee, _ := e.session(s, "employee")
	issue := func(cookie string, inv invite) (id, tok string) {
		t.Helper()
		code, body := e.post("/org/v1/invitations", cookie, inv)
		if code != 201 {
			t.Fatalf("issue %+v: %d %v", inv, code, body)
		}
		var v struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(body["invitation"], &v)
		_ = json.Unmarshal(body["token"], &tok)
		return v.ID, tok
	}
	ownerInv, _ := issue(owner, invite{Email: "a@example.com", Role: "admin"})
	branchInv, _ := issue(branchadmin, invite{Email: "b@example.com", Role: "employee", BranchID: s.b1, DepartmentID: s.d2})
	deptInv, deptTok := issue(manager, invite{Email: "c@example.com", Role: "employee", BranchID: s.b1, DepartmentID: s.d1})
	southInv, _ := issue(admin, invite{Email: "d@example.com", Role: "employee", BranchID: s.b2, DepartmentID: s.d3})

	for who, want := range map[string][]string{
		owner:       sorted(ownerInv, branchInv, deptInv, southInv),
		branchadmin: sorted(branchInv, deptInv),
		manager:     sorted(deptInv),
		employee:    sorted(),
	} {
		code, body := e.get("/org/v1/invitations", who)
		if got := rowIDs(t, body, "invitations"); code != 200 || !slices.Equal(got, want) {
			t.Errorf("list: %d %v, want %v", code, got, want)
		}
	}

	revoke := func(cookie, id string) int {
		code, _ := e.post("/org/v1/invitations/"+id+"/revoke", cookie, nil)
		return code
	}
	if code := revoke(branchadmin, ownerInv); code != 403 {
		t.Errorf("branch admin revokes an unscoped invitation: %d", code)
	}
	if code := revoke(admin, ownerInv); code != 403 {
		t.Errorf("admin revokes an admin invitation (ceiling): %d", code)
	}
	if code := revoke(manager, branchInv); code != 403 {
		t.Errorf("manager revokes another department's invitation: %d", code)
	}
	if code := revoke(employee, deptInv); code != 403 {
		t.Errorf("employee revokes: %d", code)
	}
	if code := revoke(owner, ownerInv); code != 200 {
		t.Errorf("owner revokes: %d", code)
	}
	if code := revoke(owner, ownerInv); code != 409 {
		t.Errorf("second revoke: %d", code)
	}
	if code := revoke(owner, "0190a000-0000-7000-8000-00000000dead"); code != 404 {
		t.Errorf("unknown invitation: %d", code)
	}
	if code := revoke(owner, "nope"); code != 404 {
		t.Errorf("malformed id: %d", code)
	}
	_, body := e.get("/org/v1/invitations", owner)
	if !strings.Contains(string(body["invitations"]), `"status":"revoked"`) {
		t.Errorf("revoked status not listed: %s", body["invitations"])
	}

	// The manager's invitation is accepted: the account gets exactly the
	// invited role and scope, and the invitation can no longer be revoked.
	_, ses, err := e.ids.AcceptInvitation(tenanttest.Ctx(t), deptTok, password, testIP, "test")
	if err != nil {
		t.Fatal(err)
	}
	var role, branch, dept string
	if err := e.te.Superuser(t, s.org.ID).QueryRow(tenanttest.Ctx(t),
		`SELECT role, branch_id::text, department_id::text FROM memberships WHERE user_id = $1`, ses.UserID).Scan(&role, &branch, &dept); err != nil {
		t.Fatal(err)
	}
	if role != "employee" || branch != s.b1 || dept != s.d1 {
		t.Fatalf("membership %s %s %s", role, branch, dept)
	}
	if code := revoke(manager, deptInv); code != 409 {
		t.Errorf("revoke an accepted invitation: %d", code)
	}
	acts := e.te.TenantActions(t, s.org.ID)
	if !slices.Contains(acts, "identity.invitation.revoked") || !slices.Contains(acts, "identity.invitation.accepted") {
		t.Fatalf("chain: %v", acts)
	}
}

type membership struct {
	Role         string `json:"role"`
	BranchID     string `json:"branch_id,omitempty"`
	DepartmentID string `json:"department_id,omitempty"`
}

// TestMemberRoleChanges: who may change whose role, to what and where; the
// changes and refusals in the organization's chain.
func TestMemberRoleChanges(t *testing.T) {
	e := newEnv(t)
	s := e.build("acme")
	ctx := tenanttest.Ctx(t)
	cookies := map[string]string{}
	for _, name := range []string{"owner", "admin", "branchadmin", "manager", "employee"} {
		cookies[name], _ = e.session(s, name)
	}
	role := func(name string) string {
		t.Helper()
		var r, b, d string
		err := e.te.Superuser(t, s.org.ID).QueryRow(ctx, `SELECT role, coalesce(branch_id::text, ''), coalesce(department_id::text, '')
			FROM memberships WHERE user_id = $1`, s.users[name]).Scan(&r, &b, &d)
		if err != nil {
			return "none"
		}
		return strings.TrimRight(r+" "+b+" "+d, " ")
	}
	for _, c := range []struct {
		by, target string
		to         membership
		want       int
		after      string // the target's membership afterwards, when it changes
	}{
		{"manager", "employee", membership{"employee", s.b1, s.d2}, 403, ""},      // new scope outside the department
		{"branchadmin", "south", membership{"employee", s.b2, s.d3}, 403, ""},     // current scope outside the branch
		{"branchadmin", "peer", membership{"employee", s.b2, s.d3}, 403, ""},      // new scope outside the branch
		{"branchadmin", "manager", membership{"branch_admin", s.b1, ""}, 403, ""}, // ceiling
		{"branchadmin", "peer", membership{"department_manager", s.b1, s.d2}, 200, "department_manager " + s.b1 + " " + s.d2},
		{"admin", "owner", membership{"customer", "", ""}, 403, ""},        // ceiling on the current role
		{"admin", "customer", membership{"admin", "", ""}, 403, ""},        // ceiling on the new role
		{"admin", "customer", membership{"employee", s.b1, s.d3}, 400, ""}, // department of another branch
		{"admin", "customer", membership{"branch_admin", "", ""}, 400, ""}, // scope the role needs
		{"admin", "customer", membership{"superuser", "", ""}, 400, ""},
		{"admin", "customer", membership{"employee", "nope", ""}, 400, ""},
		{"admin", "nomember", membership{"customer", "", ""}, 200, "customer"},
		{"employee", "customer", membership{"customer", "", ""}, 403, ""},
		{"owner", "owner", membership{"admin", "", ""}, 409, ""}, // never yourself
		{"owner", "admin", membership{"owner", "", ""}, 200, "owner"},
	} {
		before := role(c.target)
		code, body := e.post("/org/v1/members/"+s.users[c.target]+"/role", cookies[c.by], c.to)
		if code != c.want {
			t.Errorf("%s sets %s to %+v: %d %v, want %d", c.by, c.target, c.to, code, body, c.want)
			continue
		}
		want := before
		if c.after != "" {
			want = c.after
		}
		if got := role(c.target); got != want {
			t.Errorf("%s sets %s to %+v: membership %q, want %q", c.by, c.target, c.to, got, want)
		}
	}
	// The admin, now an owner, may demote the original owner, who still
	// holds the session from before.
	if code, _ := e.post("/org/v1/members/"+s.users["owner"]+"/role", cookies["admin"], membership{"admin", "", ""}); code != 200 || role("owner") != "admin" {
		t.Fatalf("new owner demotes the old: %d %s", code, role("owner"))
	}
	if code, _ := e.post("/org/v1/members/"+s.users["customer"]+"/role", cookies["owner"], membership{"owner", "", ""}); code != 403 {
		t.Fatalf("demoted owner still grants owner: %d", code)
	}
	for _, path := range []string{"0190a000-0000-7000-8000-00000000dead", "nope"} {
		if code, _ := e.post("/org/v1/members/"+path+"/role", cookies["admin"], membership{"customer", "", ""}); code != 404 {
			t.Errorf("unknown member %s: %d", path, code)
		}
	}
	var changed, ceiling, denied int
	if err := e.te.Superuser(t, s.org.ID).QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE action = 'identity.member.role_changed'),
		       count(*) FILTER (WHERE action = 'authz.access.denied' AND details::jsonb->>'reason' = 'role_ceiling'),
		       count(*) FILTER (WHERE action = 'authz.access.denied')
		  FROM audit_log WHERE action = 'identity.member.role_changed' OR details::jsonb->>'action' = 'org.members.manage'`).Scan(&changed, &ceiling, &denied); err != nil {
		t.Fatal(err)
	}
	if changed != 4 || ceiling != 4 || denied != 8 {
		t.Fatalf("chain: %d changes, %d ceiling and %d total refusals; want 4, 4, 8", changed, ceiling, denied)
	}
}

// TestMemberDisableAndMFAReset: disabling ends the member's sessions and
// sign-ins until they are enabled; a reset factor ends their sessions and
// they enroll again. The last active owner is kept whatever the caller.
func TestMemberDisableAndMFAReset(t *testing.T) {
	e := newEnv(t)
	s := e.build("acme")
	ctx := tenanttest.Ctx(t)
	admin, _ := e.session(s, "admin")
	branchadmin, _ := e.session(s, "branchadmin")
	peer, _ := e.session(s, "peer")
	employee, _ := e.session(s, "employee")
	act := func(cookie, name, verb string) int {
		code, _ := e.post("/org/v1/members/"+s.users[name]+"/"+verb, cookie, nil)
		return code
	}
	for _, verb := range []string{"role", "disable", "enable", "mfa-reset"} {
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/org/v1/members/"+s.users["peer"]+"/"+verb, strings.NewReader(`{}`))
		req.Header.Set("Cookie", branchadmin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnsupportedMediaType {
			t.Errorf("non-JSON %s: %d", verb, resp.StatusCode)
		}
	}
	if code := act(branchadmin, "south", "disable"); code != 403 {
		t.Errorf("branch admin disables outside the branch: %d", code)
	}
	if code := act(branchadmin, "admin", "disable"); code != 403 {
		t.Errorf("branch admin disables an admin: %d", code)
	}
	if code := act(admin, "owner", "disable"); code != 403 {
		t.Errorf("admin disables the owner: %d", code)
	}
	if code := act(admin, "admin", "disable"); code != 409 {
		t.Errorf("disable yourself: %d", code)
	}
	if code := act(branchadmin, "peer", "disable"); code != 200 {
		t.Fatalf("branch admin disables in the branch: %d", code)
	}
	if code, _ := e.get("/org/v1/members", peer); code != http.StatusUnauthorized {
		t.Errorf("disabled member's session: %d", code)
	}
	var live int
	if err := e.te.CP.QueryRow(ctx, `SELECT count(*) FROM org_sessions WHERE user_id = $1 AND revoked_at IS NULL`, s.users["peer"]).Scan(&live); err != nil || live != 0 {
		t.Errorf("disabled member keeps %d live sessions (%v)", live, err)
	}
	if _, _, err := e.ids.Login(ctx, s.org.Slug, "peer@example.com", password, testIP, "test"); err == nil {
		t.Errorf("disabled member signed in")
	}
	if code := act(branchadmin, "peer", "disable"); code != 200 {
		t.Errorf("disable again: %d", code)
	}
	if code := act(branchadmin, "peer", "enable"); code != 200 {
		t.Fatalf("enable: %d", code)
	}
	if _, _, err := e.ids.Login(ctx, s.org.Slug, "peer@example.com", password, testIP, "test"); err != nil {
		t.Errorf("enabled member cannot sign in: %v", err)
	}

	if code := act(branchadmin, "employee", "mfa-reset"); code != 200 {
		t.Fatalf("mfa reset: %d", code)
	}
	if code, _ := e.get("/org/v1/members", employee); code != http.StatusUnauthorized {
		t.Errorf("session after mfa reset: %d", code)
	}
	su := e.te.Superuser(t, s.org.ID)
	var factors, codes int
	if err := su.QueryRow(ctx, `SELECT (SELECT count(*) FROM user_totp WHERE user_id = $1),
		(SELECT count(*) FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL AND revoked_at IS NULL)`,
		s.users["employee"]).Scan(&factors, &codes); err != nil {
		t.Fatal(err)
	}
	if factors != 0 || codes != 0 {
		t.Fatalf("after reset: %d authenticators, %d usable recovery codes", factors, codes)
	}
	// The member enrolls again at the next sign-in.
	e.session(s, "employee")

	// The database keeps an active owner even if the application would not.
	for _, q := range []string{
		`SELECT admin_set_membership($1, 'admin', NULL, NULL)`,
		`SELECT admin_set_user_status($1, 'disabled')`,
	} {
		_, err := su.Exec(ctx, q, s.users["owner"])
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "HT001" {
			t.Errorf("%s on the only owner: %v", q, err)
		}
	}
	acts := e.te.TenantActions(t, s.org.ID)
	for _, a := range []string{"identity.member.disabled", "identity.member.enabled", "identity.member.mfa_reset"} {
		if !slices.Contains(acts, a) {
			t.Errorf("chain lacks %s", a)
		}
	}
}

// TestPrivilegedActionsNeedRecentMFA: inviting and administering members
// need a second factor proved within authz.RecentAuthWindow. An older
// session is told to verify again (and the refusal is recorded); after
// verifying, the same request succeeds. Reading needs no fresh factor.
func TestPrivilegedActionsNeedRecentMFA(t *testing.T) {
	e := newEnv(t)
	s := e.build("acme")
	ctx := tenanttest.Ctx(t)
	admin, _ := e.session(s, "admin")
	employee, pending := e.session(s, "employee")
	// AuthAt is the second factor's time: none below aal 2.
	for cookie, wantZero := range map[string]bool{pending: true, employee: false} {
		ses, err := e.ids.Authenticate(ctx, strings.TrimPrefix(cookie, identity.OrgCookieName+"="))
		if err != nil {
			t.Fatal(err)
		}
		if ses.AuthAt.IsZero() != wantZero || (!wantZero && time.Since(ses.AuthAt) > time.Minute) {
			t.Fatalf("aal %d session: AuthAt %v", ses.AAL, ses.AuthAt)
		}
	}
	age := func(name string, d time.Duration) {
		t.Helper()
		if _, err := e.te.ControlPlaneSuperuser(t).Exec(ctx, `UPDATE org_sessions SET created_at = now() - make_interval(secs => $2)
			WHERE user_id = $1 AND revoked_at IS NULL`, s.users[name], d.Seconds()); err != nil {
			t.Fatal(err)
		}
	}
	age("admin", authz.RecentAuthWindow+time.Minute)
	age("employee", authz.RecentAuthWindow+time.Minute)

	detail := func(body map[string]json.RawMessage) string {
		var d string
		_ = json.Unmarshal(body["detail"], &d)
		return d
	}
	inv := invite{Email: "late@example.com", Role: "customer"}
	if code, body := e.post("/org/v1/invitations", admin, inv); code != 403 || detail(body) != authz.RecentAuthRequired {
		t.Fatalf("stale invitation: %d %v", code, body)
	}
	if code, body := e.post("/org/v1/members/"+s.users["peer"]+"/disable", admin, nil); code != 403 || detail(body) != authz.RecentAuthRequired {
		t.Fatalf("stale disable: %d %v", code, body)
	}
	// Reading and revoking need no fresh factor.
	if code, _ := e.get("/org/v1/members", admin); code != 200 {
		t.Fatalf("stale read: %d", code)
	}
	// Nobody is asked to verify for what they could not do anyway: the
	// ceiling (admin granting admin) and a missing grant (employee).
	if code, body := e.post("/org/v1/invitations", admin, invite{Email: "a2@example.com", Role: "admin"}); code != 403 || detail(body) != "forbidden" {
		t.Fatalf("stale and above the ceiling: %d %v", code, body)
	}
	if code, body := e.post("/org/v1/members/"+s.users["peer"]+"/disable", employee, nil); code != 403 || detail(body) != "forbidden" {
		t.Fatalf("stale employee: %d %v", code, body)
	}
	var stale, ceiling int
	if err := e.te.Superuser(t, s.org.ID).QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE details::jsonb->>'reason' = 'stale_authentication'),
		       count(*) FILTER (WHERE details::jsonb->>'reason' = 'role_ceiling')
		  FROM audit_log WHERE action = 'authz.access.denied'`).Scan(&stale, &ceiling); err != nil {
		t.Fatal(err)
	}
	if stale != 2 || ceiling != 1 {
		t.Fatalf("recorded %d stale and %d ceiling refusals, want 2 and 1", stale, ceiling)
	}

	// The admin verifies again (the next code: the current one is spent)
	// and retries with the new session.
	tok := strings.TrimPrefix(admin, identity.OrgCookieName+"=")
	ses, err := e.ids.Authenticate(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.ids.VerifyTOTP(ctx, ses, totp(e.secrets["admin"], time.Now().Add(30*time.Second)), testIP, "test")
	if err != nil {
		t.Fatalf("verify again: %v", err)
	}
	fresh := identity.OrgCookieName + "=" + res.Token
	if code, body := e.post("/org/v1/invitations", fresh, inv); code != 201 {
		t.Fatalf("fresh invitation: %d %v", code, body)
	}
	if code, body := e.post("/org/v1/members/"+s.users["peer"]+"/disable", fresh, nil); code != 200 {
		t.Fatalf("fresh disable: %d %v", code, body)
	}
	// The old session was replaced by the verification.
	if code, _ := e.get("/org/v1/members", admin); code != http.StatusUnauthorized {
		t.Fatalf("old session after verifying again: %d", code)
	}
	// Just inside the window still counts.
	age("admin", authz.RecentAuthWindow-time.Minute)
	if code, body := e.post("/org/v1/members/"+s.users["peer"]+"/enable", fresh, nil); code != 200 {
		t.Fatalf("inside the window: %d %v", code, body)
	}
}

// TestSuspendedOrganizationIsShut: suspension (unit 2.8) ends members'
// sessions, refuses sign-in and tenant connections, and reactivation lets
// members sign in again (old sessions stay revoked).
func TestSuspendedOrganizationIsShut(t *testing.T) {
	e := newEnv(t)
	s := e.build("acme")
	other := e.build("globex")
	ctx := tenanttest.Ctx(t)
	owner, _ := e.session(s, "owner")
	otherOwner, _ := e.session(other, "owner")
	op := tenancy.Actor{Type: "platform_admin", ID: "0190a000-0000-7000-8000-00000000a11d"}
	if _, err := e.te.Store.Suspend(ctx, s.org.ID, "test", op); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.get("/org/v1/members", owner); code != http.StatusUnauthorized {
		t.Errorf("session after suspension: %d", code)
	}
	if _, _, err := e.ids.Login(ctx, s.org.Slug, "owner@example.com", password, testIP, "test"); err == nil {
		t.Errorf("sign-in to a suspended organization")
	}
	if _, err := e.te.Router.Acquire(ctx, authz.Principal{Realm: authz.RealmOrg, ID: s.users["owner"], OrgID: s.org.ID}); !errors.Is(err, tenancy.ErrTenantUnavailable) {
		t.Errorf("tenant connection while suspended: %v", err)
	}
	// Another organization is unaffected.
	if code, _ := e.get("/org/v1/members", otherOwner); code != http.StatusOK {
		t.Errorf("other organization: %d", code)
	}
	if _, err := e.te.Store.Reactivate(ctx, s.org.ID, "", op); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.get("/org/v1/members", owner); code != http.StatusUnauthorized {
		t.Errorf("revoked session after reactivation: %d", code)
	}
	if _, _, err := e.ids.Login(ctx, s.org.Slug, "owner@example.com", password, testIP, "test"); err != nil {
		t.Errorf("sign-in after reactivation: %v", err)
	}
}
