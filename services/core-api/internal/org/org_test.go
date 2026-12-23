package org

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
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
	srv *httptest.Server
	h   *identity.Hasher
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
	svc := New(te.Router, az, discard)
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
	return &env{t: t, te: te, ids: ids, srv: srv, h: h}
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
