package tenancy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/migrate"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/secrets"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/testdb"
	"github.com/Intruder-tech/Hosty/services/core-api/migrations"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

type env struct {
	adminURL string // superuser, for setup, inspection and cleanup only
	cpURL    string // control plane as the runtime role
	cp       *pgxpool.Pool
	store    *Store
	sec      *secrets.Memory
	cluster  Cluster
	prov     *Provisioner
	mu       sync.Mutex
	orgs     []string
	evicts   []string // organizations Router.Forget was asked to drop
}

func (e *env) evicted(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.evicts = append(e.evicts, id)
}

// newEnv creates a migrated control plane used through a runtime role, and a
// provisioner role with CREATEDB and CREATEROLE only (no superuser).
func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := testCtx(t)
	adminURL := testdb.AdminURL(t)
	cpAdmin := testdb.New(t)
	db, err := sql.Open("pgx", cpAdmin)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := migrate.Up(ctx, db, migrations.ControlPlane(), discard); err != nil {
		t.Fatal(err)
	}
	cpName := strings.TrimPrefix(mustParse(t, cpAdmin).Path, "/")
	maint := strings.TrimPrefix(mustParse(t, adminURL).Path, "/")

	role, pw := testdb.RandomName(t, "app"), testdb.RandomName(t, "pw")
	provRole, provPW := testdb.RandomName(t, "prov"), testdb.RandomName(t, "pw")
	testdb.Exec(t, adminURL, "CREATE ROLE "+role+" LOGIN PASSWORD '"+pw+"' IN ROLE cp_app_rw")
	// As in the environment bootstrap: only named roles reach the control plane.
	testdb.Exec(t, adminURL, "REVOKE ALL ON DATABASE "+cpName+" FROM PUBLIC")
	testdb.Exec(t, adminURL, "GRANT CONNECT ON DATABASE "+cpName+" TO "+role)
	testdb.Exec(t, adminURL, "CREATE ROLE "+provRole+" LOGIN CREATEDB CREATEROLE PASSWORD '"+provPW+"'")
	testdb.Exec(t, adminURL, "GRANT CONNECT ON DATABASE "+maint+" TO "+provRole)

	e := &env{adminURL: adminURL, sec: secrets.NewMemory()}
	t.Cleanup(func() {
		testdb.Exec(t, adminURL, "DROP DATABASE IF EXISTS "+cpName+" WITH (FORCE)")
		testdb.Exec(t, adminURL, "DROP ROLE IF EXISTS "+role)
		testdb.Exec(t, adminURL, "REVOKE CONNECT ON DATABASE "+maint+" FROM "+provRole)
		testdb.Exec(t, adminURL, "DROP ROLE IF EXISTS "+provRole)
	})
	t.Cleanup(func() {
		for _, id := range e.orgs {
			n, _ := NamesFor(id)
			testdb.Exec(t, adminURL, "DROP DATABASE IF EXISTS "+n.Database+" WITH (FORCE)")
			testdb.Exec(t, adminURL, "DROP ROLE IF EXISTS "+n.App)
			testdb.Exec(t, adminURL, "DROP ROLE IF EXISTS "+n.Owner)
		}
	})

	e.cpURL = testdb.WithUser(t, cpAdmin, role, pw)
	if e.cp, err = pgxpool.New(ctx, e.cpURL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.cp.Close)
	e.store = NewStore(e.cp, "default")

	u := mustParse(t, adminURL)
	u.User = url.User(provRole) // the password comes from a func, as in production
	e.cluster = Cluster{Name: "default", URL: u.String(), Password: func(context.Context) (string, error) { return provPW, nil }}
	e.prov = e.provisioner(t, e.sec, migrations.Tenant())
	return e
}

func (e *env) provisioner(t *testing.T, sec secrets.Store, fsys fs.FS) *Provisioner {
	t.Helper()
	p, err := NewProvisioner(e.store, Options{Cluster: e.cluster, Secrets: sec, Migrations: fsys}, discard)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

var testActor = Actor{Type: audit.ActorPlatformAdmin, ID: "admin-1", IP: "192.0.2.1", SessionID: "s-1"}

func (e *env) track(id string) {
	e.mu.Lock()
	e.orgs = append(e.orgs, id)
	e.mu.Unlock()
}

func (e *env) newOrg(t *testing.T, slug string) Organization {
	t.Helper()
	o, err := e.store.Create(testCtx(t), slug, "Org "+slug, testActor)
	if err != nil {
		t.Fatalf("create %s: %v", slug, err)
	}
	e.track(o.ID)
	return o
}

func (e *env) get(t *testing.T, id string) Organization {
	t.Helper()
	o, err := e.store.Get(testCtx(t), id)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// connectAs connects to database db with the given credentials.
func (e *env) connectAs(ctx context.Context, user, password, db string) (*pgx.Conn, error) {
	u, _ := url.Parse(e.adminURL)
	u.User = url.UserPassword(user, password)
	u.Path = "/" + db
	return pgx.Connect(ctx, u.String())
}

// appConn connects as the organization's runtime role with the stored
// password, to its own database unless db is given.
func (e *env) appConn(t *testing.T, id, db string) (*pgx.Conn, error) {
	t.Helper()
	n, _ := NamesFor(id)
	s, err := e.sec.Read(testCtx(t), n.SecretPath)
	if err != nil {
		t.Fatalf("read tenant secret: %v", err)
	}
	if db == "" {
		db = n.Database
	}
	return e.connectAs(testCtx(t), s.Data["username"], s.Data["password"], db)
}

func sqlState(err error) string {
	if pe, ok := errors.AsType[*pgconn.PgError](err); ok {
		return pe.Code
	}
	return ""
}

func (e *env) auditActions(t *testing.T, id string) []string {
	t.Helper()
	rows, err := e.cp.Query(testCtx(t), `SELECT action FROM platform_audit_log WHERE target_id = $1 ORDER BY seq`, id)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// superExec runs q on the control-plane database as the superuser.
func (e *env) superExec(ctx context.Context, q string) error {
	u, _ := url.Parse(e.adminURL)
	u.Path = mustParseNoT(e.cpURL).Path
	c, err := pgx.Connect(ctx, u.String())
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	_, err = c.Exec(ctx, q)
	return err
}

func mustParseNoT(raw string) *url.URL { u, _ := url.Parse(raw); return u }

func TestProvisionCreatesIsolatedTenant(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.newOrg(t, "city-hospital")
	if o.Status != StatusProvisioning || o.Provisioning.MigrationStatus != MigrationPending {
		t.Fatalf("new organization: %+v", o)
	}
	if err := e.prov.Provision(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	got := e.get(t, o.ID)
	if got.Status != StatusActive || got.Provisioning.MigrationStatus != MigrationSucceeded ||
		got.Provisioning.MigrationVersion != shippedVersion(t) || got.Provisioning.Attempts != 1 || got.Provisioning.ProvisionedAt == nil ||
		got.Provisioning.LastError != "" {
		t.Fatalf("after provisioning: %+v", got)
	}
	n, _ := NamesFor(o.ID)

	s, err := e.sec.Read(ctx, n.SecretPath)
	if err != nil || s.Version != 1 || s.Data["username"] != n.App || s.Data["database"] != n.Database ||
		!hexPassword.MatchString(s.Data["password"]) || s.Data["cluster"] != "default" {
		t.Fatalf("secret: %v %v", err, s.Version)
	}

	// Roles: no special attributes; the owner cannot log in; the runtime
	// role is bounded and holds no memberships; only a SCRAM verifier is
	// stored.
	admin, err := pgx.Connect(ctx, e.adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	for _, c := range []struct {
		role  string
		login bool
	}{{n.Owner, false}, {n.App, true}} {
		var special, canLogin bool
		var limit, members int
		var pass string
		if err := admin.QueryRow(ctx, `SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls,
			rolcanlogin, rolconnlimit, coalesce(rolpassword, ''),
			(SELECT count(*) FROM pg_auth_members m WHERE m.member = a.oid)
			FROM pg_authid a WHERE rolname = $1`, c.role).Scan(&special, &canLogin, &limit, &pass, &members); err != nil {
			t.Fatal(err)
		}
		if special || canLogin != c.login || members != 0 {
			t.Fatalf("%s: special=%v login=%v members=%d", c.role, special, canLogin, members)
		}
		if c.login && (limit != appConnLimit || !strings.HasPrefix(pass, "SCRAM-SHA-256$") || strings.Contains(pass, s.Data["password"])) {
			t.Fatalf("runtime role: limit=%d password stored as %.14s", limit, pass)
		}
	}
	var dbOwner string
	var publicConnect bool
	if err := admin.QueryRow(ctx, `SELECT pg_get_userbyid(datdba), has_database_privilege('public', datname, 'CONNECT')
		FROM pg_database WHERE datname = $1`, n.Database).Scan(&dbOwner, &publicConnect); err != nil {
		t.Fatal(err)
	}
	if dbOwner != n.Owner || publicConnect {
		t.Fatalf("database owner %s, PUBLIC connect %v", dbOwner, publicConnect)
	}
	tadmin, err := e.connectAs(ctx, mustParse(t, e.adminURL).User.Username(), passwordOf(e.adminURL), n.Database)
	if err != nil {
		t.Fatal(err)
	}
	var publicUsage, appUsage bool
	if err := tadmin.QueryRow(ctx, `SELECT has_schema_privilege('public', 'public', 'USAGE'),
		has_schema_privilege($1, 'public', 'USAGE')`, n.App).Scan(&publicUsage, &appUsage); err != nil {
		t.Fatal(err)
	}
	_ = tadmin.Close(ctx)
	if publicUsage || !appUsage {
		t.Fatalf("schema public: PUBLIC usage %v, runtime role usage %v", publicUsage, appUsage)
	}

	// The runtime role works in its own database and can do nothing else.
	app, err := e.appConn(t, o.ID, "")
	if err != nil {
		t.Fatalf("runtime role login: %v", err)
	}
	defer app.Close(ctx)
	var orgID string
	if err := app.QueryRow(ctx, `SELECT organization_id::text FROM tenant_identity`).Scan(&orgID); err != nil || orgID != o.ID {
		t.Fatalf("tenant identity: %q %v", orgID, err)
	}
	for _, q := range []string{
		"CREATE TABLE intruder (x int)",
		"CREATE TEMP TABLE intruder (x int)",
		"UPDATE tenant_identity SET organization_id = gen_random_uuid()",
		"DELETE FROM tenant_identity",
		"INSERT INTO goose_db_version (version_id, is_applied) VALUES (99, true)",
		"CREATE ROLE intruder",
	} {
		if _, err := app.Exec(ctx, q); sqlState(err) != "42501" {
			t.Errorf("runtime role %q: want 42501, got %v", q, err)
		}
	}
	// Even the owner cannot rewrite the identity (trigger).
	owner, err := e.prov.connect(ctx, n.Database, n.Owner, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, "UPDATE tenant_identity SET organization_id = gen_random_uuid()"); sqlState(err) != "42501" {
		t.Errorf("owner rewrote tenant identity: %v", err)
	}
	_ = owner.Close(ctx)
	cpName := strings.TrimPrefix(mustParse(t, e.cpURL).Path, "/")
	if c, err := e.appConn(t, o.ID, cpName); err == nil || sqlState(err) != "42501" {
		if c != nil {
			_ = c.Close(ctx)
		}
		t.Fatalf("runtime role reached the control plane: %v", err)
	}

	if acts := e.auditActions(t, o.ID); strings.Join(acts, ",") != "tenancy.organization.created,tenancy.provisioning.succeeded" {
		t.Fatalf("audit: %v", acts)
	}
	if _, err := audit.Verify(ctx, e.cp, nil); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestProvisionIsIdempotent(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.newOrg(t, "repeat-org")
	if err := e.prov.Provision(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	// Already active: nothing happens.
	if err := e.prov.Provision(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.get(t, o.ID); got.Provisioning.Attempts != 1 {
		t.Fatalf("re-run of an active organization counted an attempt: %+v", got.Provisioning)
	}
	// Every step re-runs over existing objects without error and keeps the
	// stored credentials.
	if _, err := e.cp.Exec(ctx, `UPDATE organizations SET status = 'failed' WHERE id = $1`, o.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.prov.Provision(ctx, o.ID); err != nil {
		t.Fatalf("second full run: %v", err)
	}
	got := e.get(t, o.ID)
	n, _ := NamesFor(o.ID)
	s, _ := e.sec.Read(ctx, n.SecretPath)
	if got.Status != StatusActive || got.Provisioning.Attempts != 2 || got.Provisioning.MigrationVersion != shippedVersion(t) || s.Version != 1 {
		t.Fatalf("second run: %+v secret v%d", got, s.Version)
	}
	app, err := e.appConn(t, o.ID, "")
	if err != nil {
		t.Fatalf("login after second run: %v", err)
	}
	_ = app.Close(ctx)
}

func TestFailedProvisioningIsRecordedAndResumes(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)

	// 1. Secret store down: fails at the credentials step.
	o := e.newOrg(t, "store-outage")
	e.sec.SetFail(errors.New("connection refused"))
	if err := e.prov.Provision(ctx, o.ID); err == nil {
		t.Fatal("want failure with the secret store down")
	}
	got := e.get(t, o.ID)
	if got.Status != StatusFailed || !strings.HasPrefix(got.Provisioning.LastError, "credentials: ") ||
		got.Provisioning.MigrationStatus != MigrationPending {
		t.Fatalf("store outage: %+v", got)
	}
	e.sec.SetFail(nil)

	// 2. A broken tenant migration: fails at the migrations step, after
	// roles, credentials and database exist.
	bad := e.provisioner(t, e.sec, fstest.MapFS{
		"00001_broken.sql": {Data: []byte("-- +goose Up\nCREATE TABLE broken (;\n")},
	})
	if err := bad.Provision(ctx, o.ID); err == nil {
		t.Fatal("want failure for a broken migration")
	}
	got = e.get(t, o.ID)
	n, _ := NamesFor(o.ID)
	s, err := e.sec.Read(ctx, n.SecretPath)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusFailed || got.Provisioning.MigrationStatus != MigrationFailed ||
		!strings.HasPrefix(got.Provisioning.LastError, "migrations: ") || strings.Contains(got.Provisioning.LastError, s.Data["password"]) {
		t.Fatalf("broken migration: %+v", got)
	}

	// 3. Fixed: the next run completes and reuses everything created so far.
	if err := e.prov.Provision(ctx, o.ID); err != nil {
		t.Fatalf("resume: %v", err)
	}
	got = e.get(t, o.ID)
	s2, _ := e.sec.Read(ctx, n.SecretPath)
	if got.Status != StatusActive || got.Provisioning.Attempts != 3 || got.Provisioning.LastError != "" || s2.Version != s.Version {
		t.Fatalf("resumed: %+v secret v%d->v%d", got, s.Version, s2.Version)
	}
	want := "tenancy.organization.created,tenancy.provisioning.failed,tenancy.provisioning.failed,tenancy.provisioning.succeeded"
	if acts := strings.Join(e.auditActions(t, o.ID), ","); acts != want {
		t.Fatalf("audit: %s", acts)
	}

	// 4. Credentials that belong to something else are never used.
	o2 := e.newOrg(t, "foreign-secret")
	n2, _ := NamesFor(o2.ID)
	if _, err := e.sec.Write(ctx, n2.SecretPath, map[string]string{"username": "cp_app", "password": strings.Repeat("a", 64), "database": n2.Database}, 0); err != nil {
		t.Fatal(err)
	}
	if err := e.prov.Provision(ctx, o2.ID); err == nil || !strings.Contains(e.get(t, o2.ID).Provisioning.LastError, "do not match") {
		t.Fatalf("foreign secret: %v", err)
	}
}

// blockingSecrets blocks reads until the context ends, imitating a run cut
// off by a shutdown.
type blockingSecrets struct {
	secrets.Store
	once    sync.Once
	started chan struct{}
}

func (b *blockingSecrets) Read(ctx context.Context, _ string) (secrets.Secret, error) {
	b.once.Do(func() { close(b.started) })
	<-ctx.Done()
	return secrets.Secret{}, ctx.Err()
}

func TestInterruptedProvisioningStaysPendingAndResumes(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg(t, "interrupted")
	bs := &blockingSecrets{Store: e.sec, started: make(chan struct{})}
	p := e.provisioner(t, bs, migrations.Tenant())
	ctx, cancel := context.WithCancel(testCtx(t))
	done := make(chan error, 1)
	go func() { done <- p.Provision(ctx, o.ID) }()
	<-bs.started
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if got := e.get(t, o.ID); got.Status != StatusProvisioning || got.Provisioning.LastError != "" {
		t.Fatalf("interrupted run must stay pending: %+v", got)
	}
	// The worker resumes it.
	wctx, wcancel := context.WithCancel(testCtx(t))
	defer wcancel()
	go e.prov.Run(wctx, time.Hour)
	deadline := time.Now().Add(60 * time.Second)
	for e.get(t, o.ID).Status != StatusActive {
		if time.Now().After(deadline) {
			t.Fatalf("worker did not resume: %+v", e.get(t, o.ID))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestConcurrentProvisioningRunsOnce(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.newOrg(t, "concurrent")
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = e.prov.Provision(ctx, o.ID)
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil && !errors.Is(err, ErrInProgress) {
			t.Fatalf("concurrent run: %v", err)
		}
	}
	if got := e.get(t, o.ID); got.Status != StatusActive || got.Provisioning.Attempts != 1 {
		t.Fatalf("want one run: %+v", got.Provisioning)
	}
}

func TestTenantsCannotReachEachOther(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	a, b := e.newOrg(t, "tenant-a"), e.newOrg(t, "tenant-b")
	for _, o := range []Organization{a, b} {
		if err := e.prov.Provision(ctx, o.ID); err != nil {
			t.Fatal(err)
		}
	}
	nb, _ := NamesFor(b.ID)
	na, _ := NamesFor(a.ID)
	for _, c := range []struct{ from, db string }{{a.ID, nb.Database}, {b.ID, na.Database}} {
		conn, err := e.appConn(t, c.from, c.db)
		if err == nil {
			_ = conn.Close(ctx)
			t.Fatalf("tenant %s connected to %s", c.from, c.db)
		}
		if sqlState(err) != "42501" {
			t.Fatalf("want 42501 (no CONNECT), got %v", err)
		}
	}
}

func TestRuntimeRoleCannotRepointTenantDatabase(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	a, b := e.newOrg(t, "point-a"), e.newOrg(t, "point-b")
	nb, _ := NamesFor(b.ID)
	for _, q := range []string{
		"UPDATE tenant_databases SET database_name = '" + nb.Database + "' WHERE organization_id = '" + a.ID + "'",
		"UPDATE tenant_databases SET secret_path = '" + nb.SecretPath + "' WHERE organization_id = '" + a.ID + "'",
		"UPDATE tenant_databases SET cluster = 'other' WHERE organization_id = '" + a.ID + "'",
		"DELETE FROM tenant_databases WHERE organization_id = '" + a.ID + "'",
	} {
		if _, err := e.cp.Exec(ctx, q); sqlState(err) != "42501" {
			t.Errorf("%s: want 42501, got %v", q, err)
		}
	}
	// Even with full privileges, names must match the organization.
	forged := "0194f5c2-7a1b-7c3d-9e8f-0123456789ab"
	if err := e.superExec(ctx, "INSERT INTO organizations (id, slug, display_name) VALUES ('"+forged+"', 'forged', 'x')"); err != nil {
		t.Fatal(err)
	}
	err := e.superExec(ctx, "INSERT INTO tenant_databases (organization_id, cluster, database_name, owner_role, app_role, secret_path) VALUES ('"+
		forged+"', 'default', '"+nb.Database+"', '"+nb.Owner+"', '"+nb.App+"', '"+nb.SecretPath+"')")
	if sqlState(err) != "23514" {
		t.Fatalf("mismatched names accepted: %v", err)
	}
}

// --- HTTP ---

func (e *env) router(prov *Provisioner) http.Handler {
	pass := func(next http.Handler) http.Handler { return next }
	r := chi.NewRouter()
	Routes(r, Middleware{Authn: pass, Read: pass, Create: pass, Suspend: pass, Evict: e.evicted}, e.store, prov,
		func(*http.Request) Actor { return testActor }, discard)
	return r
}

func do(t *testing.T, h http.Handler, method, path, body string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func TestOrganizationsAPI(t *testing.T) {
	e := newEnv(t)
	h := e.router(e.prov)

	rec, body := do(t, h, http.MethodPost, "/platform/v1/organizations", `{"slug":"api-org","display_name":"API Org"}`)
	if rec.Code != http.StatusAccepted || body["status"] != StatusProvisioning || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("create: %d %v", rec.Code, body)
	}
	id, _ := body["id"].(string)
	e.track(id)
	if rec.Header().Get("Location") != "/platform/v1/organizations/"+id {
		t.Fatalf("location %q", rec.Header().Get("Location"))
	}
	for name, c := range map[string]struct {
		body string
		code int
	}{
		"duplicate slug": {`{"slug":"api-org","display_name":"Again"}`, http.StatusConflict},
		"bad slug":       {`{"slug":"API ORG","display_name":"x"}`, http.StatusBadRequest},
		"empty name":     {`{"slug":"good-slug","display_name":"   "}`, http.StatusBadRequest},
		"unknown field":  {`{"slug":"good-slug","display_name":"x","status":"active"}`, http.StatusBadRequest},
		"two objects":    {`{"slug":"good-slug","display_name":"x"}{}`, http.StatusBadRequest},
		"not json":       {`slug=x`, http.StatusBadRequest},
		"too large":      {`{"slug":"good-slug","display_name":"` + strings.Repeat("a", 5000) + `"}`, http.StatusBadRequest},
	} {
		if rec, _ := do(t, h, http.MethodPost, "/platform/v1/organizations", c.body); rec.Code != c.code {
			t.Errorf("%s: want %d, got %d", name, c.code, rec.Code)
		}
	}

	if err := e.prov.Provision(testCtx(t), id); err != nil {
		t.Fatal(err)
	}
	rec, body = do(t, h, http.MethodGet, "/platform/v1/organizations/"+id, "")
	prov, _ := body["provisioning"].(map[string]any)
	if rec.Code != http.StatusOK || body["status"] != StatusActive || prov["migration_status"] != MigrationSucceeded {
		t.Fatalf("get: %d %v", rec.Code, body)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("password")) || bytes.Contains(rec.Body.Bytes(), []byte("secret_path")) {
		t.Fatal("response exposes credential details")
	}
	for _, p := range []string{"/platform/v1/organizations/0194f5c2-7a1b-7c3d-9e8f-0123456789ab", "/platform/v1/organizations/not-a-uuid"} {
		if rec, _ := do(t, h, http.MethodGet, p, ""); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, rec.Code)
		}
	}
	if rec, _ := do(t, h, http.MethodPost, "/platform/v1/organizations/"+id+"/provision", ""); rec.Code != http.StatusOK {
		t.Errorf("retry of an active organization: %d", rec.Code)
	}
	if rec, _ := do(t, h, http.MethodPost, "/platform/v1/organizations/0194f5c2-7a1b-7c3d-9e8f-0123456789ab/provision", ""); rec.Code != http.StatusNotFound {
		t.Errorf("retry of a missing organization: %d", rec.Code)
	}
	if _, err := e.cp.Exec(testCtx(t), `UPDATE organizations SET status = 'suspended' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if rec, _ := do(t, h, http.MethodPost, "/platform/v1/organizations/"+id+"/provision", ""); rec.Code != http.StatusConflict {
		t.Errorf("retry of a suspended organization: %d", rec.Code)
	}
	if _, err := e.cp.Exec(testCtx(t), `UPDATE organizations SET status = 'failed' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if rec, body := do(t, h, http.MethodPost, "/platform/v1/organizations/"+id+"/provision", ""); rec.Code != http.StatusAccepted || body["status"] != StatusProvisioning {
		t.Errorf("retry of a failed organization: %d %v", rec.Code, body)
	}
	if acts := strings.Join(e.auditActions(t, id), ","); !strings.HasSuffix(acts, "tenancy.provisioning.retried") {
		t.Errorf("retry not audited: %s", acts)
	}

	// Pagination.
	for _, s := range []string{"page-one", "page-two"} {
		rec, body := do(t, h, http.MethodPost, "/platform/v1/organizations", `{"slug":"`+s+`","display_name":"P"}`)
		if rec.Code != http.StatusAccepted {
			t.Fatal(rec.Code)
		}
		e.track(body["id"].(string))
	}
	rec, body = do(t, h, http.MethodGet, "/platform/v1/organizations?limit=2", "")
	if rec.Code != http.StatusOK || len(body["organizations"].([]any)) != 2 || body["next"] == nil {
		t.Fatalf("page 1: %d %v", rec.Code, body)
	}
	rec, body = do(t, h, http.MethodGet, "/platform/v1/organizations?limit=2&after="+body["next"].(string), "")
	if rec.Code != http.StatusOK || len(body["organizations"].([]any)) != 1 || body["next"] != nil {
		t.Fatalf("page 2: %d %v", rec.Code, body)
	}
	for _, q := range []string{"limit=0", "limit=201", "limit=x", "after=nope"} {
		if rec, _ := do(t, h, http.MethodGet, "/platform/v1/organizations?"+q, ""); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, rec.Code)
		}
	}

	// Without a tenant cluster, reads work and changes are refused.
	off := e.router(nil)
	if rec, _ := do(t, off, http.MethodPost, "/platform/v1/organizations", `{"slug":"no-cluster","display_name":"x"}`); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("create without provisioner: %d", rec.Code)
	}
	if rec, _ := do(t, off, http.MethodGet, "/platform/v1/organizations", ""); rec.Code != http.StatusOK {
		t.Errorf("list without provisioner: %d", rec.Code)
	}
}

func passwordOf(raw string) string {
	u, _ := url.Parse(raw)
	pw, _ := u.User.Password()
	return pw
}

// provExec runs q on the maintenance database as the provisioner role.
func (e *env) provExec(t *testing.T, q string) {
	t.Helper()
	c, err := e.prov.connect(testCtx(t), "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(testCtx(t))
	if _, err := c.Exec(testCtx(t), q); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// TestProvisionRefusesTamperedObjects covers leftovers that do not match
// what provisioning creates: they are refused, never adopted.
func TestProvisionRefusesTamperedObjects(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	cases := []struct {
		slug, step string
		setup      func(n Names)
	}{
		{"role-with-createdb", "app_role", func(n Names) { e.provExec(t, "CREATE ROLE "+n.App+" LOGIN CREATEDB") }},
		{"role-with-membership", "app_role", func(n Names) {
			e.provExec(t, "CREATE ROLE "+n.Owner+" NOLOGIN")
			e.provExec(t, "CREATE ROLE "+n.App+" LOGIN")
			e.provExec(t, "GRANT "+n.Owner+" TO "+n.App)
		}},
		{"owner-can-login", "owner_role", func(n Names) { e.provExec(t, "CREATE ROLE "+n.Owner+" LOGIN") }},
		{"foreign-db-owner", "database", func(n Names) { e.provExec(t, "CREATE DATABASE "+n.Database) }},
	}
	for _, c := range cases {
		o := e.newOrg(t, c.slug)
		n, _ := NamesFor(o.ID)
		c.setup(n)
		if err := e.prov.Provision(ctx, o.ID); err == nil {
			t.Errorf("%s: tampered object adopted", c.slug)
			continue
		}
		if got := e.get(t, o.ID); got.Status != StatusFailed || !strings.HasPrefix(got.Provisioning.LastError, c.step+": ") {
			t.Errorf("%s: %s %q", c.slug, got.Status, got.Provisioning.LastError)
		}
	}
	// The provisioner created the foreign database itself; drop it as the
	// superuser in cleanup (tracked through the organization).
}

// racingSecrets reports the first read as missing while another writer
// stores the credentials, imitating a concurrent writer.
type racingSecrets struct {
	*secrets.Memory
	once  sync.Once
	other map[string]string
}

func (r *racingSecrets) Read(ctx context.Context, p string) (secrets.Secret, error) {
	first := false
	r.once.Do(func() { first = true })
	if first {
		if _, err := r.Memory.Write(ctx, p, r.other, 0); err != nil {
			return secrets.Secret{}, err
		}
		return secrets.Secret{}, secrets.ErrNotFound
	}
	return r.Memory.Read(ctx, p)
}

func TestCredentialsAreNeverOverwritten(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.newOrg(t, "cas-race")
	n, _ := NamesFor(o.ID)
	other := map[string]string{"username": n.App, "password": strings.Repeat("b", 64), "database": n.Database}
	rs := &racingSecrets{Memory: e.sec, other: other}
	if err := e.provisioner(t, rs, migrations.Tenant()).Provision(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	s, _ := e.sec.Read(ctx, n.SecretPath)
	if s.Version != 1 || s.Data["password"] != other["password"] {
		t.Fatalf("the other writer's credentials were replaced (v%d)", s.Version)
	}
	c, err := e.appConn(t, o.ID, "")
	if err != nil {
		t.Fatalf("login with the surviving credentials: %v", err)
	}
	_ = c.Close(ctx)
}

func TestProvisionVerifiesTenantIdentity(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.newOrg(t, "wrong-identity")
	forged := fstest.MapFS{"00001_forged.sql": {Data: []byte(`-- +goose Up
CREATE TABLE tenant_identity (organization_id uuid NOT NULL);
INSERT INTO tenant_identity VALUES (gen_random_uuid());
-- +goose StatementBegin
DO $$ BEGIN EXECUTE format('GRANT SELECT ON tenant_identity TO %I', current_database() || '_app'); END $$;
-- +goose StatementEnd
`)}}
	if err := e.provisioner(t, e.sec, forged).Provision(ctx, o.ID); err == nil {
		t.Fatal("a database identifying as another organization was accepted")
	}
	if got := e.get(t, o.ID); got.Status != StatusFailed || !strings.Contains(got.Provisioning.LastError, "verify: tenant database identifies as") {
		t.Fatalf("%+v", got.Provisioning)
	}
}

func TestProvisionLeavesSuspendedOrganizations(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.newOrg(t, "suspended-org")
	if _, err := e.cp.Exec(ctx, `UPDATE organizations SET status = 'suspended' WHERE id = $1`, o.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.prov.Provision(ctx, o.ID); !errors.Is(err, ErrNotProvisionable) {
		t.Fatalf("want ErrNotProvisionable, got %v", err)
	}
	if got := e.get(t, o.ID); got.Status != "suspended" || got.Provisioning.Attempts != 0 {
		t.Fatalf("suspended organization changed: %+v", got)
	}
}

func TestSuspendAndReactivate(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "susp-api")[0]
	h := e.router(e.prov)
	// Two live sessions and one already revoked, in the control plane.
	for _, revoked := range []bool{false, false, true} {
		q := `INSERT INTO org_sessions (organization_id, user_id, token_hash, aal, idle_expires_at, expires_at, revoked_at)
			VALUES ($1, gen_random_uuid(), sha256(gen_random_uuid()::text::bytea), 2, now() + interval '1 hour', now() + interval '1 hour',
			        CASE WHEN $2 THEN now() END)`
		if _, err := e.cp.Exec(ctx, q, o.ID, revoked); err != nil {
			t.Fatal(err)
		}
	}
	path := "/platform/v1/organizations/" + o.ID
	for name, c := range map[string]struct {
		path, body string
		code       int
	}{
		"unknown":       {"/platform/v1/organizations/0194f5c2-7a1b-7c3d-9e8f-0123456789ab/suspend", "", 404},
		"malformed id":  {"/platform/v1/organizations/nope/suspend", "", 404},
		"reactivate":    {path + "/reactivate", "", 409}, // still active
		"long reason":   {path + "/suspend", `{"reason":"` + strings.Repeat("a", 501) + `"}`, 400},
		"control":       {path + "/suspend", `{"reason":"a\u0007b"}`, 400},
		"unknown field": {path + "/suspend", `{"status":"active"}`, 400},
		"not json":      {path + "/suspend", `reason=x`, 400},
		"two objects":   {path + "/suspend", `{}{}`, 400},
	} {
		if rec, body := do(t, h, http.MethodPost, c.path, c.body); rec.Code != c.code {
			t.Errorf("%s: %d %v", name, rec.Code, body)
		}
	}
	if acts := e.auditActions(t, o.ID); slices.Contains(acts, "tenancy.organization.suspended") {
		t.Fatalf("refused requests changed the organization: %v", acts)
	}

	rec, body := do(t, h, http.MethodPost, path+"/suspend", `{"reason":"unpaid invoice"}`)
	if rec.Code != 200 || body["status"] != StatusSuspended || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("suspend: %d %v", rec.Code, body)
	}
	e.mu.Lock()
	evicts := slices.Clone(e.evicts)
	e.mu.Unlock()
	if !slices.Equal(evicts, []string{o.ID}) {
		t.Fatalf("evicted %v", evicts)
	}
	var live int
	if err := e.cp.QueryRow(ctx, `SELECT count(*) FROM org_sessions WHERE organization_id = $1 AND revoked_at IS NULL`, o.ID).Scan(&live); err != nil || live != 0 {
		t.Fatalf("live sessions after suspension: %d (%v)", live, err)
	}
	if rec, _ := do(t, h, http.MethodPost, path+"/suspend", ""); rec.Code != 409 {
		t.Errorf("suspend twice: %d", rec.Code)
	}
	if rec, _ := do(t, h, http.MethodPost, path+"/provision", ""); rec.Code != 409 {
		t.Errorf("provision while suspended: %d", rec.Code)
	}
	rec, body = do(t, h, http.MethodPost, path+"/reactivate", "")
	if rec.Code != 200 || body["status"] != StatusActive {
		t.Fatalf("reactivate: %d %v", rec.Code, body)
	}
	if !slices.Equal(e.evicts, []string{o.ID}) {
		t.Errorf("reactivation evicted: %v", e.evicts)
	}
	if rec, _ := do(t, h, http.MethodPost, path+"/reactivate", "{}"); rec.Code != 409 {
		t.Errorf("reactivate twice: %d", rec.Code)
	}

	var reason, revoked string
	if err := e.cp.QueryRow(ctx, `SELECT details::jsonb->>'reason', details::jsonb->>'sessions_revoked' FROM platform_audit_log
		WHERE target_id = $1 AND action = 'tenancy.organization.suspended'`, o.ID).Scan(&reason, &revoked); err != nil {
		t.Fatal(err)
	}
	if reason != "unpaid invoice" || revoked != "2" {
		t.Fatalf("suspension record: reason %q, sessions %s", reason, revoked)
	}
	if acts := e.auditActions(t, o.ID); acts[len(acts)-1] != "tenancy.organization.reactivated" {
		t.Fatalf("reactivation not audited: %v", acts)
	}
}
