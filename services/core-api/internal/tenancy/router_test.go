package tenancy

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/authz"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/secrets"
)

func orgPrincipal(orgID string) authz.Principal {
	return authz.Principal{Realm: authz.RealmOrg, ID: "member-of-" + orgID, OrgID: orgID}
}

func (e *env) newRouter(t *testing.T, o RouterOptions) *Router {
	t.Helper()
	o.Cluster, o.Secrets = e.cluster, e.sec
	r, err := NewRouter(e.store, o, discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r
}

// activeOrgs creates and provisions one organization per slug.
func (e *env) activeOrgs(t *testing.T, slugs ...string) []Organization {
	t.Helper()
	out := make([]Organization, 0, len(slugs))
	for _, s := range slugs {
		o := e.newOrg(t, s)
		if err := e.prov.Provision(testCtx(t), o.ID); err != nil {
			t.Fatal(err)
		}
		out = append(out, o)
	}
	return out
}

// superExecIn runs q on database db as the superuser.
func (e *env) superExecIn(t *testing.T, db, q string) {
	t.Helper()
	u, _ := url.Parse(e.adminURL)
	u.Path = "/" + db
	c, err := pgx.Connect(testCtx(t), u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(testCtx(t))
	if _, err := c.Exec(testCtx(t), q); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func TestNewRouterValidatesOptions(t *testing.T) {
	e := newEnv(t)
	other := e.cluster
	other.Name = "elsewhere"
	for name, o := range map[string]RouterOptions{
		"no secrets":     {Cluster: e.cluster},
		"no url":         {Cluster: Cluster{Name: "default"}, Secrets: e.sec},
		"other cluster":  {Cluster: other, Secrets: e.sec},
		"bad url":        {Cluster: Cluster{Name: "default", URL: "postgres://%zz"}, Secrets: e.sec},
		"too many conns": {Cluster: e.cluster, Secrets: e.sec, MaxConnsPerTenant: appConnLimit + 1},
	} {
		if _, err := NewRouter(e.store, o, discard); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewRouter(nil, RouterOptions{Cluster: e.cluster, Secrets: e.sec}, discard); err == nil {
		t.Error("nil store accepted")
	}
}

func TestTenantOf(t *testing.T) {
	id := "01a2a38d-6ec3-799d-a779-098556d82c2b"
	for name, p := range map[string]authz.Principal{
		"platform admin": {Realm: authz.RealmPlatform, ID: "admin", OrgID: id},
		"no realm":       {ID: "m", OrgID: id},
		"no id":          {Realm: authz.RealmOrg, OrgID: id},
		"no org":         {Realm: authz.RealmOrg, ID: "m"},
		"malformed org":  {Realm: authz.RealmOrg, ID: "m", OrgID: "t_x; DROP DATABASE"},
		"upper-case org": {Realm: authz.RealmOrg, ID: "m", OrgID: strings.ToUpper(id)},
	} {
		if _, err := TenantOf(p); !errors.Is(err, ErrNotTenantPrincipal) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got, err := TenantOf(orgPrincipal(id)); err != nil || got != id {
		t.Fatalf("%q %v", got, err)
	}
}

// TestRouterRoutesEachPrincipalToItsOwnDatabase is the tenant-isolation
// harness: each principal reaches only its organization's database, as its
// runtime role, and every way out of it fails.
func TestRouterRoutesEachPrincipalToItsOwnDatabase(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	orgs := e.activeOrgs(t, "route-a", "route-b")
	r := e.newRouter(t, RouterOptions{})
	cpDB := strings.TrimPrefix(mustParseNoT(e.cpURL).Path, "/")

	// Keep a connection of each tenant open, so "terminate other tenants'
	// backends" has a target.
	var held []func()
	for _, o := range orgs {
		c, err := r.Acquire(ctx, orgPrincipal(o.ID))
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c.Release)
		if _, err := c.Exec(ctx, "SELECT 1"); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		for _, release := range held {
			release()
		}
	}()

	for i, o := range orgs {
		other := orgs[1-i]
		n, _ := NamesFor(o.ID)
		on, _ := NamesFor(other.ID)
		c, err := r.Acquire(ctx, orgPrincipal(o.ID))
		if err != nil {
			t.Fatal(err)
		}
		var id, db, user string
		if err := c.QueryRow(ctx, `SELECT organization_id::text, current_database(), current_user FROM tenant_identity`).Scan(&id, &db, &user); err != nil {
			t.Fatal(err)
		}
		if id != o.ID || db != n.Database || user != n.App {
			t.Fatalf("principal of %s routed to %s/%s as %s", o.ID, id, db, user)
		}
		var timeout string
		if err := c.QueryRow(ctx, `SHOW statement_timeout`).Scan(&timeout); err != nil || timeout != "5s" {
			t.Fatalf("statement_timeout %q %v", timeout, err)
		}

		// Ways out: each must fail. Each runs in its own transaction so one
		// failure does not hide the next.
		escapes := map[string]string{
			"other tenant's table":        `SELECT * FROM ` + on.Database + `.public.tenant_identity`,
			"control-plane table":         `SELECT * FROM ` + cpDB + `.public.organizations`,
			"become other tenant":         `SET ROLE ` + on.App,
			"become other tenant's owner": `SET ROLE ` + on.Owner,
			"become own owner":            `SET ROLE ` + n.Owner,
			"session authorization":       `SET SESSION AUTHORIZATION ` + on.App,
			"role passwords":              `SELECT rolpassword FROM pg_authid`,
			"server files":                `SELECT pg_read_file('postgresql.conf')`,
			"server programs":             `COPY (SELECT 1) TO PROGRAM 'true'`,
			"extension (dblink)":          `CREATE EXTENSION dblink`,
			"change identity":             `UPDATE tenant_identity SET organization_id = '` + other.ID + `'`,
			"replace identity":            `DELETE FROM tenant_identity`,
			"create objects":              `CREATE TABLE stash (x int)`,
			"temporary objects":           `CREATE TEMP TABLE stash (x int)`,
			"create roles":                `CREATE ROLE stash`,
			"other tenant's settings":     `ALTER ROLE ` + on.App + ` SET search_path = public`,
			"own role":                    `ALTER ROLE ` + n.App + ` CONNECTION LIMIT -1`,
			"other tenant's database":     `ALTER DATABASE ` + on.Database + ` CONNECTION LIMIT 0`,
			"other tenant's backends": `DO $$ BEGIN IF NOT (SELECT bool_and(pg_terminate_backend(pid)) FROM pg_stat_activity
				WHERE usename = '` + on.App + `') THEN RAISE EXCEPTION 'not terminated'; END IF; END $$`,
		}
		for name, q := range escapes {
			tx, err := c.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, q)
			_ = tx.Rollback(ctx)
			// Refused for lack of privilege (or impossible by design), not
			// by accident such as a syntax error.
			if code := sqlState(err); code != "42501" && code != "0A000" {
				t.Errorf("tenant %s: %s: want 42501 or 0A000, got %v", o.Slug, name, err)
			}
		}
		c.Release()
	}
	// Both tenants' held connections survived the attempts.
	for _, o := range orgs {
		n, _ := NamesFor(o.ID)
		var alive int
		if err := e.cp.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE usename = $1`, n.App).Scan(&alive); err != nil {
			t.Fatal(err)
		}
		if alive == 0 {
			t.Errorf("tenant %s lost its connections", o.Slug)
		}
	}
}

func TestRouterRefusesUnavailableTenants(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	r := e.newRouter(t, RouterOptions{})
	pending := e.newOrg(t, "not-provisioned")
	for name, p := range map[string]authz.Principal{
		"platform admin":  {Realm: authz.RealmPlatform, ID: "admin"},
		"no organization": {Realm: authz.RealmOrg, ID: "m"},
	} {
		if _, err := r.Acquire(ctx, p); !errors.Is(err, ErrNotTenantPrincipal) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, id := range map[string]string{
		"unknown":      "01a2a38d-6ec3-799d-a779-098556d82c2b",
		"provisioning": pending.ID,
	} {
		if _, err := r.Acquire(ctx, orgPrincipal(id)); !errors.Is(err, ErrTenantUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A record placed on another cluster is not served here.
	moved := e.activeOrgs(t, "other-cluster")[0]
	if err := e.superExec(ctx, `UPDATE tenant_databases SET cluster = 'elsewhere' WHERE organization_id = '`+moved.ID+`'`); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Acquire(ctx, orgPrincipal(moved.ID)); err == nil || !strings.Contains(err.Error(), `cluster "elsewhere"`) {
		t.Errorf("other cluster: %v", err)
	}
	if n := r.poolCount(); n != 0 {
		t.Fatalf("%d pools left after refusals", n)
	}
}

// gatedSecrets blocks reads until open is closed (or the read's context
// ends), and reports when the first read starts.
type gatedSecrets struct {
	*secrets.Memory
	started chan struct{}
	once    sync.Once
	open    chan struct{}
}

func (g *gatedSecrets) Read(ctx context.Context, p string) (secrets.Secret, error) {
	g.once.Do(func() { close(g.started) })
	select {
	case <-g.open:
	case <-ctx.Done():
		return secrets.Secret{}, ctx.Err()
	}
	return g.Memory.Read(ctx, p)
}

// A request whose own context ends while it opens a tenant's pool does not
// fail the requests waiting for that pool.
func TestRouterWaitersOutliveACancelledOpener(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "cancelled-opener")[0]
	g := &gatedSecrets{Memory: e.sec, started: make(chan struct{}), open: make(chan struct{})}
	r, err := NewRouter(e.store, RouterOptions{Cluster: e.cluster, Secrets: g}, discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)

	openerCtx, cancelOpener := context.WithCancel(ctx)
	openerErr := make(chan error, 1)
	go func() {
		c, err := r.Acquire(openerCtx, orgPrincipal(o.ID))
		if err == nil {
			c.Release()
		}
		openerErr <- err
	}()
	<-g.started
	waiterErr := make(chan error, 1)
	go func() {
		c, err := r.Acquire(ctx, orgPrincipal(o.ID))
		if err == nil {
			c.Release()
		}
		waiterErr <- err
	}()
	time.Sleep(200 * time.Millisecond) // the waiter is now waiting for the opener
	cancelOpener()
	close(g.open)
	if err := <-openerErr; err == nil {
		t.Fatal("cancelled opener succeeded")
	}
	if err := <-waiterErr; err != nil {
		t.Fatalf("waiter failed with the opener's cancellation: %v", err)
	}
}

func TestRouterChecksIdentityOnEveryNewConnection(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	orgs := e.activeOrgs(t, "ident-a", "ident-b")
	a, b := orgs[0], orgs[1]
	na, _ := NamesFor(a.ID)
	r := e.newRouter(t, RouterOptions{})

	held, err := r.Acquire(ctx, orgPrincipal(a.ID))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	// Imitate a misplaced restore: a's database now identifies as b.
	e.superExecIn(t, na.Database, `ALTER TABLE tenant_identity DISABLE TRIGGER USER;
		UPDATE tenant_identity SET organization_id = '`+b.ID+`';
		ALTER TABLE tenant_identity ENABLE TRIGGER USER`)
	// held is busy, so this needs a new connection, which must be refused.
	if _, err := r.Acquire(ctx, orgPrincipal(a.ID)); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("want identity mismatch, got %v", err)
	}
}

func TestRouterStopsServingSuspendedTenants(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "to-suspend")[0]
	r := e.newRouter(t, RouterOptions{StatusTTL: -1}) // check every time
	c, err := r.Acquire(ctx, orgPrincipal(o.ID))
	if err != nil {
		t.Fatal(err)
	}
	c.Release()
	if _, err := e.cp.Exec(ctx, `UPDATE organizations SET status = 'suspended' WHERE id = $1`, o.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Acquire(ctx, orgPrincipal(o.ID)); !errors.Is(err, ErrTenantUnavailable) {
		t.Fatalf("suspended tenant served: %v", err)
	}
	if n := r.poolCount(); n != 0 {
		t.Fatalf("suspended tenant's pool kept (%d)", n)
	}
}

func TestRouterTrustsStatusForTTL(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "ttl-org")[0]
	r := e.newRouter(t, RouterOptions{StatusTTL: time.Hour})
	now := time.Now()
	r.now = func() time.Time { return now }
	c, err := r.Acquire(ctx, orgPrincipal(o.ID))
	if err != nil {
		t.Fatal(err)
	}
	c.Release()
	if _, err := e.cp.Exec(ctx, `UPDATE organizations SET status = 'suspended' WHERE id = $1`, o.ID); err != nil {
		t.Fatal(err)
	}
	c, err = r.Acquire(ctx, orgPrincipal(o.ID))
	if err != nil {
		t.Fatalf("within the TTL: %v", err)
	}
	c.Release()
	now = now.Add(time.Hour)
	if _, err := r.Acquire(ctx, orgPrincipal(o.ID)); !errors.Is(err, ErrTenantUnavailable) {
		t.Fatalf("after the TTL: %v", err)
	}
}

func TestRouterBoundsPoolsAndConnections(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	orgs := e.activeOrgs(t, "bound-a", "bound-b", "bound-c")
	r := e.newRouter(t, RouterOptions{MaxPools: 2, MaxConnsPerTenant: 2, IdleTimeout: time.Minute})
	now := time.Now()
	var mu sync.Mutex
	r.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }

	for _, o := range orgs {
		c, err := r.Acquire(ctx, orgPrincipal(o.ID))
		if err != nil {
			t.Fatal(err)
		}
		c.Release()
		advance(time.Second)
	}
	if n := r.poolCount(); n != 2 {
		t.Fatalf("%d pools open, want 2", n)
	}
	r.mu.Lock()
	_, oldest := r.pools[orgs[0].ID]
	r.mu.Unlock()
	if oldest {
		t.Fatal("least recently used pool kept")
	}
	// The evicted tenant is served again on demand.
	c, err := r.Acquire(ctx, orgPrincipal(orgs[0].ID))
	if err != nil {
		t.Fatal(err)
	}
	c.Release()

	// At most MaxConnsPerTenant connections per tenant.
	c1, err := r.Acquire(ctx, orgPrincipal(orgs[0].ID))
	if err != nil {
		t.Fatal(err)
	}
	c2, err := r.Acquire(ctx, orgPrincipal(orgs[0].ID))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if c3, err := r.Acquire(short, orgPrincipal(orgs[0].ID)); err == nil {
		c3.Release()
		t.Fatal("third connection granted above MaxConnsPerTenant")
	}
	c1.Release()
	c2.Release()

	advance(time.Hour)
	r.EvictIdle()
	if n := r.poolCount(); n != 0 {
		t.Fatalf("%d idle pools kept", n)
	}
}

func TestRouterOpensOnePoolUnderConcurrency(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "concurrent-route")[0]
	r := e.newRouter(t, RouterOptions{MaxConnsPerTenant: 5})
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for range 20 {
		wg.Go(func() {
			c, err := r.Acquire(ctx, orgPrincipal(o.ID))
			if err != nil {
				errs <- err
				return
			}
			var id string
			err = c.QueryRow(ctx, `SELECT organization_id::text FROM tenant_identity`).Scan(&id)
			c.Release()
			if err == nil && id != o.ID {
				err = errors.New("wrong tenant: " + id)
			}
			if err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if n := r.poolCount(); n != 1 {
		t.Fatalf("%d pools for one tenant", n)
	}
	var conns int
	n, _ := NamesFor(o.ID)
	if err := e.cp.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE usename = $1`, n.App).Scan(&conns); err != nil {
		t.Fatal(err)
	}
	if conns > 5 {
		t.Fatalf("%d connections, MaxConnsPerTenant 5", conns)
	}
}

func TestRouterUsesCurrentCredentials(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "creds-route")[0]
	n, _ := NamesFor(o.ID)
	r := e.newRouter(t, RouterOptions{})
	var held []func()
	defer func() {
		for _, f := range held {
			f()
		}
	}()
	acquire := func() error {
		c, err := r.Acquire(ctx, orgPrincipal(o.ID))
		if err == nil {
			held = append(held, c.Release) // hold it, so the next one is new
		}
		return err
	}
	if err := acquire(); err != nil {
		t.Fatal(err)
	}
	// Store outage: the last value read is used.
	e.sec.SetFail(errors.New("connection refused"))
	if err := acquire(); err != nil {
		t.Fatalf("store outage: %v", err)
	}
	// Revoked access fails closed even though a value was read before.
	e.sec.SetFail(secrets.ErrDenied)
	if err := acquire(); err == nil {
		t.Fatal("connected with revoked secret access")
	}
	e.sec.SetFail(nil)
	// A wrong password in the store: new connections fail to sign in.
	s, _ := e.sec.Read(ctx, n.SecretPath)
	wrong := map[string]string{"username": n.App, "password": strings.Repeat("c", 64), "database": n.Database}
	if _, err := e.sec.Write(ctx, n.SecretPath, wrong, s.Version); err != nil {
		t.Fatal(err)
	}
	if err := acquire(); err == nil || !strings.Contains(err.Error(), "28P01") {
		t.Fatalf("want authentication failure, got %v", err)
	}
}

// A pool evicted between lookup and acquisition is replaced, not reported.
func TestRouterRetriesAPoolEvictedDuringAcquire(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "evicted-midway")[0]
	r := e.newRouter(t, RouterOptions{})
	c, err := r.Acquire(ctx, orgPrincipal(o.ID))
	if err != nil {
		t.Fatal(err)
	}
	c.Release()
	var once sync.Once
	r.afterLookup = func(id string) {
		once.Do(func() {
			r.mu.Lock()
			tp := r.pools[id]
			delete(r.pools, id)
			r.mu.Unlock()
			tp.pool.Close()
		})
	}
	c, err = r.Acquire(ctx, orgPrincipal(o.ID))
	if err != nil {
		t.Fatalf("evicted pool reported: %v", err)
	}
	c.Release()
}

// The cluster URL contributes host, port and TLS only: a role parameter in
// it does not change who tenant sessions run as.
func TestRouterIgnoresClusterRoleParameter(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "role-param")[0]
	u := mustParse(t, e.cluster.URL)
	q := u.Query()
	q.Set("role", "pg_monitor")
	u.RawQuery = q.Encode()
	r, err := NewRouter(e.store, RouterOptions{Cluster: Cluster{Name: "default", URL: u.String()}, Secrets: e.sec}, discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	c, err := r.Acquire(ctx, orgPrincipal(o.ID))
	if err != nil {
		t.Fatal(err)
	}
	c.Release()
}

// countingSecrets counts reads and fails them (after the gate opens) with
// a denial.
type countingSecrets struct {
	gatedSecrets
	mu    sync.Mutex
	reads int
}

func (c *countingSecrets) Read(ctx context.Context, p string) (secrets.Secret, error) {
	c.mu.Lock()
	c.reads++
	c.mu.Unlock()
	if _, err := c.gatedSecrets.Read(ctx, p); err != nil {
		return secrets.Secret{}, err
	}
	return secrets.Secret{}, secrets.ErrDenied
}

// Requests waiting for a tenant whose pool fails to open share the
// failure: a failing tenant is not hit once per waiting request.
func TestRouterWaitersShareAnOpenFailure(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "failing-open")[0]
	cs := &countingSecrets{gatedSecrets: gatedSecrets{Memory: e.sec, started: make(chan struct{}), open: make(chan struct{})}}
	r, err := NewRouter(e.store, RouterOptions{Cluster: e.cluster, Secrets: cs}, discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	const waiters = 5
	errs := make(chan error, waiters+1)
	acquire := func() {
		c, err := r.Acquire(ctx, orgPrincipal(o.ID))
		if err == nil {
			c.Release()
		}
		errs <- err
	}
	go acquire()
	<-cs.started
	for range waiters {
		go acquire()
	}
	time.Sleep(200 * time.Millisecond) // the waiters now wait for the opener
	close(cs.open)
	for range waiters + 1 {
		if err := <-errs; !errors.Is(err, secrets.ErrDenied) {
			t.Fatalf("want the denial, got %v", err)
		}
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.reads != 1 {
		t.Fatalf("%d secret reads for one failing open", cs.reads)
	}
}

// Forget drops the cached pool, so a suspension takes effect on this
// instance at once rather than after StatusTTL.
func TestRouterForgetRechecksStatus(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "forget-org")[0]
	r := e.newRouter(t, RouterOptions{StatusTTL: time.Hour})
	c, err := r.Acquire(ctx, orgPrincipal(o.ID))
	if err != nil {
		t.Fatal(err)
	}
	c.Release()
	if _, err := e.store.Suspend(ctx, o.ID, "", testActor); err != nil {
		t.Fatal(err)
	}
	r.Forget(o.ID)
	r.Forget("0194f5c2-7a1b-7c3d-9e8f-0123456789ab") // no pool: nothing happens
	if n := r.poolCount(); n != 0 {
		t.Fatalf("pools after Forget: %d", n)
	}
	if _, err := r.Acquire(ctx, orgPrincipal(o.ID)); !errors.Is(err, ErrTenantUnavailable) {
		t.Fatalf("suspended tenant served after Forget: %v", err)
	}
	if _, err := e.store.Reactivate(ctx, o.ID, "", testActor); err != nil {
		t.Fatal(err)
	}
	c, err = r.Acquire(ctx, orgPrincipal(o.ID))
	if err != nil {
		t.Fatalf("reactivated tenant: %v", err)
	}
	c.Release()
}
