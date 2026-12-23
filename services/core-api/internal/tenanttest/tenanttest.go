// Package tenanttest builds a throwaway control plane with provisioned
// tenant databases for integration tests outside package tenancy. Tests are
// skipped unless testdb's CORE_API_TEST_DATABASE_URL is set. Everything it
// creates is dropped when the test ends.
package tenanttest

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/migrate"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/secrets"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/tenancy"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/testdb"
	"github.com/Intruder-tech/Hosty/services/core-api/migrations"
)

// Env is a control plane (as the runtime role), a tenant provisioner and a
// router over the same PostgreSQL server.
type Env struct {
	AdminURL string        // superuser on the maintenance database
	CPURL    string        // control plane as the runtime role
	CP       *pgxpool.Pool // control plane as the runtime role
	Store    *tenancy.Store
	Prov     *tenancy.Provisioner
	Router   *tenancy.Router
	Secrets  *secrets.Memory

	cpName string
	mu     sync.Mutex
	orgs   []string
}

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

// Ctx returns a context bounded by the test.
func Ctx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

// New builds an Env with the shipped migration sets.
func New(t *testing.T) *Env {
	t.Helper()
	ctx := Ctx(t)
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
	cpu, _ := url.Parse(cpAdmin)
	maint, _ := url.Parse(adminURL)
	maintName := strings.TrimPrefix(maint.Path, "/")
	e := &Env{AdminURL: adminURL, Secrets: secrets.NewMemory(), cpName: strings.TrimPrefix(cpu.Path, "/")}

	role, pw := testdb.RandomName(t, "app"), testdb.RandomName(t, "pw")
	prov, provPW := testdb.RandomName(t, "prov"), testdb.RandomName(t, "pw")
	testdb.Exec(t, adminURL, "CREATE ROLE "+role+" LOGIN PASSWORD '"+pw+"' IN ROLE cp_app_rw")
	testdb.Exec(t, adminURL, "CREATE ROLE "+prov+" LOGIN CREATEDB CREATEROLE PASSWORD '"+provPW+"'")
	testdb.Exec(t, adminURL, "GRANT CONNECT ON DATABASE "+maintName+" TO "+prov)
	t.Cleanup(func() {
		testdb.Exec(t, adminURL, "DROP DATABASE IF EXISTS "+e.cpName+" WITH (FORCE)")
		testdb.Exec(t, adminURL, "DROP ROLE IF EXISTS "+role)
		testdb.Exec(t, adminURL, "REVOKE CONNECT ON DATABASE "+maintName+" FROM "+prov)
		testdb.Exec(t, adminURL, "DROP ROLE IF EXISTS "+prov)
	})
	t.Cleanup(func() {
		for _, id := range e.orgs {
			n, _ := tenancy.NamesFor(id)
			testdb.Exec(t, adminURL, "DROP DATABASE IF EXISTS "+n.Database+" WITH (FORCE)")
			testdb.Exec(t, adminURL, "DROP ROLE IF EXISTS "+n.App)
			testdb.Exec(t, adminURL, "DROP ROLE IF EXISTS "+n.Owner)
		}
	})

	e.CPURL = testdb.WithUser(t, cpAdmin, role, pw)
	// A small pool, as on CI runners, so code that holds a control-plane
	// connection while waiting for another one deadlocks here too.
	cpCfg, err := pgxpool.ParseConfig(e.CPURL)
	if err != nil {
		t.Fatal(err)
	}
	cpCfg.MaxConns = 4
	if e.CP, err = pgxpool.NewWithConfig(ctx, cpCfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.CP.Close)
	e.Store = tenancy.NewStore(e.CP, "default")
	cluster := *maint
	cluster.User = url.User(prov)
	c := tenancy.Cluster{Name: "default", URL: cluster.String(), Password: func(context.Context) (string, error) { return provPW, nil }}
	if e.Prov, err = tenancy.NewProvisioner(e.Store, tenancy.Options{Cluster: c, Secrets: e.Secrets, Migrations: migrations.Tenant()}, discard); err != nil {
		t.Fatal(err)
	}
	if e.Router, err = tenancy.NewRouter(e.Store, tenancy.RouterOptions{
		Cluster: c, Secrets: e.Secrets, StatusTTL: -1, MinMigration: e.Prov.Latest(),
	}, discard); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Router.Close)
	return e
}

// Org creates and provisions an organization.
func (e *Env) Org(t *testing.T, slug string) tenancy.Organization {
	t.Helper()
	ctx := Ctx(t)
	o, err := e.Store.Create(ctx, slug, "Org "+slug, tenancy.Actor{Type: audit.ActorOperator, ID: "tenanttest"})
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.orgs = append(e.orgs, o.ID)
	e.mu.Unlock()
	if err := e.Prov.Provision(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	return o
}

// Superuser connects to the organization's tenant database as the
// superuser, for setup and inspection that no runtime role may do.
func (e *Env) Superuser(t *testing.T, orgID string) *pgx.Conn {
	t.Helper()
	n, err := tenancy.NamesFor(orgID)
	if err != nil {
		t.Fatal(err)
	}
	return e.connect(t, n.Database)
}

// ControlPlaneSuperuser connects to the control plane as the superuser.
func (e *Env) ControlPlaneSuperuser(t *testing.T) *pgx.Conn {
	t.Helper()
	return e.connect(t, e.cpName)
}

func (e *Env) connect(t *testing.T, db string) *pgx.Conn {
	t.Helper()
	u, _ := url.Parse(e.AdminURL)
	u.Path = "/" + db
	c, err := pgx.Connect(Ctx(t), u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(context.Background()) })
	return c
}

// TenantActions returns the actions in the organization's audit chain, in
// order.
func (e *Env) TenantActions(t *testing.T, orgID string) []string {
	t.Helper()
	rows, err := e.Superuser(t, orgID).Query(Ctx(t), `SELECT action FROM audit_log ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}
