package migrate

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/testdb"
	"github.com/Intruder-tech/Hosty/services/core-api/migrations"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

func open(t *testing.T, url string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func ctx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestUpAppliesThenIsIdempotent(t *testing.T) {
	db := open(t, testdb.New(t))

	first, err := Up(ctx(t), db, migrations.ControlPlane(), discard)
	if err != nil {
		t.Fatalf("first up: %v", err)
	}
	if len(first.Applied) == 0 || first.Version != first.Applied[len(first.Applied)-1] {
		t.Fatalf("unexpected first result: %+v", first)
	}

	second, err := Up(ctx(t), db, migrations.ControlPlane(), discard)
	if err != nil {
		t.Fatalf("second up: %v", err)
	}
	if len(second.Applied) != 0 || second.Version != first.Version {
		t.Fatalf("re-run not idempotent: %+v", second)
	}
}

func TestConcurrentUpAppliesEachMigrationOnce(t *testing.T) {
	url := testdb.New(t)
	const n = 4
	var wg sync.WaitGroup
	results := make([]Result, n)
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = Up(ctx(t), open(t, url), migrations.ControlPlane(), discard)
		}(i)
	}
	wg.Wait()

	seen := map[int64]int{}
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("migrator %d failed: %v", i, errs[i])
		}
		for _, v := range results[i].Applied {
			seen[v]++
		}
	}
	if len(seen) == 0 {
		t.Fatal("no migrations applied")
	}
	for v, c := range seen {
		if c != 1 {
			t.Fatalf("migration %d applied %d times", v, c)
		}
	}
}

func TestRuntimeRoleIsLeastPrivilege(t *testing.T) {
	adminDB := testdb.New(t)
	if _, err := Up(ctx(t), open(t, adminDB), migrations.ControlPlane(), discard); err != nil {
		t.Fatal(err)
	}

	admin := testdb.AdminURL(t)
	role, password := testdb.RandomName(t, "app"), testdb.RandomName(t, "pw")
	dbName := mustDBName(t, adminDB)
	testdb.Exec(t, admin, "CREATE ROLE "+role+" LOGIN PASSWORD '"+password+"' IN ROLE cp_app_rw")
	testdb.Exec(t, admin, "GRANT CONNECT ON DATABASE "+dbName+" TO "+role)
	t.Cleanup(func() {
		testdb.Exec(t, admin, "REVOKE ALL ON DATABASE "+dbName+" FROM "+role)
		testdb.Exec(t, admin, "DROP ROLE IF EXISTS "+role)
	})

	c := ctx(t)
	conn, err := pgx.Connect(c, testdb.WithUser(t, adminDB, role, password))
	if err != nil {
		t.Fatalf("connect as runtime role: %v", err)
	}
	defer conn.Close(c)

	var id string
	if err := conn.QueryRow(c,
		"INSERT INTO organizations (slug, display_name) VALUES ('acme-clinic', 'Acme Clinic') RETURNING id::text").Scan(&id); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if _, err := conn.Exec(c, "UPDATE organizations SET status = 'active' WHERE id = $1", id); err != nil {
		t.Fatalf("update: %v", err)
	}

	denied := map[string]string{
		"delete":        "DELETE FROM organizations",
		"ddl":           "CREATE TABLE sneaky (id int)",
		"drop":          "DROP TABLE organizations",
		"version table": "DELETE FROM goose_db_version",
	}
	for name, stmt := range denied {
		_, err := conn.Exec(c, stmt)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Errorf("%s: want insufficient_privilege (42501), got %v", name, err)
		}
	}
}

func TestSchemaConstraints(t *testing.T) {
	url := testdb.New(t)
	if _, err := Up(ctx(t), open(t, url), migrations.ControlPlane(), discard); err != nil {
		t.Fatal(err)
	}
	c := ctx(t)
	conn, err := pgx.Connect(c, url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(c)

	var version int
	if err := conn.QueryRow(c,
		"INSERT INTO organizations (slug, display_name) VALUES ('ok-slug', 'Ok') RETURNING uuid_extract_version(id)").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 7 {
		t.Fatalf("want UUIDv7 primary key, got version %d", version)
	}
	for name, stmt := range map[string]string{
		"bad slug":       "INSERT INTO organizations (slug, display_name) VALUES ('Bad Slug!', 'x')",
		"duplicate slug": "INSERT INTO organizations (slug, display_name) VALUES ('ok-slug', 'dup')",
		"empty name":     "INSERT INTO organizations (slug, display_name) VALUES ('another', '')",
		"bad status":     "INSERT INTO organizations (slug, display_name, status) VALUES ('third', 'x', 'hacked')",
	} {
		if _, err := conn.Exec(c, stmt); err == nil {
			t.Errorf("%s: expected constraint violation", name)
		}
	}
}

func mustDBName(t *testing.T, url string) string {
	t.Helper()
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Database
}
