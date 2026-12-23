package tenancy

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/migrate"
	"github.com/Intruder-tech/Hosty/services/core-api/migrations"
)

// tenantSet returns the shipped tenant migrations plus extra migrations,
// numbered after the shipped ones (extra[0] is shipped+1, and so on).
func tenantSet(t *testing.T, extra ...string) fs.FS {
	t.Helper()
	set := fstest.MapFS{}
	entries, err := fs.ReadDir(migrations.Tenant(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := fs.ReadFile(migrations.Tenant(), e.Name())
		if err != nil {
			t.Fatal(err)
		}
		set[e.Name()] = &fstest.MapFile{Data: b}
	}
	shipped := shippedVersion(t)
	for i, sql := range extra {
		set[fmt.Sprintf("%05d_test_%d.sql", shipped+int64(i)+1, i)] = &fstest.MapFile{Data: []byte(sql)}
	}
	return set
}

func shippedVersion(t *testing.T) int64 {
	t.Helper()
	v, err := migrate.Latest(migrations.Tenant())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

const widgetsMigration = `-- +goose Up
CREATE TABLE widgets (id int PRIMARY KEY);
-- +goose StatementBegin
DO $$
BEGIN
    EXECUTE format('GRANT SELECT ON widgets TO %I', current_database() || '_app');
END
$$;
-- +goose StatementEnd
`

func TestUpgradeBringsTenantsToTheLatestSchema(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	shipped := shippedVersion(t)
	o := e.activeOrgs(t, "upgrade-me")[0]
	if v := e.get(t, o.ID).Provisioning.MigrationVersion; v != shipped {
		t.Fatalf("provisioned at version %d, want %d", v, shipped)
	}

	p := e.provisioner(t, e.sec, tenantSet(t, widgetsMigration))
	if p.Latest() != shipped+1 {
		t.Fatalf("latest %d", p.Latest())
	}
	r := e.newRouter(t, RouterOptions{StatusTTL: -1, MinMigration: p.Latest()})
	if _, err := r.Acquire(ctx, orgPrincipal(o.ID)); !errors.Is(err, ErrTenantUnavailable) {
		t.Fatalf("outdated tenant must not be served: %v", err)
	}
	ids, err := e.store.Outdated(ctx, p.Latest(), 10)
	if err != nil || !slices.Contains(ids, o.ID) {
		t.Fatalf("outdated: %v %v", ids, err)
	}

	if err := p.Upgrade(ctx, o.ID); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	got := e.get(t, o.ID)
	if got.Status != StatusActive || got.Provisioning.MigrationVersion != shipped+1 ||
		got.Provisioning.MigrationStatus != MigrationSucceeded || got.Provisioning.LastError != "" {
		t.Fatalf("after upgrade: %+v", got)
	}
	// Created as the tenant's owner; the runtime role gets exactly the
	// migration's grant.
	n, _ := NamesFor(o.ID)
	app, err := e.appConn(t, o.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close(ctx)
	var owner string
	if err := app.QueryRow(ctx, `SELECT tableowner FROM pg_tables WHERE tablename = 'widgets'`).Scan(&owner); err != nil || owner != n.Owner {
		t.Fatalf("widgets owner %q %v; want %s", owner, err, n.Owner)
	}
	if _, err := app.Exec(ctx, `SELECT count(*) FROM widgets`); err != nil {
		t.Fatalf("runtime role cannot read the new table: %v", err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO widgets VALUES (1)`); sqlState(err) != "42501" {
		t.Fatalf("runtime role got more than the grant: %v", err)
	}
	c, err := r.Acquire(ctx, orgPrincipal(o.ID))
	if err != nil {
		t.Fatalf("upgraded tenant must be served: %v", err)
	}
	c.Release()

	// Current: nothing to do and nothing recorded.
	before := e.auditActions(t, o.ID)
	if before[len(before)-1] != "tenancy.migration.succeeded" {
		t.Fatalf("audit: %v", before)
	}
	if err := p.Upgrade(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	if after := e.auditActions(t, o.ID); len(after) != len(before) {
		t.Fatalf("a no-op upgrade was audited: %v", after)
	}
	if ids, _ := e.store.Outdated(ctx, p.Latest(), 10); slices.Contains(ids, o.ID) {
		t.Fatal("current tenant listed as outdated")
	}
}

func TestFailedUpgradeIsRecordedAndRetriedLater(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	shipped := shippedVersion(t)
	o := e.activeOrgs(t, "broken-upgrade")[0]
	broken := e.provisioner(t, e.sec, tenantSet(t, widgetsMigration, "-- +goose Up\nCREATE TABLE broken (;\n"))
	if err := broken.Upgrade(ctx, o.ID); err == nil {
		t.Fatal("want failure for a broken migration")
	}
	got := e.get(t, o.ID)
	if got.Status != StatusActive || got.Provisioning.MigrationStatus != MigrationFailed ||
		got.Provisioning.MigrationVersion != shipped+1 || !strings.HasPrefix(got.Provisioning.LastError, "migrations: ") ||
		!strings.Contains(got.Provisioning.LastError, "SQLSTATE 42601") {
		t.Fatalf("after a failed upgrade: %+v", got)
	}
	if acts := e.auditActions(t, o.ID); acts[len(acts)-1] != "tenancy.migration.failed" {
		t.Fatalf("audit: %v", acts)
	}
	r := e.newRouter(t, RouterOptions{StatusTTL: -1, MinMigration: shipped + 2})
	if _, err := r.Acquire(ctx, orgPrincipal(o.ID)); !errors.Is(err, ErrTenantUnavailable) {
		t.Fatalf("partly upgraded tenant must not be served: %v", err)
	}
	// Not retried on every pass ...
	if ids, _ := e.store.Outdated(ctx, shipped+2, 10); slices.Contains(ids, o.ID) {
		t.Fatal("a fresh failure must wait before the next attempt")
	}
	// ... but once the retry delay has passed, the sweep completes it with
	// the fixed migration.
	if err := e.superExec(ctx, `UPDATE tenant_databases SET updated_at = now() - interval '11 minutes' WHERE organization_id = '`+o.ID+`'`); err != nil {
		t.Fatal(err)
	}
	fixed := e.provisioner(t, e.sec, tenantSet(t, widgetsMigration, "-- +goose Up\nCREATE TABLE fixed (id int);\n"))
	fixed.drain(ctx)
	got = e.get(t, o.ID)
	if got.Provisioning.MigrationVersion != shipped+2 || got.Provisioning.MigrationStatus != MigrationSucceeded || got.Provisioning.LastError != "" {
		t.Fatalf("after the sweep: %+v", got)
	}
	c, err := r.Acquire(ctx, orgPrincipal(o.ID))
	if err != nil {
		t.Fatalf("upgraded tenant must be served: %v", err)
	}
	c.Release()
}

func TestUpgradeLeavesInactiveAndForeignTenants(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	shipped := shippedVersion(t)
	orgs := e.activeOrgs(t, "suspended-org", "other-cluster")
	suspended, foreign := orgs[0], orgs[1]
	pending := e.newOrg(t, "never-provisioned")
	if err := e.superExec(ctx, `UPDATE organizations SET status = 'suspended' WHERE id = '`+suspended.ID+`'`); err != nil {
		t.Fatal(err)
	}
	if err := e.superExec(ctx, `UPDATE tenant_databases SET cluster = 'other' WHERE organization_id = '`+foreign.ID+`'`); err != nil {
		t.Fatal(err)
	}
	p := e.provisioner(t, e.sec, tenantSet(t, widgetsMigration))
	ids, err := e.store.Outdated(ctx, p.Latest(), 10)
	if err != nil || len(ids) != 0 {
		t.Fatalf("outdated: %v %v; want none", ids, err)
	}
	if err := p.Upgrade(ctx, suspended.ID); !errors.Is(err, ErrNotProvisionable) {
		t.Fatalf("suspended: %v", err)
	}
	if err := p.Upgrade(ctx, pending.ID); !errors.Is(err, ErrNotProvisionable) {
		t.Fatalf("not provisioned: %v", err)
	}
	if err := p.Upgrade(ctx, "01a2a38d-0000-7000-8000-000000000000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	if err := p.Upgrade(ctx, "not-an-id"); err == nil {
		t.Fatal("malformed id accepted")
	}
	if err := p.Upgrade(ctx, foreign.ID); err == nil || !strings.Contains(e.get(t, foreign.ID).Provisioning.LastError, "not configured") {
		t.Fatalf("other cluster: %v", err)
	}
	for _, o := range []Organization{suspended, foreign} {
		if v := e.get(t, o.ID).Provisioning.MigrationVersion; v != shipped {
			t.Fatalf("%s upgraded to %d", o.Slug, v)
		}
	}
}

func TestConcurrentUpgradesRunOnce(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "concurrent-upgrade")[0]
	p := e.provisioner(t, e.sec, tenantSet(t, widgetsMigration))
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() { errs <- p.Upgrade(ctx, o.ID) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil && !errors.Is(err, ErrInProgress) {
			t.Fatalf("concurrent upgrade: %v", err)
		}
	}
	n := 0
	for _, a := range e.auditActions(t, o.ID) {
		if a == "tenancy.migration.succeeded" {
			n++
		}
	}
	if n != 1 || e.get(t, o.ID).Provisioning.MigrationVersion != p.Latest() {
		t.Fatalf("%d upgrades recorded", n)
	}
}

// A shutdown during an upgrade leaves it pending, so the next sweep retries
// at once.
func TestInterruptedUpgradeIsRetriedAtOnce(t *testing.T) {
	e := newEnv(t)
	shipped := shippedVersion(t)
	o := e.activeOrgs(t, "interrupted-upgrade")[0]
	slow := e.provisioner(t, e.sec, tenantSet(t, "-- +goose Up\nSELECT pg_sleep(30);\n"))
	ctx, cancel := context.WithTimeout(testCtx(t), 500*time.Millisecond)
	defer cancel()
	if err := slow.Upgrade(ctx, o.ID); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("interrupted: %v", err)
	}
	got := e.get(t, o.ID)
	if got.Provisioning.MigrationStatus != MigrationPending || got.Provisioning.MigrationVersion != shipped {
		t.Fatalf("after the interruption: %+v", got)
	}
	if ids, _ := e.store.Outdated(testCtx(t), shipped+1, 10); !slices.Contains(ids, o.ID) {
		t.Fatal("an interrupted upgrade must be retried at once")
	}
}

func TestRouterRejectsNegativeMinMigration(t *testing.T) {
	e := newEnv(t)
	if _, err := NewRouter(e.store, RouterOptions{Cluster: e.cluster, Secrets: e.sec, MinMigration: -1}, discard); err == nil {
		t.Fatal("negative MinMigration accepted")
	}
}

// An upgrade that leaves the database identifying as another organization
// fails, and is recorded as failed.
func TestUpgradeVerifiesTenantIdentity(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "upgrade-identity")[0]
	forged := e.provisioner(t, e.sec, tenantSet(t, `-- +goose Up
DROP TABLE tenant_identity;
CREATE TABLE tenant_identity (organization_id uuid NOT NULL);
INSERT INTO tenant_identity VALUES (gen_random_uuid());
`))
	if err := forged.Upgrade(ctx, o.ID); err == nil {
		t.Fatal("an upgrade to a database identifying as another organization was accepted")
	}
	got := e.get(t, o.ID)
	if got.Provisioning.MigrationStatus != MigrationFailed || !strings.Contains(got.Provisioning.LastError, "identifies as organization") {
		t.Fatalf("%+v", got.Provisioning)
	}
}
