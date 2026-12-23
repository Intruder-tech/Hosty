package app

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/migrate"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/secrets"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/tenancy"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/testdb"
	"github.com/Intruder-tech/Hosty/services/core-api/migrations"
)

func TestVerifyTenantAuditNeedsTenancy(t *testing.T) {
	if _, err := VerifyTenantAudit(context.Background(), config.Config{}, "x", slog.New(slog.DiscardHandler)); err == nil ||
		!strings.Contains(err.Error(), "tenant cluster") {
		t.Fatalf("want a configuration error, got %v", err)
	}
}

// The `audit verify -org` path, against a provisioned organization: the
// control-plane password and tenant credentials come from the secret store.
func TestVerifyTenantAuditCommand(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	adminURL := testdb.AdminURL(t)
	cpAdmin := testdb.New(t)
	db, err := sql.Open("pgx", cpAdmin)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := migrate.Up(ctx, db, migrations.ControlPlane(), logger); err != nil {
		t.Fatal(err)
	}
	role, pw := testdb.RandomName(t, "app"), testdb.RandomName(t, "pw")
	prov, provPW := testdb.RandomName(t, "prov"), testdb.RandomName(t, "pw")
	cpu, _ := url.Parse(cpAdmin)
	maint, _ := url.Parse(adminURL)
	testdb.Exec(t, adminURL, "CREATE ROLE "+role+" LOGIN PASSWORD '"+pw+"' IN ROLE cp_app_rw")
	testdb.Exec(t, adminURL, "CREATE ROLE "+prov+" LOGIN CREATEDB CREATEROLE PASSWORD '"+provPW+"'")
	testdb.Exec(t, adminURL, "GRANT CONNECT ON DATABASE "+strings.TrimPrefix(maint.Path, "/")+" TO "+prov)
	var orgs []string
	t.Cleanup(func() {
		for _, id := range orgs {
			n, _ := tenancy.NamesFor(id)
			testdb.Exec(t, adminURL, "DROP DATABASE IF EXISTS "+n.Database+" WITH (FORCE)")
			testdb.Exec(t, adminURL, "DROP ROLE IF EXISTS "+n.App)
			testdb.Exec(t, adminURL, "DROP ROLE IF EXISTS "+n.Owner)
		}
		testdb.Exec(t, adminURL, "DROP DATABASE IF EXISTS "+strings.TrimPrefix(cpu.Path, "/")+" WITH (FORCE)")
		testdb.Exec(t, adminURL, "DROP ROLE IF EXISTS "+role)
		testdb.Exec(t, adminURL, "REVOKE CONNECT ON DATABASE "+strings.TrimPrefix(maint.Path, "/")+" FROM "+prov)
		testdb.Exec(t, adminURL, "DROP ROLE IF EXISTS "+prov)
	})

	cpURL := testdb.WithUser(t, cpAdmin, role, pw)
	pool, err := pgxpool.New(ctx, cpURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	sec := secrets.NewMemory()
	if _, err := sec.Write(ctx, SecretControlPlane, map[string]string{"password": pw}, -1); err != nil {
		t.Fatal(err)
	}
	cluster := *maint
	cluster.User = url.User(prov)
	store := tenancy.NewStore(pool, tenantCluster)
	p, err := tenancy.NewProvisioner(store, tenancy.Options{
		Cluster:    tenancy.Cluster{Name: tenantCluster, URL: cluster.String(), Password: func(context.Context) (string, error) { return provPW, nil }},
		Secrets:    sec,
		Migrations: migrations.Tenant(),
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	o, err := store.Create(ctx, "verify-cmd", "Verify command", tenancy.Actor{Type: audit.ActorOperator, ID: "test"})
	if err != nil {
		t.Fatal(err)
	}
	orgs = append(orgs, o.ID)
	if err := p.Provision(ctx, o.ID); err != nil {
		t.Fatal(err)
	}

	np := *cpu
	np.User = url.User(role) // the password comes from the secret store
	noPassword := np.String()
	cfg := config.Config{ControlPlaneDatabaseURL: noPassword, TenantClusterURL: cluster.String(), SecretStore: "openbao", DBStatementTimeout: 5 * time.Second}
	rep, err := verifyTenantAudit(ctx, cfg, sec, o.ID, logger)
	if err != nil || rep.Entries != 0 || rep.LastSeq != 0 {
		t.Fatalf("verify: %+v %v", rep, err)
	}
	if _, err := verifyTenantAudit(ctx, cfg, sec, "01a2a38d-0000-7000-8000-000000000000", logger); !errors.Is(err, tenancy.ErrTenantUnavailable) {
		t.Fatalf("unknown organization: %v", err)
	}
}
