package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/database"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/migrate"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/secrets"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/tenancy"
	"github.com/Intruder-tech/Hosty/services/core-api/migrations"
)

// VerifyTenantAudit recomputes an organization's whole audit chain, as its
// runtime role, and checks it against every control-plane anchor (for
// `core-api audit verify -org`). A broken chain is returned as an error
// wrapping the *audit.TamperError, and recorded in the platform audit log.
// verifyTimeout bounds a full tenant chain verification.
const verifyTimeout = 10 * time.Minute

func VerifyTenantAudit(ctx context.Context, cfg config.Config, orgID string, logger *slog.Logger) (audit.Report, error) {
	if cfg.TenantClusterURL == "" || cfg.SecretStore == "" {
		return audit.Report{}, errors.New("verifying a tenant audit chain needs the tenant cluster and the secret store")
	}
	store, err := openStore(cfg)
	if err != nil {
		return audit.Report{}, err
	}
	return verifyTenantAudit(ctx, cfg, store, orgID, logger)
}

// verifyTenantAudit is VerifyTenantAudit with the secret store given.
func verifyTenantAudit(ctx context.Context, cfg config.Config, store secrets.Reader, orgID string, logger *slog.Logger) (audit.Report, error) {
	pool, err := database.NewPool(ctx, database.PoolConfig{
		URL:              cfg.ControlPlaneDatabaseURL,
		MaxConns:         2,
		StatementTimeout: cfg.DBStatementTimeout,
		ApplicationName:  "core-api-audit-verify",
		Password:         secrets.FieldSource(store, SecretControlPlane, "password", logger),
	})
	if err != nil {
		return audit.Report{}, fmt.Errorf("control-plane pool: %w", err)
	}
	defer pool.Close()
	latest, err := migrate.Latest(migrations.Tenant())
	if err != nil {
		return audit.Report{}, err
	}
	router, err := tenancy.NewRouter(tenancy.NewStore(pool, tenantCluster), tenancy.RouterOptions{
		Cluster:      tenancy.Cluster{Name: tenantCluster, URL: cfg.TenantClusterURL},
		Secrets:      store,
		MinMigration: latest,
		// The whole chain is read in one statement.
		StatementTimeout: verifyTimeout,
	}, logger)
	if err != nil {
		return audit.Report{}, err
	}
	defer router.Close()
	ctx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	return router.VerifyAudit(ctx, orgID)
}
