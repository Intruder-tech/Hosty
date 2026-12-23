// Package app wires configuration, logging and the HTTP server, and owns the
// process lifecycle: start, serve, drain and graceful shutdown.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/authz"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/database"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/health"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/identity"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/secrets"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/tenancy"
	"github.com/Intruder-tech/Hosty/services/core-api/migrations"
)

// auditAnchorInterval is how often the audit chain head is logged as an
// external anchor.
const auditAnchorInterval = time.Hour

// NewLogger returns the JSON structured logger used by every component.
func NewLogger(w io.Writer, cfg config.Config) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: cfg.LogLevel})).
		With("service", "core-api", "env", string(cfg.Env))
}

// Run opens the control-plane pool, listens on cfg.HTTPAddr and serves until
// ctx is cancelled. The pool connects lazily: an unavailable database makes
// readiness fail rather than preventing startup.
func Run(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	creds, err := loadCredentials(ctx, cfg, logger)
	if err != nil {
		return err
	}
	pool, err := database.NewPool(ctx, database.PoolConfig{
		URL:              cfg.ControlPlaneDatabaseURL,
		MaxConns:         cfg.DBMaxConns,
		StatementTimeout: cfg.DBStatementTimeout,
		ApplicationName:  "core-api",
		Password:         creds.dbPassword,
	})
	if err != nil {
		return fmt.Errorf("control-plane pool: %w", err)
	}
	defer pool.Close()

	ids, err := identity.NewService(ctx, pool, identity.Options{
		IdleTimeout: cfg.AdminSessionIdleTimeout,
		MaxAge:      cfg.AdminSessionMaxAge,
		MFAKey:      creds.mfaKey,

		WebAuthnRPID:    cfg.WebAuthnRPID,
		WebAuthnOrigins: cfg.WebAuthnOrigins,
	}, logger)
	if err != nil {
		return err
	}

	az, err := authz.NewEvaluator(authz.DefaultPolicy())
	if err != nil {
		return err
	}
	recorder := audit.NewRecorder(pool, logger)
	enforcer := authz.NewEnforcer(az, identity.PlatformPrincipal, logger).RecordDenials(recorder)
	orgs := tenancy.NewStore(pool, tenantCluster)
	prov, err := newProvisioner(ctx, cfg, creds, orgs, logger)
	if err != nil {
		return err
	}
	mount := func(r chi.Router) {
		ids.Routes(r)
		enforcer.Routes(r, ids.RequireMFA)
		audit.Routes(r, ids.RequireMFA, enforcer.Require(authz.PlatformAuditLogRead, nil), pool, logger)
		tenancy.Routes(r, tenancy.Middleware{
			Authn:  ids.RequireMFA,
			Read:   enforcer.Require(authz.PlatformOrganizationsRead, nil),
			Create: enforcer.Require(authz.PlatformOrganizationsCreate, nil),
		}, orgs, prov, platformActor, logger)
	}
	go recorder.LogAnchors(ctx, pool, auditAnchorInterval)
	if prov != nil {
		go prov.Run(ctx, provisionInterval)
		// Organization-realm routes (Phase 2) take their database
		// connections from the router; it is started here so its
		// configuration is checked at startup.
		router, err := tenancy.NewRouter(orgs, tenancy.RouterOptions{
			Cluster: tenancy.Cluster{Name: tenantCluster, URL: cfg.TenantClusterURL},
			Secrets: creds.store,
		}, logger)
		if err != nil {
			return err
		}
		go router.Run(ctx, routerSweepInterval)
	}

	ln, err := net.Listen("tcp", cfg.HTTPAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.HTTPAddr, err)
	}
	return Serve(ctx, ln, cfg, logger, mount, database.Checker("control_plane_db", pool))
}

// Serve serves on ln until ctx is cancelled, then marks readiness as draining
// and shuts down gracefully within cfg.ShutdownTimeout. mount (optional)
// registers domain routes.
func Serve(ctx context.Context, ln net.Listener, cfg config.Config, logger *slog.Logger,
	mount func(chi.Router), checkers ...health.Checker) error {
	hh := health.New(logger, cfg.ReadinessTimeout, checkers...)
	srv := httpserver.NewServer(cfg, httpserver.NewRouter(cfg, httpserver.Deps{Logger: logger, Health: hh, Mount: mount}), logger)

	errc := make(chan error, 1)
	go func() {
		logger.Info("core-api listening", "addr", ln.Addr().String())
		errc <- srv.Serve(ln)
	}()

	select {
	case err := <-errc:
		return fmt.Errorf("http server: %w", err)
	case <-ctx.Done():
	}

	logger.Info("shutdown started")
	hh.SetDraining()
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		_ = srv.Close()
		return fmt.Errorf("graceful shutdown: %w", err)
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("http server: %w", err)
	}
	logger.Info("shutdown complete")
	return nil
}

const (
	// tenantCluster names the single tenant cluster until placement across
	// clusters exists (Phase 2+).
	tenantCluster = "default"
	// provisionInterval is how often the worker looks for pending
	// organizations without being woken (also resumes interrupted runs).
	provisionInterval = 30 * time.Second
	// routerSweepInterval is how often idle tenant pools are closed.
	routerSweepInterval = time.Minute
)

// newProvisioner returns the tenant provisioner, or nil when no tenant
// cluster is configured. It reads the provisioner password once to fail
// at startup rather than at the first organization.
func newProvisioner(ctx context.Context, cfg config.Config, creds credentials, orgs *tenancy.Store, logger *slog.Logger) (*tenancy.Provisioner, error) {
	if cfg.TenantClusterURL == "" {
		return nil, nil
	}
	if creds.store == nil {
		return nil, errors.New("tenant provisioning requires a secret store")
	}
	password := secrets.FieldSource(creds.store, SecretTenantProvisioner, "password", logger)
	if _, err := password(ctx); err != nil {
		return nil, fmt.Errorf("read tenant provisioner password from the secret store: %w", err)
	}
	return tenancy.NewProvisioner(orgs, tenancy.Options{
		Cluster:    tenancy.Cluster{Name: tenantCluster, URL: cfg.TenantClusterURL, Password: password},
		Secrets:    creds.store,
		Migrations: migrations.Tenant(),
	}, logger)
}

// platformActor is the audit actor of a platform request: the session's
// admin, never client input.
func platformActor(r *http.Request) tenancy.Actor {
	ses, _ := identity.SessionFromContext(r.Context())
	return tenancy.Actor{Type: audit.ActorPlatformAdmin, ID: ses.AdminID, SessionID: ses.ID, IP: identity.ClientIP(r)}
}
