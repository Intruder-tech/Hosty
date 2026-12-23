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
	if len(cfg.MFAEncryptionKey) == 0 {
		return errors.New("CORE_API_MFA_ENCRYPTION_KEY is required to run the server")
	}
	pool, err := database.NewPool(ctx, database.PoolConfig{
		URL:              cfg.ControlPlaneDatabaseURL,
		MaxConns:         cfg.DBMaxConns,
		StatementTimeout: cfg.DBStatementTimeout,
		ApplicationName:  "core-api",
	})
	if err != nil {
		return fmt.Errorf("control-plane pool: %w", err)
	}
	defer pool.Close()

	ids, err := identity.NewService(ctx, pool, identity.Options{
		IdleTimeout: cfg.AdminSessionIdleTimeout,
		MaxAge:      cfg.AdminSessionMaxAge,
		MFAKey:      cfg.MFAEncryptionKey,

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
	mount := func(r chi.Router) {
		ids.Routes(r)
		enforcer.Routes(r, ids.RequireMFA)
		audit.Routes(r, ids.RequireMFA, enforcer.Require(authz.PlatformAuditLogRead, nil), pool, logger)
	}
	go recorder.LogAnchors(ctx, pool, auditAnchorInterval)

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
