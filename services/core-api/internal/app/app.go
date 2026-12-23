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
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/authz"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/database"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/health"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/identity"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/invitation"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/org"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/ratelimit"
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

	plat, err := newPlatform(ctx, cfg, creds, pool, logger)
	if err != nil {
		return err
	}
	defer plat.close()
	go plat.recorder.LogAnchors(ctx, pool, auditAnchorInterval)
	if plat.prov != nil {
		go plat.prov.Run(ctx, provisionInterval)
		go plat.router.Run(ctx, routerSweepInterval)
		go plat.router.RunAnchors(ctx, tenantAnchorInterval, tenantAnchorBatch)
	}

	ln, err := net.Listen("tcp", cfg.HTTPAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.HTTPAddr, err)
	}
	return Serve(ctx, ln, cfg, logger, plat.mount, database.Checker("control_plane_db", pool))
}

// platform holds the platform-realm services and the routes they serve
// (packages/contracts/openapi/platform.yaml documents every one of them).
type platform struct {
	mount    func(chi.Router)
	recorder *audit.Recorder
	orgs     *tenancy.Store
	prov     *tenancy.Provisioner // nil without a tenant cluster
	router   *tenancy.Router      // nil without a tenant cluster
	close    func()
}

// newPlatform builds the platform-realm services on pool. It does not query
// the database. The rate limiter also keeps the sign-in failure lockouts, so
// they are shared by every instance.
func newPlatform(ctx context.Context, cfg config.Config, creds credentials, pool *pgxpool.Pool, logger *slog.Logger) (_ platform, err error) {
	limits, closeLimits, err := newLimiter(ctx, cfg, creds, logger)
	if err != nil {
		return platform{}, err
	}
	defer func() {
		if err != nil {
			closeLimits()
		}
	}()
	ids, err := identity.NewService(ctx, pool, identity.Options{
		IdleTimeout: cfg.AdminSessionIdleTimeout,
		MaxAge:      cfg.AdminSessionMaxAge,
		MFAKey:      creds.mfaKey,

		WebAuthnRPID:    cfg.WebAuthnRPID,
		WebAuthnOrigins: cfg.WebAuthnOrigins,

		Limits: limits,
	}, logger)
	if err != nil {
		return platform{}, err
	}
	az, err := authz.NewEvaluator(authz.DefaultPolicy())
	if err != nil {
		return platform{}, err
	}
	recorder := audit.NewRecorder(pool, logger)
	enforcer := authz.NewEnforcer(az, identity.PlatformPrincipal, logger).RecordDenials(recorder)
	orgs := tenancy.NewStore(pool, tenantCluster)
	prov, err := newProvisioner(ctx, cfg, creds, orgs, logger)
	if err != nil {
		return platform{}, err
	}
	// Organization routes take tenant connections from the router. Tenants
	// are served only once the sweep has brought their schema to the
	// version this binary ships.
	var router *tenancy.Router
	var tenants tenantConnector = noTenants{}
	if prov != nil {
		router, err = tenancy.NewRouter(orgs, tenancy.RouterOptions{
			Cluster:      tenancy.Cluster{Name: tenantCluster, URL: cfg.TenantClusterURL},
			Secrets:      creds.store,
			MinMigration: prov.Latest(),
		}, logger)
		if err != nil {
			return platform{}, err
		}
		tenants = router
	}
	closeAll := func() {
		if router != nil {
			router.Close()
		}
		closeLimits()
	}
	defer func() {
		if err != nil && router != nil {
			router.Close()
		}
	}()
	orgIDs, err := identity.NewOrgService(ctx, pool, tenants, identity.OrgOptions{
		IdleTimeout: cfg.OrgSessionIdleTimeout,
		MaxAge:      cfg.OrgSessionMaxAge,
		Hasher:      ids.Hasher(),
		Limits:      limits,
		MFAKey:      creds.mfaKey,
	}, logger)
	if err != nil {
		return platform{}, err
	}
	orgSvc := org.New(tenants, az, orgIDs, logger)
	invites := invitation.New(pool, tenants, invitation.DefaultTTL, logger)
	inviteOwner := enforcer.Require(authz.PlatformOrganizationsInviteOwner, nil)
	orgAuthn := func(h http.Handler) http.Handler { return orgIDs.RequireSession(orgIDs.RequireMFA(h)) }
	orgCreateLimit := limits.Middleware(orgCreateRule, ratelimit.ClientNetwork)
	createOrg := enforcer.Require(authz.PlatformOrganizationsCreate, nil)
	evictTenant := func(string) {}
	if router != nil {
		evictTenant = router.Forget
	}
	mount := func(r chi.Router) {
		r.Group(func(r chi.Router) {
			r.Use(limits.Middleware(apiRule, ratelimit.ClientNetwork))
			r.Group(func(r chi.Router) {
				r.Use(limits.Middleware(authRule, ratelimit.ClientNetwork))
				ids.Routes(r)
				orgIDs.Routes(r)
			})
			enforcer.Routes(r, ids.RequireMFA)
			orgSvc.Routes(r, orgAuthn)
			invitation.Routes(r, func(h http.Handler) http.Handler { return ids.RequireMFA(inviteOwner(h)) }, invites, platformActor, logger)
			audit.Routes(r, ids.RequireMFA, enforcer.Require(authz.PlatformAuditLogRead, nil), pool, logger)
			tenancy.Routes(r, tenancy.Middleware{
				Authn:   ids.RequireMFA,
				Read:    enforcer.Require(authz.PlatformOrganizationsRead, nil),
				Create:  func(h http.Handler) http.Handler { return orgCreateLimit(createOrg(h)) },
				Suspend: enforcer.Require(authz.PlatformOrganizationsSusp, nil),
				Evict:   evictTenant,
			}, orgs, prov, platformActor, logger)
		})
	}
	return platform{mount: mount, recorder: recorder, orgs: orgs, prov: prov, router: router, close: closeAll}, nil
}

// tenantConnector is what the organization modules need from the tenant
// router: connections for sign-in, for principals and for onboarding.
type tenantConnector interface {
	identity.TenantConnector
	invitation.Onboarder
}

// noTenants answers for a server without a tenant cluster: no organization
// database is reachable.
type noTenants struct{}

func (noTenants) AcquireForSignIn(context.Context, string) (*pgxpool.Conn, error) {
	return nil, tenancy.ErrTenantUnavailable
}

func (noTenants) Acquire(context.Context, authz.Principal) (*pgxpool.Conn, error) {
	return nil, tenancy.ErrTenantUnavailable
}

func (noTenants) AcquireForOnboarding(context.Context, string) (*pgxpool.Conn, error) {
	return nil, tenancy.ErrTenantUnavailable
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
	// Every tenantAnchorInterval, the audit chains of the next
	// tenantAnchorBatch active organizations are verified from their last
	// anchor and anchored in the control plane.
	tenantAnchorInterval = time.Minute
	tenantAnchorBatch    = 50
)

// Rate limits per client network (IPv4 address or IPv6 /64). Provisional
// thresholds: production values come from load tests (SECURITY.md, "Rate
// limiting"). Authentication and organization creation fail closed when the
// shared limiter is unavailable; the general API limit degrades to a
// per-instance bucket.
var (
	apiRule       = ratelimit.Rule{Name: "api", Burst: 120, Every: 250 * time.Millisecond, OnUnavailable: ratelimit.FailLocal}
	authRule      = ratelimit.Rule{Name: "auth", Burst: 20, Every: 3 * time.Second, OnUnavailable: ratelimit.FailClosed}
	orgCreateRule = ratelimit.Rule{Name: "org-create", Burst: 10, Every: 30 * time.Second, OnUnavailable: ratelimit.FailClosed}
)

// newLimiter returns the rate limiter: shared through Valkey when
// configured (its password from the secret store), otherwise in process
// (local and ci only; config refuses that elsewhere).
func newLimiter(ctx context.Context, cfg config.Config, creds credentials, logger *slog.Logger) (*ratelimit.Limiter, func(), error) {
	if cfg.ValkeyAddr == "" {
		logger.WarnContext(ctx, "rate limits are per instance: CORE_API_VALKEY_ADDR is not set")
		return ratelimit.New(nil, logger), func() {}, nil
	}
	var password func(context.Context) (string, error)
	if creds.store != nil {
		password = secrets.FieldSource(creds.store, SecretValkey, "password", logger)
		if _, err := password(ctx); err != nil {
			return nil, nil, fmt.Errorf("read valkey password from the secret store: %w", err)
		}
	}
	v, err := ratelimit.NewValkey(ctx, ratelimit.ValkeyOptions{Addr: cfg.ValkeyAddr, TLS: cfg.ValkeyTLS, Password: password}, logger)
	if err != nil {
		return nil, nil, err
	}
	return ratelimit.New(v, logger), v.Close, nil
}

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
