package tenancy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/authz"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/secrets"
)

var (
	// ErrNotTenantPrincipal: the principal is not an organization member
	// with a valid organization id (for example a platform admin).
	ErrNotTenantPrincipal = errors.New("tenancy: principal has no organization")
	// ErrTenantUnavailable: the organization does not exist or is not
	// active (provisioning, failed, suspended, ...).
	ErrTenantUnavailable = errors.New("tenancy: organization database unavailable")
	// ErrIdentityMismatch: a connection reached a database that does not
	// identify as the organization (for example a misplaced restore).
	ErrIdentityMismatch = errors.New("tenancy: tenant database identity mismatch")
)

// RouterOptions configure a Router. Zero values take the defaults.
type RouterOptions struct {
	// Cluster supplies host, port and TLS settings; its user and password
	// are not used: connections use the tenant's runtime role.
	Cluster Cluster
	Secrets secrets.Reader
	// MaxConnsPerTenant bounds each tenant's pool (default 5, at most the
	// role's connection limit).
	MaxConnsPerTenant int32
	// MaxPools bounds open pools; the least recently used is closed beyond
	// it (default 100).
	MaxPools int
	// IdleTimeout closes a pool unused for that long (default 10m).
	IdleTimeout time.Duration
	// StatusTTL is how long an organization's active status is trusted
	// before it is checked again (default 15s; negative: every time). A
	// suspension takes effect within it.
	StatusTTL time.Duration
	// StatementTimeout for tenant sessions (default 5s).
	StatementTimeout time.Duration
	// MinMigration is the tenant schema version this server needs: a
	// tenant whose recorded version is older is unavailable until the
	// migration sweep upgrades it (0: no requirement).
	MinMigration int64
}

// Router hands out connections to tenant databases. The tenant comes from
// the authenticated principal only; each tenant has its own bounded pool
// signed in as its runtime role, and every new connection must identify as
// the organization.
type Router struct {
	store  *Store
	opts   RouterOptions
	logger *slog.Logger
	now    func() time.Time
	// afterLookup, when set (tests only), runs between pool lookup and
	// connection acquisition.
	afterLookup func(orgID string)

	mu    sync.Mutex
	pools map[string]*tenantPool
	// tamperSeen holds the last broken-chain finding per organization, so
	// each is logged and recorded once.
	tamperSeen map[string]string
	// anchorMax bounds the entries AnchorAudit verifies per call.
	anchorMax int64
}

type tenantPool struct {
	ready    chan struct{} // closed once pool or err is set
	pool     *pgxpool.Pool
	err      error
	lastUsed time.Time
	checked  time.Time
}

// NewRouter returns a Router for organizations in store.
func NewRouter(store *Store, o RouterOptions, logger *slog.Logger) (*Router, error) {
	if store == nil || o.Secrets == nil || o.Cluster.URL == "" || o.Cluster.Name != store.cluster {
		return nil, errors.New("tenancy: router needs a store, a secret store and the store's cluster")
	}
	if _, err := pgxpool.ParseConfig(o.Cluster.URL); err != nil {
		return nil, errors.New("tenancy: invalid cluster url")
	}
	if o.MaxConnsPerTenant <= 0 {
		o.MaxConnsPerTenant = 5
	}
	if o.MaxConnsPerTenant > appConnLimit {
		return nil, fmt.Errorf("tenancy: MaxConnsPerTenant above the role's connection limit (%d)", appConnLimit)
	}
	if o.MaxPools <= 0 {
		o.MaxPools = 100
	}
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = 10 * time.Minute
	}
	switch {
	case o.StatusTTL < 0:
		o.StatusTTL = 0
	case o.StatusTTL == 0:
		o.StatusTTL = 15 * time.Second
	}
	if o.StatementTimeout <= 0 {
		o.StatementTimeout = 5 * time.Second
	}
	if o.MinMigration < 0 {
		return nil, errors.New("tenancy: MinMigration must not be negative")
	}
	return &Router{store: store, opts: o, logger: logger, now: time.Now, pools: map[string]*tenantPool{}, tamperSeen: map[string]string{}, anchorMax: anchorMaxEntries}, nil
}

// TenantOf returns the organization id of an organization-realm principal.
func TenantOf(p authz.Principal) (string, error) {
	if p.Realm != authz.RealmOrg || p.ID == "" || !uuidPattern.MatchString(p.OrgID) {
		return "", ErrNotTenantPrincipal
	}
	return p.OrgID, nil
}

// Acquire returns a connection to the principal's organization database.
// Release it when done.
func (r *Router) Acquire(ctx context.Context, p authz.Principal) (*pgxpool.Conn, error) {
	orgID, err := TenantOf(p)
	if err != nil {
		return nil, err
	}
	return r.acquire(ctx, orgID)
}

// AcquireForSignIn returns a connection to organization orgID's database
// for sign-in, before any principal exists. The caller names the
// organization (from the client); the connection may be used only to check
// credentials stored in that database, which, when they match, establish
// the principal. It must not be used to read or change anything else.
func (r *Router) AcquireForSignIn(ctx context.Context, orgID string) (*pgxpool.Conn, error) {
	if !uuidPattern.MatchString(orgID) {
		return nil, ErrTenantUnavailable
	}
	return r.acquire(ctx, orgID)
}

// AcquireForOnboarding returns a connection to organization orgID's
// database for platform onboarding (the first owner's invitation, unit
// 2.4), which the caller has authorized for that organization. It may be
// used only to check whether the organization has an owner and to issue
// or revoke invitations: platform admins have no standing access to tenant
// data.
func (r *Router) AcquireForOnboarding(ctx context.Context, orgID string) (*pgxpool.Conn, error) {
	if !uuidPattern.MatchString(orgID) {
		return nil, ErrTenantUnavailable
	}
	return r.acquire(ctx, orgID)
}

func (r *Router) acquire(ctx context.Context, orgID string) (*pgxpool.Conn, error) {
	for attempt := 0; ; attempt++ {
		tp, err := r.pool(ctx, orgID)
		if err != nil {
			return nil, err
		}
		if r.afterLookup != nil {
			r.afterLookup(orgID)
		}
		c, err := tp.pool.Acquire(ctx)
		if err == nil {
			return c, nil
		}
		// The pool may have been evicted between lookup and acquire.
		if attempt == 0 && !r.current(orgID, tp) && ctx.Err() == nil {
			continue
		}
		return nil, err
	}
}

func (r *Router) current(orgID string, tp *tenantPool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pools[orgID] == tp
}

// pool returns the organization's pool, opening it on first use (one opener
// per organization; others wait) and re-checking the status after StatusTTL.
func (r *Router) pool(ctx context.Context, orgID string) (*tenantPool, error) {
	for {
		r.mu.Lock()
		tp, ok := r.pools[orgID]
		if !ok {
			tp = &tenantPool{ready: make(chan struct{})}
			r.pools[orgID] = tp
			r.evictLRULocked()
			r.mu.Unlock()

			pool, err := r.open(ctx, orgID)
			r.mu.Lock()
			tp.pool, tp.err = pool, err
			if err != nil {
				delete(r.pools, orgID)
			} else {
				tp.checked, tp.lastUsed = r.now(), r.now()
			}
			close(tp.ready)
			r.mu.Unlock()
			if err != nil {
				return nil, err
			}
			return tp, nil
		}
		r.mu.Unlock()

		select {
		case <-tp.ready:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if tp.err != nil {
			// The opener's own deadline or cancellation is not ours: its
			// entry is gone, so open the pool ourselves.
			if (errors.Is(tp.err, context.Canceled) || errors.Is(tp.err, context.DeadlineExceeded)) && ctx.Err() == nil {
				continue
			}
			return nil, tp.err
		}
		r.mu.Lock()
		if r.pools[orgID] != tp {
			r.mu.Unlock()
			continue
		}
		stale := r.now().Sub(tp.checked) >= r.opts.StatusTTL
		r.mu.Unlock()
		if stale {
			if _, err := r.active(ctx, orgID); err != nil {
				if errors.Is(err, ErrTenantUnavailable) {
					r.drop(orgID, tp)
				}
				return nil, err
			}
		}
		r.mu.Lock()
		if stale {
			tp.checked = r.now()
		}
		tp.lastUsed = r.now()
		r.mu.Unlock()
		return tp, nil
	}
}

// active returns the organization's names if it exists, is active and is
// placed on this router's cluster.
func (r *Router) active(ctx context.Context, orgID string) (Names, error) {
	var status, cluster string
	var version int64
	var n Names
	err := r.store.db.QueryRow(ctx, `SELECT o.status, d.cluster, d.database_name, d.owner_role, d.app_role, d.secret_path, d.migration_version
		FROM organizations o JOIN tenant_databases d ON d.organization_id = o.id WHERE o.id = $1`, orgID).
		Scan(&status, &cluster, &n.Database, &n.Owner, &n.App, &n.SecretPath, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return Names{}, ErrTenantUnavailable
	}
	if err != nil {
		return Names{}, err
	}
	if status != StatusActive || version < r.opts.MinMigration {
		return Names{}, ErrTenantUnavailable
	}
	if want, err := NamesFor(orgID); err != nil || want != n {
		return Names{}, fmt.Errorf("tenancy: recorded names do not match organization %s", orgID)
	}
	if cluster != r.opts.Cluster.Name {
		return Names{}, fmt.Errorf("tenancy: organization %s is on cluster %q, not %q", orgID, cluster, r.opts.Cluster.Name)
	}
	return n, nil
}

// open creates the organization's pool.
func (r *Router) open(ctx context.Context, orgID string) (*pgxpool.Pool, error) {
	n, err := r.active(ctx, orgID)
	if err != nil {
		return nil, err
	}
	pc, err := r.poolConfig(orgID, n)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, err
	}
	// Fail now, not at the first query, if the tenant cannot be reached.
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

// poolConfig returns the connection settings of the organization's runtime
// role. The role and database come from the names derived from the
// organization id, never from the stored secret, so a wrong secret can only
// fail to sign in. AfterConnect refuses a database that does not identify
// as the organization.
func (r *Router) poolConfig(orgID string, n Names) (*pgxpool.Config, error) {
	pc, err := pgxpool.ParseConfig(r.opts.Cluster.URL)
	if err != nil {
		return nil, errors.New("tenancy: invalid cluster url")
	}
	cc := pc.ConnConfig
	cc.User, cc.Database, cc.Password = n.App, n.Database, ""
	cc.RuntimeParams["application_name"] = "core-api-tenant"
	cc.RuntimeParams["statement_timeout"] = strconv.FormatInt(r.opts.StatementTimeout.Milliseconds(), 10)
	cc.RuntimeParams["idle_in_transaction_session_timeout"] = "60000"
	delete(cc.RuntimeParams, "role")
	if cc.ConnectTimeout == 0 || cc.ConnectTimeout > 5*time.Second {
		cc.ConnectTimeout = 5 * time.Second
	}
	pc.MaxConns, pc.MinConns = r.opts.MaxConnsPerTenant, 0
	pc.MaxConnLifetime, pc.MaxConnIdleTime, pc.HealthCheckPeriod = 30*time.Minute, 5*time.Minute, time.Minute

	password := secrets.FieldSource(r.opts.Secrets, n.SecretPath, "password", r.logger)
	pc.BeforeConnect = func(ctx context.Context, cc *pgx.ConnConfig) error {
		pw, err := password(ctx)
		if err != nil {
			return fmt.Errorf("tenancy: tenant password: %w", err)
		}
		cc.Password = pw
		return nil
	}
	pc.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		var id, db, user string
		if err := c.QueryRow(ctx, `SELECT organization_id::text, current_database(), current_user FROM tenant_identity`).
			Scan(&id, &db, &user); err != nil {
			return fmt.Errorf("tenancy: tenant identity: %w", err)
		}
		if id != orgID || db != n.Database || user != n.App {
			r.logger.ErrorContext(ctx, "tenant database identity mismatch", "organization_id", orgID, "database", db)
			return ErrIdentityMismatch
		}
		return nil
	}
	return pc, nil
}

// evictLRULocked closes the least recently used pools beyond MaxPools,
// never one still opening (including the caller's new entry).
func (r *Router) evictLRULocked() {
	if len(r.pools) <= r.opts.MaxPools {
		return
	}
	type cand struct {
		id string
		tp *tenantPool
	}
	var cs []cand
	for id, tp := range r.pools {
		if tp.pool == nil {
			continue
		}
		cs = append(cs, cand{id, tp})
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].tp.lastUsed.Before(cs[j].tp.lastUsed) })
	for _, c := range cs {
		if len(r.pools) <= r.opts.MaxPools {
			return
		}
		delete(r.pools, c.id)
		go c.tp.pool.Close() // waits for acquired connections
	}
}

func (r *Router) drop(orgID string, tp *tenantPool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pools[orgID] == tp {
		delete(r.pools, orgID)
		go tp.pool.Close()
	}
}

// EvictIdle closes pools unused for IdleTimeout.
func (r *Router) EvictIdle() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, tp := range r.pools {
		if tp.pool != nil && r.now().Sub(tp.lastUsed) >= r.opts.IdleTimeout {
			delete(r.pools, id)
			go tp.pool.Close()
		}
	}
}

// Run evicts idle pools every interval until ctx ends, then closes all.
func (r *Router) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			r.Close()
			return
		case <-t.C:
			r.EvictIdle()
		}
	}
}

// Close closes every pool (waiting for acquired connections).
func (r *Router) Close() {
	r.mu.Lock()
	pools := make([]*pgxpool.Pool, 0, len(r.pools))
	for id, tp := range r.pools {
		if tp.pool != nil {
			pools = append(pools, tp.pool)
		}
		delete(r.pools, id)
	}
	r.mu.Unlock()
	for _, p := range pools {
		p.Close()
	}
}

// poolCount returns the number of open (or opening) pools.
func (r *Router) poolCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pools)
}
