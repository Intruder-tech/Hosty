package tenancy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/migrate"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/secrets"
)

// Cluster is a PostgreSQL cluster that hosts tenant databases.
type Cluster struct {
	// Name is recorded per organization (tenant_databases.cluster).
	Name string
	// URL connects to the maintenance database as the provisioner role
	// (CREATEDB and CREATEROLE, not a superuser).
	URL string
	// Password, when set, supplies the provisioner's password for every
	// connection (the URL then carries none).
	Password func(context.Context) (string, error)
}

// Options configure a Provisioner.
type Options struct {
	Cluster    Cluster
	Secrets    secrets.Store
	Migrations fs.FS // tenant migration set
}

// Provisioner runs provisioning for organizations recorded in the Store.
type Provisioner struct {
	store   *Store
	cluster Cluster
	secrets secrets.Store
	fsys    fs.FS
	latest  int64 // newest version in fsys
	logger  *slog.Logger
	wake    chan struct{}
}

// Provisioning steps, recorded with a failure.
const (
	stepConnect     = "connect"
	stepOwnerRole   = "owner_role"
	stepCredentials = "credentials"
	stepAppRole     = "app_role"
	stepDatabase    = "database"
	stepSchema      = "schema"
	stepMigrations  = "migrations"
	stepVerify      = "verify"
)

const (
	// lockClass namespaces the per-organization advisory lock.
	lockClass int32 = 0x54454e // "TEN"
	// appConnLimit bounds connections of one tenant's runtime role.
	appConnLimit = 20
	runTimeout   = 5 * time.Minute
)

var hexPassword = regexp.MustCompile(`^[0-9a-f]{64}$`)

// NewProvisioner returns a Provisioner for organizations in store.
func NewProvisioner(store *Store, o Options, logger *slog.Logger) (*Provisioner, error) {
	if store == nil || o.Secrets == nil || o.Migrations == nil || o.Cluster.URL == "" || o.Cluster.Name != store.cluster {
		return nil, errors.New("tenancy: provisioner needs a store, a secret store, migrations and the store's cluster")
	}
	if _, err := pgx.ParseConfig(o.Cluster.URL); err != nil {
		return nil, errors.New("tenancy: invalid cluster url")
	}
	latest, err := migrate.Latest(o.Migrations)
	if err != nil {
		return nil, fmt.Errorf("tenancy: tenant migrations: %w", err)
	}
	return &Provisioner{store: store, cluster: o.Cluster, secrets: o.Secrets, fsys: o.Migrations, latest: latest,
		logger: logger, wake: make(chan struct{}, 1)}, nil
}

// Latest is the tenant schema version this provisioner migrates to.
func (p *Provisioner) Latest() int64 { return p.latest }

// Upgrade applies outstanding tenant migrations to an active organization's
// database, as the tenant's owner role, under the same per-organization
// lock as provisioning. It returns nil when the schema is (now) current,
// ErrInProgress if another run holds the organization, and
// ErrNotProvisionable if it is not active. A failure is recorded (status
// failed, the version reached, a sanitized message) and audited; the
// organization stays active, and routing refuses it until a later sweep
// upgrades it.
func (p *Provisioner) Upgrade(ctx context.Context, orgID string) error {
	if _, err := NamesFor(orgID); err != nil {
		return err
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	unlock, err := p.lock(ctx, orgID)
	if err != nil {
		return err
	}
	defer unlock()

	n, cluster, from, err := p.store.claimUpgrade(ctx, orgID, p.latest)
	if errors.Is(err, errUpToDate) {
		return nil
	}
	if err != nil {
		return err
	}
	r := &run{p: p, orgID: orgID, n: n, step: stepMigrations, version: from}
	if cluster != p.cluster.Name {
		err = fmt.Errorf("cluster %q is not configured", cluster)
	} else {
		err = r.upgrade(ctx)
	}
	rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer rcancel()
	if err == nil {
		if err := p.store.upgraded(rctx, orgID, from, r.version); err != nil {
			return fmt.Errorf("tenancy: record upgrade: %w", err)
		}
		p.logger.InfoContext(ctx, "tenant upgraded", "organization_id", orgID, "from_version", from, "to_version", r.version)
		return nil
	}
	if parent.Err() != nil {
		// Shutdown: record the version reached, as pending so the next
		// sweep retries at once.
		_ = p.store.setMigration(rctx, orgID, MigrationPending, r.version)
		p.logger.WarnContext(ctx, "tenant upgrade interrupted", "organization_id", orgID)
		return parent.Err()
	}
	msg := r.describe(err)
	if ferr := p.store.upgradeFailed(rctx, orgID, from, r.version, msg); ferr != nil {
		p.logger.ErrorContext(ctx, "recording tenant upgrade failure failed", "organization_id", orgID, "error", ferr.Error())
	}
	p.logger.WarnContext(ctx, "tenant upgrade failed", "organization_id", orgID, "error", msg)
	return fmt.Errorf("tenancy: upgrade failed: %s", msg)
}

// Provision provisions one organization, or completes an earlier attempt.
// It returns nil if the organization is (now) active, ErrInProgress if
// another run holds it, and otherwise the error, after recording status
// failed with the step and a sanitized message. If ctx is cancelled (for
// example at shutdown) the organization stays in provisioning and a later
// run resumes it.
func (p *Provisioner) Provision(ctx context.Context, orgID string) error {
	if _, err := NamesFor(orgID); err != nil {
		return err
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	unlock, err := p.lock(ctx, orgID)
	if err != nil {
		return err
	}
	defer unlock()

	n, cluster, err := p.store.claim(ctx, orgID)
	if errors.Is(err, errAlreadyActive) {
		return nil
	}
	if err != nil {
		return err
	}
	r := &run{p: p, orgID: orgID, n: n}
	if cluster != p.cluster.Name {
		r.step, err = stepConnect, fmt.Errorf("cluster %q is not configured", cluster)
	} else {
		err = r.do(ctx)
	}
	if err == nil {
		if err := p.store.succeed(ctx, orgID, r.version); err != nil {
			return fmt.Errorf("tenancy: record success: %w", err)
		}
		p.logger.InfoContext(ctx, "tenant provisioned", "organization_id", orgID, "migration_version", r.version)
		return nil
	}
	if parent.Err() != nil {
		p.logger.WarnContext(ctx, "tenant provisioning interrupted", "organization_id", orgID, "step", r.step)
		return parent.Err()
	}
	msg := r.describe(err)
	fctx, fcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer fcancel()
	if ferr := p.store.fail(fctx, orgID, r.step, msg, r.step == stepMigrations); ferr != nil {
		p.logger.ErrorContext(ctx, "recording tenant provisioning failure failed", "organization_id", orgID, "error", ferr.Error())
	}
	p.logger.WarnContext(ctx, "tenant provisioning failed", "organization_id", orgID, "step", r.step, "error", msg)
	return fmt.Errorf("tenancy: provisioning failed at %s: %s", r.step, msg)
}

// lock takes the organization's session advisory lock on a dedicated
// control-plane connection. The returned func releases it; if releasing
// fails, the connection is closed, which releases it too.
func (p *Provisioner) lock(ctx context.Context, orgID string) (func(), error) {
	conn, err := p.store.db.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	var ok bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1, hashtext($2))`, lockClass, orgID).Scan(&ok); err != nil {
		conn.Release()
		return nil, err
	}
	if !ok {
		conn.Release()
		return nil, ErrInProgress
	}
	return func() {
		uctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var released bool
		if err := conn.QueryRow(uctx, `SELECT pg_advisory_unlock($1, hashtext($2))`, lockClass, orgID).Scan(&released); err != nil || !released {
			_ = conn.Hijack().Close(uctx)
			return
		}
		conn.Release()
	}, nil
}

// Wake asks the worker to look for pending organizations now.
func (p *Provisioner) Wake() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Run provisions pending organizations until ctx ends: at start, on Wake,
// and every interval (which also resumes runs interrupted by a restart).
func (p *Provisioner) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		p.drain(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-p.wake:
		}
	}
}

// drain provisions pending organizations, then upgrades active ones whose
// tenant schema is behind (the migration sweep).
func (p *Provisioner) drain(ctx context.Context) {
	ids, err := p.store.Pending(ctx, 20)
	if err != nil {
		if ctx.Err() == nil {
			p.logger.ErrorContext(ctx, "listing pending organizations failed", "error", err.Error())
		}
		return
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		_ = p.Provision(ctx, id) // outcome is recorded and logged
	}
	ids, err = p.store.Outdated(ctx, p.latest, 20)
	if err != nil {
		if ctx.Err() == nil {
			p.logger.ErrorContext(ctx, "listing outdated organizations failed", "error", err.Error())
		}
		return
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		_ = p.Upgrade(ctx, id) // outcome is recorded and logged
	}
}

// run is one provisioning attempt.
type run struct {
	p       *Provisioner
	orgID   string
	n       Names
	step    string
	version int64
	redact  []string // values that must never appear in recorded errors
}

func (r *run) do(ctx context.Context) error {
	p, n := r.p, r.n
	r.step = stepConnect
	admin, err := p.connect(ctx, "", "", "")
	if err != nil {
		return err
	}
	defer admin.Close(context.WithoutCancel(ctx))

	r.step = stepOwnerRole
	if err := ensureRole(ctx, admin, n.Owner, "NOLOGIN"); err != nil {
		return err
	}
	// SET (not INHERIT) lets the provisioner act as the owner explicitly,
	// which CREATE DATABASE ... OWNER requires.
	if _, err := admin.Exec(ctx, "GRANT "+ident(n.Owner)+" TO CURRENT_USER WITH INHERIT FALSE, SET TRUE"); err != nil {
		return err
	}
	if err := checkRole(ctx, admin, n.Owner, false); err != nil {
		return err
	}

	r.step = stepCredentials
	pw, err := r.credentials(ctx)
	if err != nil {
		return err
	}
	r.redact = append(r.redact, pw)

	r.step = stepAppRole
	verifier, err := scramVerifier(pw)
	if err != nil {
		return err
	}
	if !verifierPattern.MatchString(verifier) {
		return errors.New("unexpected password verifier format")
	}
	r.redact = append(r.redact, verifier)
	attrs := fmt.Sprintf(" WITH LOGIN NOINHERIT CONNECTION LIMIT %d PASSWORD '%s'", appConnLimit, verifier)
	exists, err := roleExists(ctx, admin, n.App)
	if err != nil {
		return err
	}
	if exists {
		_, err = admin.Exec(ctx, "ALTER ROLE "+ident(n.App)+attrs)
	} else {
		_, err = admin.Exec(ctx, "CREATE ROLE "+ident(n.App)+attrs)
	}
	if err != nil {
		return err
	}
	if err := checkRole(ctx, admin, n.App, true); err != nil {
		return err
	}

	r.step = stepDatabase
	if err := ensureDatabase(ctx, admin, n); err != nil {
		return err
	}

	r.step = stepSchema
	tenant, err := p.connect(ctx, n.Database, n.Owner, "")
	if err != nil {
		return err
	}
	defer tenant.Close(context.WithoutCancel(ctx))
	for _, q := range []string{
		"REVOKE ALL ON SCHEMA public FROM PUBLIC",
		"GRANT USAGE ON SCHEMA public TO " + ident(n.App),
	} {
		if _, err := tenant.Exec(ctx, q); err != nil {
			return err
		}
	}

	r.step = stepMigrations
	if err := p.store.setMigration(ctx, r.orgID, MigrationRunning, -1); err != nil {
		return err
	}
	cc, err := p.connConfig(ctx, n.Database, n.Owner, "")
	if err != nil {
		return err
	}
	db := stdlib.OpenDB(*cc)
	defer db.Close()
	res, err := migrate.Up(ctx, db, p.fsys, p.logger.With("organization_id", r.orgID))
	if err != nil {
		return err
	}
	r.version = res.Version

	r.step = stepVerify
	var got string
	if err := tenant.QueryRow(ctx, "SELECT organization_id::text FROM tenant_identity").Scan(&got); err != nil {
		return err
	}
	if got != r.orgID {
		return fmt.Errorf("tenant database identifies as organization %s", got)
	}
	// The runtime role can sign in with the stored password.
	app, err := p.connect(ctx, n.Database, "", n.App+"\x00"+pw)
	if err != nil {
		return err
	}
	defer app.Close(context.WithoutCancel(ctx))
	if err := app.QueryRow(ctx, "SELECT organization_id::text FROM tenant_identity").Scan(&got); err != nil || got != r.orgID {
		return errors.Join(errors.New("runtime role cannot read its tenant identity"), err)
	}
	return nil
}

// upgrade migrates the tenant database as its owner and checks that it
// still identifies as the organization. r.version tracks the version
// reached, also on failure.
func (r *run) upgrade(ctx context.Context) error {
	p, n := r.p, r.n
	cc, err := p.connConfig(ctx, n.Database, n.Owner, "")
	if err != nil {
		return err
	}
	db := stdlib.OpenDB(*cc)
	defer db.Close()
	res, err := migrate.Up(ctx, db, p.fsys, p.logger.With("organization_id", r.orgID))
	if res.Version > 0 {
		r.version = res.Version
	}
	if err != nil {
		return err
	}
	var got string
	if err := db.QueryRowContext(ctx, "SELECT organization_id::text FROM tenant_identity").Scan(&got); err != nil {
		return err
	}
	if got != r.orgID {
		return fmt.Errorf("tenant database identifies as organization %s", got)
	}
	return nil
}

// credentials returns the runtime role's password, generating and storing it
// on the first run (check-and-set, so concurrent writers cannot overwrite
// each other).
func (r *run) credentials(ctx context.Context) (string, error) {
	p, n := r.p, r.n
	for range 2 {
		s, err := p.secrets.Read(ctx, n.SecretPath)
		if err == nil {
			if s.Data["username"] != n.App || s.Data["database"] != n.Database || !hexPassword.MatchString(s.Data["password"]) {
				return "", errors.New("stored tenant credentials do not match this organization")
			}
			return s.Data["password"], nil
		}
		if !errors.Is(err, secrets.ErrNotFound) {
			return "", err
		}
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		pw := hex.EncodeToString(b)
		_, err = p.secrets.Write(ctx, n.SecretPath, map[string]string{
			"username": n.App, "password": pw, "database": n.Database, "cluster": p.cluster.Name,
		}, 0)
		if err == nil {
			return pw, nil
		}
		if !errors.Is(err, secrets.ErrConflict) {
			return "", err
		}
	}
	return "", errors.New("tenant credentials changed concurrently")
}

// describe renders err for the control plane: the PostgreSQL message and
// SQLSTATE where there is one, at most 500 bytes, with known secret values
// removed.
func (r *run) describe(err error) string {
	msg := err.Error()
	if pe, ok := errors.AsType[*pgconn.PgError](err); ok {
		msg = pe.Message + " (SQLSTATE " + pe.Code + ")"
	}
	for _, s := range r.redact {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "[redacted]")
		}
	}
	msg = r.step + ": " + msg
	if len(msg) > 500 {
		msg = msg[:500]
		for !utf8.ValidString(msg) {
			msg = msg[:len(msg)-1]
		}
	}
	return msg
}

// connConfig builds a cluster connection: database "" keeps the URL's
// (maintenance) database, role sets the startup role (SET ROLE), and login
// "user\x00password" replaces the credentials.
func (p *Provisioner) connConfig(ctx context.Context, database, role, login string) (*pgx.ConnConfig, error) {
	cc, err := pgx.ParseConfig(p.cluster.URL)
	if err != nil {
		return nil, errors.New("invalid cluster url")
	}
	if database != "" {
		cc.Database = database
	}
	if user, pw, ok := strings.Cut(login, "\x00"); ok {
		cc.User, cc.Password = user, pw
	} else if p.cluster.Password != nil {
		if cc.Password, err = p.cluster.Password(ctx); err != nil {
			return nil, fmt.Errorf("provisioner password: %w", err)
		}
	}
	cc.RuntimeParams["application_name"] = "core-api-provisioner"
	cc.RuntimeParams["statement_timeout"] = "60000"
	if role != "" {
		cc.RuntimeParams["role"] = role
	}
	if cc.ConnectTimeout == 0 || cc.ConnectTimeout > 10*time.Second {
		cc.ConnectTimeout = 10 * time.Second
	}
	return cc, nil
}

func (p *Provisioner) connect(ctx context.Context, database, role, login string) (*pgx.Conn, error) {
	cc, err := p.connConfig(ctx, database, role, login)
	if err != nil {
		return nil, err
	}
	return pgx.ConnectConfig(ctx, cc)
}

func ident(name string) string { return pgx.Identifier{name}.Sanitize() }

func roleExists(ctx context.Context, c *pgx.Conn, name string) (bool, error) {
	var ok bool
	err := c.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, name).Scan(&ok)
	return ok, err
}

func ensureRole(ctx context.Context, c *pgx.Conn, name, attrs string) error {
	ok, err := roleExists(ctx, c, name)
	if err != nil || ok {
		return err
	}
	_, err = c.Exec(ctx, "CREATE ROLE "+ident(name)+" "+attrs)
	if pe, isPg := errors.AsType[*pgconn.PgError](err); isPg && pe.Code == "42710" { // created concurrently
		return nil
	}
	return err
}

// checkRole refuses a role with any special attribute or role membership,
// and checks it can log in exactly when it should.
func checkRole(ctx context.Context, c *pgx.Conn, name string, login bool) error {
	var special, canLogin bool
	var memberships int
	err := c.QueryRow(ctx, `SELECT r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls,
		r.rolcanlogin, (SELECT count(*) FROM pg_auth_members m WHERE m.member = r.oid)
		FROM pg_roles r WHERE r.rolname = $1`, name).Scan(&special, &canLogin, &memberships)
	if err != nil {
		return err
	}
	if special || canLogin != login || memberships != 0 {
		return fmt.Errorf("role %s has unexpected attributes or memberships", name)
	}
	return nil
}

func ensureDatabase(ctx context.Context, c *pgx.Conn, n Names) error {
	owner := func() (string, error) {
		var o string
		err := c.QueryRow(ctx, `SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = $1`, n.Database).Scan(&o)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", nil
		}
		return o, err
	}
	o, err := owner()
	if err != nil {
		return err
	}
	if o == "" {
		_, err = c.Exec(ctx, "CREATE DATABASE "+ident(n.Database)+" OWNER "+ident(n.Owner)+" TEMPLATE template0")
		if pe, isPg := errors.AsType[*pgconn.PgError](err); isPg && pe.Code == "42P04" { // created concurrently
			err = nil
		}
		if err != nil {
			return err
		}
		if o, err = owner(); err != nil {
			return err
		}
	}
	if o != n.Owner {
		return fmt.Errorf("database %s is owned by %s", n.Database, o)
	}
	// Database privileges belong to the owner: grant as the owner. Only the
	// runtime role and the provisioner may connect.
	for _, q := range []string{
		"SET ROLE " + ident(n.Owner),
		"REVOKE ALL ON DATABASE " + ident(n.Database) + " FROM PUBLIC",
		"GRANT CONNECT ON DATABASE " + ident(n.Database) + " TO " + ident(n.App),
		"GRANT CONNECT ON DATABASE " + ident(n.Database) + " TO SESSION_USER",
		"RESET ROLE",
	} {
		if _, err := c.Exec(ctx, q); err != nil {
			return err
		}
	}
	return nil
}
