package tenancy

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
)

// Organization is an organization with the state of its tenant database.
type Organization struct {
	ID          string    `json:"id"`
	Slug        string    `json:"slug"`
	DisplayName string    `json:"display_name"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`

	Provisioning Provisioning `json:"provisioning"`
}

// Provisioning is the tenant-database part of an organization.
type Provisioning struct {
	Cluster          string     `json:"cluster"`
	MigrationVersion int64      `json:"migration_version"`
	MigrationStatus  string     `json:"migration_status"`
	Attempts         int        `json:"attempts"`
	LastError        string     `json:"last_error,omitempty"`
	ProvisionedAt    *time.Time `json:"provisioned_at,omitempty"`
}

// Actor identifies who asked for a change, for the audit log.
type Actor struct {
	Type      string // audit.Actor*
	ID        string
	IP        string
	SessionID string
}

func (a Actor) entry(action, outcome, orgID string, details map[string]string) audit.Entry {
	if details == nil {
		details = map[string]string{}
	}
	if a.SessionID != "" {
		details["session_id"] = a.SessionID
	}
	return audit.Entry{
		ActorType: a.Type, ActorID: a.ID, IP: a.IP,
		Action: action, Outcome: outcome,
		TargetType: "organization", TargetID: orgID, Details: details,
	}
}

// systemActor is the actor of provisioning runs.
var systemActor = Actor{Type: audit.ActorSystem, ID: "tenant-provisioner"}

const orgColumns = `o.id::text, o.slug, o.display_name, o.status, o.created_at, o.updated_at,
	d.cluster, d.migration_version, d.migration_status, d.attempts, coalesce(d.last_error, ''), d.provisioned_at`

func scanOrg(row pgx.Row) (Organization, error) {
	var o Organization
	err := row.Scan(&o.ID, &o.Slug, &o.DisplayName, &o.Status, &o.CreatedAt, &o.UpdatedAt,
		&o.Provisioning.Cluster, &o.Provisioning.MigrationVersion, &o.Provisioning.MigrationStatus,
		&o.Provisioning.Attempts, &o.Provisioning.LastError, &o.Provisioning.ProvisionedAt)
	return o, err
}

// Store reads and changes organizations in the control plane.
type Store struct {
	db      *pgxpool.Pool
	cluster string
}

// NewStore returns a Store; cluster names the tenant cluster that new
// organizations are placed on.
func NewStore(db *pgxpool.Pool, cluster string) *Store { return &Store{db: db, cluster: cluster} }

// Create records a new organization in status provisioning, with its tenant
// database row and an audit entry, in one transaction.
func (s *Store) Create(ctx context.Context, slug, displayName string, actor Actor) (Organization, error) {
	name, ok := CleanDisplayName(displayName)
	if !ValidSlug(slug) || !ok {
		return Organization{}, ErrInvalid
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Organization{}, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var id string
	err = tx.QueryRow(ctx, `INSERT INTO organizations (slug, display_name, status) VALUES ($1, $2, 'provisioning')
		RETURNING id::text`, slug, name).Scan(&id)
	if pe, ok := errors.AsType[*pgconn.PgError](err); ok && pe.Code == "23505" {
		return Organization{}, ErrSlugTaken
	}
	if err != nil {
		return Organization{}, err
	}
	n, err := NamesFor(id)
	if err != nil {
		return Organization{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO tenant_databases
		(organization_id, cluster, database_name, owner_role, app_role, secret_path)
		VALUES ($1, $2, $3, $4, $5, $6)`, id, s.cluster, n.Database, n.Owner, n.App, n.SecretPath); err != nil {
		return Organization{}, err
	}
	if _, err := audit.Append(ctx, tx, actor.entry("tenancy.organization.created", audit.Success, id,
		map[string]string{"slug": slug, "cluster": s.cluster})); err != nil {
		return Organization{}, err
	}
	o, err := scanOrg(tx.QueryRow(ctx, `SELECT `+orgColumns+` FROM organizations o
		JOIN tenant_databases d ON d.organization_id = o.id WHERE o.id = $1`, id))
	if err != nil {
		return Organization{}, err
	}
	return o, tx.Commit(ctx)
}

// Get returns one organization.
func (s *Store) Get(ctx context.Context, id string) (Organization, error) {
	if !uuidPattern.MatchString(id) {
		return Organization{}, ErrNotFound
	}
	o, err := scanOrg(s.db.QueryRow(ctx, `SELECT `+orgColumns+` FROM organizations o
		JOIN tenant_databases d ON d.organization_id = o.id WHERE o.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Organization{}, ErrNotFound
	}
	return o, err
}

// List returns up to limit organizations with id > after (UUIDv7, so in
// creation order). after may be empty.
func (s *Store) List(ctx context.Context, after string, limit int) ([]Organization, error) {
	if after == "" {
		after = "00000000-0000-0000-0000-000000000000"
	}
	rows, err := s.db.Query(ctx, `SELECT `+orgColumns+` FROM organizations o
		JOIN tenant_databases d ON d.organization_id = o.id
		WHERE o.id > $1 ORDER BY o.id LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Organization{}
	for rows.Next() {
		o, err := scanOrg(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// Retry moves a failed organization back to provisioning so the worker picks
// it up. An organization already provisioning or active is left unchanged
// (idempotent); other states give ErrNotProvisionable.
func (s *Store) Retry(ctx context.Context, id string, actor Actor) (Organization, error) {
	if !uuidPattern.MatchString(id) {
		return Organization{}, ErrNotFound
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Organization{}, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var status string
	err = tx.QueryRow(ctx, `SELECT status FROM organizations WHERE id = $1 FOR UPDATE`, id).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return Organization{}, ErrNotFound
	}
	if err != nil {
		return Organization{}, err
	}
	switch status {
	case StatusProvisioning, StatusActive:
	case StatusFailed:
		if _, err := tx.Exec(ctx, `UPDATE organizations SET status = 'provisioning', updated_at = now() WHERE id = $1`, id); err != nil {
			return Organization{}, err
		}
		if _, err := audit.Append(ctx, tx, actor.entry("tenancy.provisioning.retried", audit.Success, id, nil)); err != nil {
			return Organization{}, err
		}
	default:
		return Organization{}, ErrNotProvisionable
	}
	if err := tx.Commit(ctx); err != nil {
		return Organization{}, err
	}
	return s.Get(ctx, id)
}

// Pending returns ids of organizations waiting for provisioning, oldest
// first.
func (s *Store) Pending(ctx context.Context, limit int) ([]string, error) {
	rows, err := s.db.Query(ctx, `SELECT id::text FROM organizations WHERE status = 'provisioning' ORDER BY id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// upgradeRetryDelay is how long a failed tenant upgrade waits before the
// sweep tries it again, so a broken migration is not retried (and audited)
// on every pass.
const upgradeRetryDelay = 10 * time.Minute

// Outdated lists active organizations on this store's cluster whose tenant
// schema is older than latest, skipping upgrades that failed within
// upgradeRetryDelay.
func (s *Store) Outdated(ctx context.Context, latest int64, limit int) ([]string, error) {
	rows, err := s.db.Query(ctx, `SELECT o.id::text FROM organizations o
		JOIN tenant_databases d ON d.organization_id = o.id
		WHERE o.status = 'active' AND d.cluster = $1 AND d.migration_version < $2
		  AND NOT (d.migration_status = 'failed' AND d.updated_at > now() - make_interval(secs => $3))
		ORDER BY o.id LIMIT $4`, s.cluster, latest, upgradeRetryDelay.Seconds(), limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// errUpToDate: claimUpgrade found the schema already at the target version.
var errUpToDate = errors.New("tenancy: schema up to date")

// claimUpgrade starts an upgrade to version latest: the organization must be
// active and behind. It returns the recorded names, cluster and schema
// version, and marks the migration running.
func (s *Store) claimUpgrade(ctx context.Context, id string, latest int64) (Names, string, int64, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Names{}, "", 0, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var status, cluster string
	var version int64
	var n Names
	err = tx.QueryRow(ctx, `SELECT o.status, d.cluster, d.database_name, d.owner_role, d.app_role, d.secret_path, d.migration_version
		FROM organizations o JOIN tenant_databases d ON d.organization_id = o.id
		WHERE o.id = $1 FOR UPDATE OF d`, id).Scan(&status, &cluster, &n.Database, &n.Owner, &n.App, &n.SecretPath, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return Names{}, "", 0, ErrNotFound
	}
	if err != nil {
		return Names{}, "", 0, err
	}
	if want, err := NamesFor(id); err != nil || want != n {
		return Names{}, "", 0, fmt.Errorf("tenancy: recorded names do not match organization %s", id)
	}
	if status != StatusActive {
		return Names{}, "", 0, ErrNotProvisionable
	}
	if version >= latest {
		return Names{}, "", 0, errUpToDate
	}
	if _, err := tx.Exec(ctx, `UPDATE tenant_databases SET migration_status = 'running', updated_at = now()
		WHERE organization_id = $1`, id); err != nil {
		return Names{}, "", 0, err
	}
	return n, cluster, version, tx.Commit(ctx)
}

// upgraded records a successful upgrade and its audit entry.
func (s *Store) upgraded(ctx context.Context, id string, from, to int64) error {
	return s.recordUpgrade(ctx, id, MigrationSucceeded, to, "", audit.Success,
		map[string]string{"from_version": fmt.Sprint(from), "to_version": fmt.Sprint(to)})
}

// upgradeFailed records a failed upgrade: the version the schema reached
// and a sanitized message. The organization stays active; routing refuses
// it while its schema is older than the server requires.
func (s *Store) upgradeFailed(ctx context.Context, id string, from, reached int64, msg string) error {
	return s.recordUpgrade(ctx, id, MigrationFailed, reached, msg, audit.Failure,
		map[string]string{"from_version": fmt.Sprint(from), "reached_version": fmt.Sprint(reached)})
}

func (s *Store) recordUpgrade(ctx context.Context, id, status string, version int64, msg, outcome string, details map[string]string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, `UPDATE tenant_databases SET migration_status = $2,
		migration_version = greatest(migration_version, $3), last_error = NULLIF($4, ''), updated_at = now()
		WHERE organization_id = $1`, id, status, version, msg); err != nil {
		return err
	}
	action := "tenancy.migration.succeeded"
	if outcome == audit.Failure {
		action = "tenancy.migration.failed"
	}
	if _, err := audit.Append(ctx, tx, systemActor.entry(action, outcome, id, details)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// errAlreadyActive: claim found the organization already provisioned.
var errAlreadyActive = errors.New("tenancy: already active")

// claim starts a run: the organization must be provisioning (a new or
// retried request, or an interrupted run) or failed. It counts the attempt
// and clears the previous error.
func (s *Store) claim(ctx context.Context, id string) (Names, string, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Names{}, "", err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var status, cluster string
	var n Names
	err = tx.QueryRow(ctx, `SELECT o.status, d.cluster, d.database_name, d.owner_role, d.app_role, d.secret_path
		FROM organizations o JOIN tenant_databases d ON d.organization_id = o.id
		WHERE o.id = $1 FOR UPDATE OF o, d`, id).Scan(&status, &cluster, &n.Database, &n.Owner, &n.App, &n.SecretPath)
	if errors.Is(err, pgx.ErrNoRows) {
		return Names{}, "", ErrNotFound
	}
	if err != nil {
		return Names{}, "", err
	}
	// The constraint guarantees this; checked again before any DDL.
	if want, err := NamesFor(id); err != nil || want != n {
		return Names{}, "", fmt.Errorf("tenancy: recorded names do not match organization %s", id)
	}
	switch status {
	case StatusActive:
		return n, cluster, errAlreadyActive
	case StatusProvisioning, StatusFailed:
	default:
		return Names{}, "", ErrNotProvisionable
	}
	if _, err := tx.Exec(ctx, `UPDATE organizations SET status = 'provisioning', updated_at = now() WHERE id = $1`, id); err != nil {
		return Names{}, "", err
	}
	if _, err := tx.Exec(ctx, `UPDATE tenant_databases SET attempts = attempts + 1, last_error = NULL, updated_at = now()
		WHERE organization_id = $1`, id); err != nil {
		return Names{}, "", err
	}
	return n, cluster, tx.Commit(ctx)
}

func (s *Store) setMigration(ctx context.Context, id, status string, version int64) error {
	_, err := s.db.Exec(ctx, `UPDATE tenant_databases SET migration_status = $2,
		migration_version = CASE WHEN $3::bigint >= 0 THEN $3::bigint ELSE migration_version END, updated_at = now()
		WHERE organization_id = $1`, id, status, version)
	return err
}

// succeed marks the organization active, recording the event in the same
// transaction.
func (s *Store) succeed(ctx context.Context, id string, version int64) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, `UPDATE organizations SET status = 'active', updated_at = now() WHERE id = $1`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE tenant_databases SET migration_status = 'succeeded', migration_version = $2,
		last_error = NULL, provisioned_at = coalesce(provisioned_at, now()), updated_at = now()
		WHERE organization_id = $1`, id, version); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, systemActor.entry("tenancy.provisioning.succeeded", audit.Success, id,
		map[string]string{"migration_version": fmt.Sprint(version)})); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// fail marks the organization failed with a sanitized error and records the
// event in the same transaction.
func (s *Store) fail(ctx context.Context, id, step, msg string, migrationFailed bool) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, `UPDATE organizations SET status = 'failed', updated_at = now() WHERE id = $1`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE tenant_databases SET last_error = $2,
		migration_status = CASE WHEN $3 THEN 'failed' ELSE migration_status END, updated_at = now()
		WHERE organization_id = $1`, id, msg, migrationFailed); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, systemActor.entry("tenancy.provisioning.failed", audit.Failure, id,
		map[string]string{"step": step})); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
