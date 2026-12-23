// Package migrate applies embedded SQL migration sets with goose.
//
// Each run holds a PostgreSQL session advisory lock, so concurrent migrators
// against the same database serialize instead of racing. The same function
// will run tenant migration sets against each tenant database (unit 1.8).
package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"regexp"
	"strconv"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

// Result summarizes one run.
type Result struct {
	Applied []int64
	Version int64
}

// lockID identifies the migration advisory lock. Advisory locks are scoped per
// database, so one id serves every database this service migrates.
const lockID int64 = 0x486f737479 // "Hosty"

func provider(db *sql.DB, fsys fs.FS) (*goose.Provider, error) {
	locker, err := lock.NewPostgresSessionLocker(
		lock.WithLockID(lockID),
		lock.WithLockTimeout(1, 60), // wait up to 60s for another migrator
	)
	if err != nil {
		return nil, fmt.Errorf("migrate: locker: %w", err)
	}
	p, err := goose.NewProvider(goose.DialectPostgres, db, fsys,
		goose.WithSessionLocker(locker),
		goose.WithDisableGlobalRegistry(true),
	)
	if err != nil {
		return nil, fmt.Errorf("migrate: provider: %w", err)
	}
	return p, nil
}

// Up applies all pending migrations from fsys.
func Up(ctx context.Context, db *sql.DB, fsys fs.FS, logger *slog.Logger) (Result, error) {
	p, err := provider(db, fsys)
	if err != nil {
		return Result{}, err
	}
	results, err := p.Up(ctx)
	var res Result
	for _, r := range results {
		if r.Error == nil {
			res.Applied = append(res.Applied, r.Source.Version)
			logger.InfoContext(ctx, "migration applied", "version", r.Source.Version, "duration_ms", r.Duration.Milliseconds())
		}
	}
	if err != nil {
		// Each migration runs in its own transaction: report the version
		// the database reached, so callers can record a partial upgrade.
		if v, verr := p.GetDBVersion(context.WithoutCancel(ctx)); verr == nil {
			res.Version = v
		}
		return res, fmt.Errorf("migrate: up: %w", err)
	}
	if res.Version, err = p.GetDBVersion(ctx); err != nil {
		return res, fmt.Errorf("migrate: version: %w", err)
	}
	return res, nil
}

var migrationFile = regexp.MustCompile(`^([0-9]+)_[A-Za-z0-9_]+\.sql$`)

// Latest returns the highest migration version in fsys: the schema version
// a database has once Up succeeds.
func Latest(fsys fs.FS) (int64, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return 0, fmt.Errorf("migrate: list migrations: %w", err)
	}
	var latest int64
	for _, e := range entries {
		m := migrationFile.FindStringSubmatch(e.Name())
		if e.IsDir() || m == nil {
			continue
		}
		v, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || v < 1 {
			return 0, fmt.Errorf("migrate: invalid migration version in %q", e.Name())
		}
		latest = max(latest, v)
	}
	if latest == 0 {
		return 0, errors.New("migrate: no migrations")
	}
	return latest, nil
}
