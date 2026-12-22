// Package database creates bounded PostgreSQL connection pools and readiness
// checks. Connection URLs carry credentials and are never logged or echoed in
// errors.
package database

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/health"
)

// PoolConfig bounds a pool. Zero values are not accepted; callers pass
// validated configuration.
type PoolConfig struct {
	URL              string
	MaxConns         int32
	StatementTimeout time.Duration
	ApplicationName  string
}

// ErrInvalidURL is returned when the connection URL cannot be parsed. The URL
// itself is deliberately not included.
var ErrInvalidURL = errors.New("database: invalid connection url")

// NewPool returns a lazily connecting pool: the service can start while the
// database is unavailable, and readiness reports the failure.
func NewPool(ctx context.Context, c PoolConfig) (*pgxpool.Pool, error) {
	pc, err := pgxpool.ParseConfig(c.URL)
	if err != nil {
		return nil, ErrInvalidURL
	}
	pc.MaxConns = c.MaxConns
	pc.MinConns = 0
	pc.MaxConnLifetime = 30 * time.Minute
	pc.MaxConnIdleTime = 5 * time.Minute
	pc.HealthCheckPeriod = time.Minute
	pc.ConnConfig.ConnectTimeout = 5 * time.Second
	if pc.ConnConfig.RuntimeParams == nil {
		pc.ConnConfig.RuntimeParams = map[string]string{}
	}
	pc.ConnConfig.RuntimeParams["application_name"] = c.ApplicationName
	pc.ConnConfig.RuntimeParams["statement_timeout"] = strconv.FormatInt(c.StatementTimeout.Milliseconds(), 10)
	// Abort transactions left idle by a bug instead of holding locks forever.
	pc.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "60000"
	return pgxpool.NewWithConfig(ctx, pc)
}

// Checker returns a readiness check that pings the pool.
func Checker(name string, pool *pgxpool.Pool) health.Checker {
	return health.CheckFunc{CheckName: name, Fn: pool.Ping}
}
