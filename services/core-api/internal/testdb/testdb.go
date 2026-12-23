// Package testdb provisions throwaway PostgreSQL databases for integration
// tests. Tests are skipped unless CORE_API_TEST_DATABASE_URL points at a
// server with a role allowed to CREATE DATABASE and CREATE ROLE (CI service
// container or the local Compose stack). Never point it at a shared server.
package testdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"github.com/jackc/pgx/v5/pgconn"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// EnvVar names the admin connection URL used by integration tests.
const EnvVar = "CORE_API_TEST_DATABASE_URL"

// AdminURL returns the admin URL or skips the test.
func AdminURL(t *testing.T) string {
	t.Helper()
	u := os.Getenv(EnvVar)
	if u == "" {
		t.Skipf("%s not set; skipping PostgreSQL integration test", EnvVar)
	}
	return u
}

// RandomName returns a lowercase identifier with the given prefix.
func RandomName(t *testing.T, prefix string) string {
	t.Helper()
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return prefix + "_" + hex.EncodeToString(b[:])
}

// Exec runs SQL on the admin connection.
func Exec(t *testing.T, adminURL, sql string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		t.Fatalf("testdb: connect admin: %v", err)
	}
	defer conn.Close(ctx)
	// Concurrent GRANTs on one shared object (test packages run in
	// parallel and all grant CONNECT on the maintenance database) can fail
	// with "tuple concurrently updated"; that statement is safe to retry.
	for attempt := 0; ; attempt++ {
		_, err = conn.Exec(ctx, sql)
		var pgErr *pgconn.PgError
		if err != nil && attempt < 10 && errors.As(err, &pgErr) && pgErr.Code == "XX000" &&
			strings.Contains(pgErr.Message, "tuple concurrently updated") {
			time.Sleep(time.Duration(attempt+1) * 20 * time.Millisecond)
			continue
		}
		break
	}
	if err != nil {
		t.Fatalf("testdb: exec %q: %v", sql, err)
	}
}

// New creates an empty database, ensures the control-plane group role exists,
// and returns an admin URL for the new database. The database is dropped when
// the test ends.
func New(t *testing.T) string {
	t.Helper()
	admin := AdminURL(t)
	name := RandomName(t, "test")
	Exec(t, admin, `DO $$ BEGIN
		IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_app_rw') THEN
			CREATE ROLE cp_app_rw NOLOGIN;
		END IF; END $$`)
	Exec(t, admin, "CREATE DATABASE "+name)
	t.Cleanup(func() { Exec(t, admin, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)") })
	return WithDatabase(t, admin, name)
}

// WithDatabase returns u with its database (path) replaced.
func WithDatabase(t *testing.T, raw, db string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("testdb: parse url: %v", err)
	}
	u.Path = "/" + db
	return u.String()
}

// WithUser returns u with its credentials replaced.
func WithUser(t *testing.T, raw, user, password string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("testdb: parse url: %v", err)
	}
	u.User = url.UserPassword(user, password)
	return u.String()
}
