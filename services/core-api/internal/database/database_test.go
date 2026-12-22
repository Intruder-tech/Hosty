package database

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/testdb"
)

func cfg(url string) PoolConfig {
	return PoolConfig{URL: url, MaxConns: 2, StatementTimeout: 1500 * time.Millisecond, ApplicationName: "core-api-test"}
}

func TestInvalidURLDoesNotLeakCredential(t *testing.T) {
	_, err := NewPool(context.Background(), cfg("postgres://user:hunter2@[bad/db"))
	if !errors.Is(err, ErrInvalidURL) || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("want ErrInvalidURL without credential, got %v", err)
	}
}

func TestCheckerFailsWhenUnreachable(t *testing.T) {
	pool, err := NewPool(context.Background(), cfg("postgres://u@127.0.0.1:1/db?sslmode=disable&connect_timeout=1"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := Checker("db", pool).Check(ctx); err == nil {
		t.Fatal("expected check failure for unreachable database")
	}
}

func TestPoolAppliesSessionLimits(t *testing.T) {
	url := testdb.New(t)
	pool, err := NewPool(context.Background(), cfg(url))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := Checker("db", pool).Check(ctx); err != nil {
		t.Fatalf("check against live database: %v", err)
	}
	var timeout, app string
	if err := pool.QueryRow(ctx, "SELECT current_setting('statement_timeout'), current_setting('application_name')").Scan(&timeout, &app); err != nil {
		t.Fatal(err)
	}
	if timeout != "1500ms" || app != "core-api-test" {
		t.Fatalf("session limits not applied: statement_timeout=%q application_name=%q", timeout, app)
	}
	// The statement timeout must actually cancel long queries.
	if _, err := pool.Exec(ctx, "SELECT pg_sleep(3)"); err == nil || !strings.Contains(err.Error(), "statement timeout") {
		t.Fatalf("want statement timeout, got %v", err)
	}
}
