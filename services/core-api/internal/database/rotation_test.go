package database

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/secrets"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/testdb"
)

// The rotation path: a pool whose password comes from the secret store
// keeps working while the role's password is rotated (ALTER ROLE, then a
// new secret version), new connections use the new password, the old one
// stops working, and an outage of the store does not stop new connections.
func TestPasswordRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dbURL := testdb.New(t)
	adminURL := testdb.AdminURL(t)
	role, pw1, pw2 := testdb.RandomName(t, "rot"), testdb.RandomName(t, "pw"), testdb.RandomName(t, "pw")
	cc, _ := pgx.ParseConfig(dbURL)
	testdb.Exec(t, adminURL, "CREATE ROLE "+role+" LOGIN PASSWORD '"+pw1+"'")
	testdb.Exec(t, adminURL, "GRANT CONNECT ON DATABASE "+cc.Database+" TO "+role)
	t.Cleanup(func() {
		testdb.Exec(t, adminURL, "DROP DATABASE IF EXISTS "+cc.Database+" WITH (FORCE)")
		testdb.Exec(t, adminURL, "DROP ROLE IF EXISTS "+role)
	})

	store := secrets.NewMemory()
	const path = "core-api/control-plane-db"
	if _, err := store.Write(ctx, path, map[string]string{"password": pw1}, 0); err != nil {
		t.Fatal(err)
	}
	noPassword := testdb.WithUser(t, dbURL, role, "")
	c := cfg(noPassword)
	c.Password = secrets.FieldSource(store, path, "password", slog.New(slog.NewTextHandler(io.Discard, nil)))
	pool, err := NewPool(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	held, err := pool.Acquire(ctx) // an open connection across the rotation
	if err != nil {
		t.Fatalf("connect with password from the store: %v", err)
	}

	// Rotate: change the role's password, then publish it as a new version.
	testdb.Exec(t, adminURL, "ALTER ROLE "+role+" PASSWORD '"+pw2+"'")
	if v, err := store.Write(ctx, path, map[string]string{"password": pw2}, 1); err != nil || v != 2 {
		t.Fatalf("store new version: %d %v", v, err)
	}
	if err := held.Ping(ctx); err != nil {
		t.Fatalf("existing connection broken by rotation: %v", err)
	}
	held.Release()
	pool.Reset() // force new connections
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("new connection after rotation: %v", err)
	}
	if conn, err := pgx.Connect(ctx, testdb.WithUser(t, dbURL, role, pw1)); err == nil {
		_ = conn.Close(ctx)
		t.Fatal("old password still accepted (the test server must use password authentication, not trust)")
	} else if pe, ok := errors.AsType[*pgconn.PgError](err); !ok || pe.Code != "28P01" {
		t.Fatalf("old password: %v", err)
	}

	// Store outage: the last password read is used for new connections.
	store.SetFail(errors.New("connection refused"))
	pool.Reset()
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("new connection during a store outage: %v", err)
	}
	// Revoked access fails closed.
	store.SetFail(secrets.ErrDenied)
	pool.Reset()
	if err := pool.Ping(ctx); err == nil {
		t.Fatal("new connection succeeded although the store denied access")
	}
}
