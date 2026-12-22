package app

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/database"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/testdb"
)

// readyStatus serves with a pool on dbURL and returns the /readyz status code.
func readyStatus(t *testing.T, dbURL string) int {
	t.Helper()
	cfg, err := config.Load(testEnv)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := database.NewPool(context.Background(), database.PoolConfig{
		URL: dbURL, MaxConns: 2, StatementTimeout: time.Second, ApplicationName: "core-api-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ln, cfg, NewLogger(io.Discard, cfg), nil, database.Checker("control_plane_db", pool))
	}()
	defer func() { cancel(); <-done }()

	var resp *http.Response
	for range 50 {
		if resp, err = http.Get("http://" + ln.Addr().String() + "/readyz"); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestReadyzUnavailableDatabase(t *testing.T) {
	if got := readyStatus(t, "postgres://u@127.0.0.1:1/db?sslmode=disable&connect_timeout=1"); got != http.StatusServiceUnavailable {
		t.Fatalf("want 503 with database down, got %d", got)
	}
}

func TestReadyzLiveDatabase(t *testing.T) {
	if got := readyStatus(t, testdb.New(t)); got != http.StatusOK {
		t.Fatalf("want 200 with database up, got %d", got)
	}
}
