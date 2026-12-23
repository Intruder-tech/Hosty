package app

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
)

func TestServeAndGracefulShutdown(t *testing.T) {
	cfg, err := config.Load(testEnv)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ShutdownTimeout = 2 * time.Second

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, cfg, NewLogger(io.Discard, cfg), nil) }()

	url := "http://" + ln.Addr().String() + "/healthz"
	var resp *http.Response
	for i := 0; i < 50; i++ {
		resp, err = http.Get(url)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("server never became reachable: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("want 200, got %d", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down")
	}
	if _, err := http.Get(url); err == nil {
		t.Fatal("server still accepting connections after shutdown")
	}
}

func TestRunFailsOnBusyPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg, _ := config.Load(testEnv)
	cfg.HTTPAddr = ln.Addr().String()
	cfg.MFAEncryptionKey = make([]byte, 32)
	err = Run(context.Background(), cfg, NewLogger(io.Discard, cfg))
	if err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("expected listen error on busy port, got %v", err)
	}
}

func TestRunRequiresMFAKey(t *testing.T) {
	cfg, _ := config.Load(testEnv)
	err := Run(context.Background(), cfg, NewLogger(io.Discard, cfg))
	if err == nil || !strings.Contains(err.Error(), "CORE_API_MFA_ENCRYPTION_KEY") {
		t.Fatalf("server must refuse to start without the MFA key, got %v", err)
	}
}

func testEnv(k string) (string, bool) {
	if k == "CORE_API_CONTROL_PLANE_DATABASE_URL" {
		// Unreachable address: the pool connects lazily, so serving still works.
		return "postgres://core_api@127.0.0.1:1/control_plane?sslmode=disable", true
	}
	return "", false
}
