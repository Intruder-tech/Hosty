package app

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/secrets"
)

func TestStoreCredentials(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))

	m := secrets.NewMemory()
	if _, err := storeCredentials(ctx, m, logger); err == nil || !strings.Contains(err.Error(), "MFA key") {
		t.Fatalf("missing MFA key: %v", err)
	}
	_, _ = m.Write(ctx, SecretMFAKey, map[string]string{"key": "c2hvcnQ="}, -1)
	if _, err := storeCredentials(ctx, m, logger); err == nil || !strings.Contains(err.Error(), "32 random bytes") {
		t.Fatalf("short MFA key: %v", err)
	}
	_, _ = m.Write(ctx, SecretMFAKey, map[string]string{"key": key}, -1)
	if _, err := storeCredentials(ctx, m, logger); err == nil || !strings.Contains(err.Error(), "database password") {
		t.Fatalf("missing database password: %v", err)
	}
	_, _ = m.Write(ctx, SecretControlPlane, map[string]string{"password": "pw-1"}, -1)
	c, err := storeCredentials(ctx, m, logger)
	if err != nil || len(c.mfaKey) != 32 || c.dbPassword == nil {
		t.Fatalf("credentials: %v %+v", err, c)
	}
	_, _ = m.Write(ctx, SecretControlPlane, map[string]string{"password": "pw-2"}, -1)
	if pw, err := c.dbPassword(ctx); err != nil || pw != "pw-2" {
		t.Fatalf("rotated password not used: %q %v", pw, err)
	}
	for _, s := range []string{key, "pw-1", "pw-2"} {
		if _, err := storeCredentials(ctx, secrets.NewMemory(), logger); err != nil && strings.Contains(err.Error(), s) {
			t.Fatalf("error leaks a secret: %v", err)
		}
	}
}

func TestRunWithStoreNeedsCredentialFiles(t *testing.T) {
	dir := t.TempDir()
	role := filepath.Join(dir, "role_id")
	if err := os.WriteFile(role, []byte("r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(func(k string) (string, bool) {
		v, ok := map[string]string{
			"CORE_API_CONTROL_PLANE_DATABASE_URL": "postgres://core_api@127.0.0.1:1/control_plane?sslmode=disable",
			"CORE_API_SECRET_STORE":               "openbao",
			"CORE_API_OPENBAO_ADDR":               "http://127.0.0.1:1",
			"CORE_API_OPENBAO_ROLE_ID_FILE":       role,
			"CORE_API_OPENBAO_SECRET_ID_FILE":     filepath.Join(dir, "missing"),
		}[k]
		return v, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), cfg, NewLogger(io.Discard, cfg)); err == nil || !strings.Contains(err.Error(), "secret id file") {
		t.Fatalf("want missing secret id file error, got %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "missing"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Store unreachable: the server refuses to start.
	if err := Run(context.Background(), cfg, NewLogger(io.Discard, cfg)); err == nil || !strings.Contains(err.Error(), "MFA key") {
		t.Fatalf("want store error, got %v", err)
	}
}

func TestNewLimiter(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	// Without Valkey (local and ci): in process.
	l, closeFn, err := newLimiter(ctx, config.Config{}, credentials{}, logger)
	if err != nil || l == nil {
		t.Fatalf("in-process limiter: %v", err)
	}
	closeFn()
	// With a store, the Valkey password must be readable at startup.
	m := secrets.NewMemory()
	cfg := config.Config{ValkeyAddr: "127.0.0.1:1"}
	if _, _, err := newLimiter(ctx, cfg, credentials{store: m}, logger); err == nil || !strings.Contains(err.Error(), "valkey password") {
		t.Fatalf("missing valkey password: %v", err)
	}
	_, _ = m.Write(ctx, SecretValkey, map[string]string{"password": "pw"}, -1)
	l, closeFn, err = newLimiter(ctx, cfg, credentials{store: m}, logger)
	if err != nil || l == nil {
		t.Fatalf("shared limiter with Valkey down at startup must still start: %v", err)
	}
	closeFn()
}
