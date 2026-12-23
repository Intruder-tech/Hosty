package app

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/secrets"
)

// Secret-store paths (relative to the KV mount) and fields read by core-api.
const (
	SecretMFAKey       = "core-api/mfa"              // field "key": 32 bytes, base64
	SecretControlPlane = "core-api/control-plane-db" // field "password"
	// SecretTenantProvisioner holds the tenant cluster provisioner's
	// password (field "password").
	SecretTenantProvisioner = "core-api/tenant-provisioner"
	// SecretValkey holds the shared rate-limit store's AUTH password
	// (field password).
	SecretValkey = "core-api/valkey"
)

type credentials struct {
	mfaKey     []byte
	dbPassword func(context.Context) (string, error) // nil: the URL carries it
	store      secrets.Store                         // nil without a secret store
}

// loadCredentials returns the server's credentials: from the secret store
// when one is configured (the MFA key is read once at startup and must be
// present; the database password is read for every new connection), else
// from the environment (local and ci only, enforced by config).
func loadCredentials(ctx context.Context, cfg config.Config, logger *slog.Logger) (credentials, error) {
	if cfg.SecretStore == "" {
		if len(cfg.MFAEncryptionKey) == 0 {
			return credentials{}, errors.New("CORE_API_MFA_ENCRYPTION_KEY is required to run the server")
		}
		return credentials{mfaKey: cfg.MFAEncryptionKey}, nil
	}
	store, err := openStore(cfg)
	if err != nil {
		return credentials{}, err
	}
	return storeCredentials(ctx, store, logger)
}

func storeCredentials(ctx context.Context, store secrets.Store, logger *slog.Logger) (credentials, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	enc, err := secrets.Field(ctx, store, SecretMFAKey, "key")
	if err != nil {
		return credentials{}, fmt.Errorf("read MFA key from the secret store: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || len(key) != 32 {
		return credentials{}, fmt.Errorf("secret %s field key must be 32 random bytes, base64-encoded", SecretMFAKey)
	}
	dbPassword := secrets.FieldSource(store, SecretControlPlane, "password", logger)
	// Fail at startup, not at the first request, if the password is missing.
	if _, err := dbPassword(ctx); err != nil {
		return credentials{}, fmt.Errorf("read control-plane database password from the secret store: %w", err)
	}
	logger.InfoContext(ctx, "credentials loaded from the secret store")
	return credentials{mfaKey: key, dbPassword: dbPassword, store: store}, nil
}

func openStore(cfg config.Config) (*secrets.OpenBao, error) {
	read := func(path, what string) (string, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read OpenBao %s file: %w", what, err)
		}
		v := strings.TrimSpace(string(b))
		if v == "" {
			return "", fmt.Errorf("OpenBao %s file is empty", what)
		}
		return v, nil
	}
	roleID, err := read(cfg.OpenBaoRoleIDFile, "role id")
	if err != nil {
		return nil, err
	}
	secretID, err := read(cfg.OpenBaoSecretIDFile, "secret id")
	if err != nil {
		return nil, err
	}
	var ca []byte
	if cfg.OpenBaoCAFile != "" {
		if ca, err = os.ReadFile(cfg.OpenBaoCAFile); err != nil {
			return nil, fmt.Errorf("read OpenBao CA file: %w", err)
		}
	}
	return secrets.NewOpenBao(secrets.OpenBaoConfig{
		Addr: cfg.OpenBaoAddr, Mount: cfg.OpenBaoMount, RoleID: roleID, SecretID: secretID, CAPEM: ca,
	})
}

// ControlPlaneConnConfig returns the runtime-role connection settings for
// one-off commands (such as audit verify), with the password from the
// secret store when one is configured.
func ControlPlaneConnConfig(ctx context.Context, cfg config.Config) (*pgx.ConnConfig, error) {
	cc, err := pgx.ParseConfig(cfg.ControlPlaneDatabaseURL)
	if err != nil {
		return nil, errors.New("invalid control-plane database url")
	}
	if cfg.SecretStore == "" {
		return cc, nil
	}
	store, err := openStore(cfg)
	if err != nil {
		return nil, err
	}
	if cc.Password, err = secrets.Field(ctx, store, SecretControlPlane, "password"); err != nil {
		return nil, fmt.Errorf("read control-plane database password from the secret store: %w", err)
	}
	return cc, nil
}
