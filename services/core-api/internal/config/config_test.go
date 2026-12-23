package config

import (
	"log/slog"
	"strings"
	"testing"
	"time"
)

const testDBURL = "postgres://app:pw@localhost:5432/control_plane?sslmode=disable"

// env returns a lookup over m plus a valid database URL unless m overrides it.
func env(m map[string]string) LookupFunc {
	return func(k string) (string, bool) {
		if v, ok := m[k]; ok {
			return v, true
		}
		if k == "CORE_API_CONTROL_PLANE_DATABASE_URL" {
			return testDBURL, true
		}
		return "", false
	}
}

func TestDatabaseURLRules(t *testing.T) {
	cases := map[string]struct {
		env     map[string]string
		wantErr string
	}{
		"missing":           {map[string]string{"CORE_API_CONTROL_PLANE_DATABASE_URL": ""}, "is required"},
		"wrong scheme":      {map[string]string{"CORE_API_CONTROL_PLANE_DATABASE_URL": "mysql://a:b@h/db"}, "postgres:// URL"},
		"no database":       {map[string]string{"CORE_API_CONTROL_PLANE_DATABASE_URL": "postgres://a:b@h"}, "postgres:// URL"},
		"prod without tls":  {map[string]string{"CORE_API_ENV": "production", "CORE_API_CONTROL_PLANE_DATABASE_URL": "postgres://a:b@h/db?sslmode=require"}, "verify-full"},
		"bad migration url": {map[string]string{"CORE_API_CONTROL_PLANE_MIGRATION_DATABASE_URL": "nope"}, "CORE_API_CONTROL_PLANE_MIGRATION_DATABASE_URL"},
		"max conns":         {map[string]string{"CORE_API_DB_MAX_CONNS": "0"}, "CORE_API_DB_MAX_CONNS"},
		"prod verify-full":  {withStore(map[string]string{"CORE_API_ENV": "production", "CORE_API_CONTROL_PLANE_DATABASE_URL": "postgres://a@h/db?sslmode=verify-full"}), ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load(env(tc.env))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestDatabaseURLNeverEchoed(t *testing.T) {
	_, err := Load(env(map[string]string{"CORE_API_CONTROL_PLANE_DATABASE_URL": "mysql://user:hunter2@h/db"}))
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("credential leaked or no error: %v", err)
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(env(nil))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Env != EnvLocal || cfg.HTTPAddr != ":8080" || cfg.LogLevel != slog.LevelInfo {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.MaxBodyBytes != 1<<20 || cfg.ShutdownTimeout != 20*time.Second ||
		cfg.DBMaxConns != 10 || cfg.DBStatementTimeout != 5*time.Second || cfg.ControlPlaneDatabaseURL != testDBURL ||
		cfg.AdminSessionIdleTimeout != 30*time.Minute || cfg.AdminSessionMaxAge != 12*time.Hour ||
		cfg.OrgSessionIdleTimeout != 30*time.Minute || cfg.OrgSessionMaxAge != 12*time.Hour {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadOverrides(t *testing.T) {
	cfg, err := Load(env(map[string]string{
		"CORE_API_ENV":                        "staging",
		"CORE_API_CONTROL_PLANE_DATABASE_URL": "postgres://app@db.internal:5432/control_plane?sslmode=verify-full",
		"CORE_API_SECRET_STORE":               "openbao",
		"CORE_API_OPENBAO_ADDR":               "https://bao.internal:8200",
		"CORE_API_OPENBAO_ROLE_ID_FILE":       "/run/secrets/role_id",
		"CORE_API_OPENBAO_SECRET_ID_FILE":     "/run/secrets/secret_id",
		"CORE_API_VALKEY_ADDR":                "valkey.internal:6379",
		"CORE_API_VALKEY_TLS":                 "true",
		"CORE_API_HTTP_ADDR":                  "127.0.0.1:9090",
		"CORE_API_LOG_LEVEL":                  "warn",
		"CORE_API_MAX_BODY_BYTES":             "4096",
		"CORE_API_SHUTDOWN_TIMEOUT":           "3s",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Env != EnvStaging || cfg.HTTPAddr != "127.0.0.1:9090" || cfg.LogLevel != slog.LevelWarn ||
		cfg.MaxBodyBytes != 4096 || cfg.ShutdownTimeout != 3*time.Second {
		t.Fatalf("overrides not applied: %+v", cfg)
	}
}

func TestLoadRejectsInvalid(t *testing.T) {
	cases := map[string]struct {
		env  map[string]string
		want string
	}{
		"unknown env":        {map[string]string{"CORE_API_ENV": "prod"}, "CORE_API_ENV"},
		"bad addr":           {map[string]string{"CORE_API_HTTP_ADDR": "8080"}, "CORE_API_HTTP_ADDR"},
		"bad level":          {map[string]string{"CORE_API_LOG_LEVEL": "loud"}, "CORE_API_LOG_LEVEL"},
		"body not int":       {map[string]string{"CORE_API_MAX_BODY_BYTES": "1MB"}, "CORE_API_MAX_BODY_BYTES"},
		"body too small":     {map[string]string{"CORE_API_MAX_BODY_BYTES": "10"}, "CORE_API_MAX_BODY_BYTES"},
		"bad duration":       {map[string]string{"CORE_API_READ_TIMEOUT": "fast"}, "CORE_API_READ_TIMEOUT"},
		"zero duration":      {map[string]string{"CORE_API_IDLE_TIMEOUT": "0s"}, "CORE_API_IDLE_TIMEOUT"},
		"idle too short":     {map[string]string{"CORE_API_ADMIN_SESSION_IDLE_TIMEOUT": "10s"}, "CORE_API_ADMIN_SESSION_IDLE_TIMEOUT"},
		"max below idle":     {map[string]string{"CORE_API_ADMIN_SESSION_IDLE_TIMEOUT": "45m", "CORE_API_ADMIN_SESSION_MAX_AGE": "30m"}, "CORE_API_ADMIN_SESSION_MAX_AGE"},
		"max too long":       {map[string]string{"CORE_API_ADMIN_SESSION_MAX_AGE": "48h"}, "CORE_API_ADMIN_SESSION_MAX_AGE"},
		"org idle too long":  {map[string]string{"CORE_API_ORG_SESSION_IDLE_TIMEOUT": "2h"}, "CORE_API_ORG_SESSION_IDLE_TIMEOUT"},
		"org max below idle": {map[string]string{"CORE_API_ORG_SESSION_IDLE_TIMEOUT": "45m", "CORE_API_ORG_SESSION_MAX_AGE": "30m"}, "CORE_API_ORG_SESSION_MAX_AGE"},
		"mfa key not b64":    {map[string]string{"CORE_API_MFA_ENCRYPTION_KEY": "not base64!"}, "CORE_API_MFA_ENCRYPTION_KEY"},
		"mfa key short":      {map[string]string{"CORE_API_MFA_ENCRYPTION_KEY": "c2hvcnQ="}, "CORE_API_MFA_ENCRYPTION_KEY"},
		"debug in prod":      {map[string]string{"CORE_API_ENV": "production", "CORE_API_LOG_LEVEL": "debug"}, "debug logging"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load(env(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestMFAKey(t *testing.T) {
	cfg, err := Load(env(nil))
	if err != nil || cfg.MFAEncryptionKey != nil {
		t.Fatalf("key must be optional for Load (the server enforces it): %v", err)
	}
	// 32 bytes 0x00..0x1f, base64.
	cfg, err = Load(env(map[string]string{"CORE_API_MFA_ENCRYPTION_KEY": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}))
	if err != nil || len(cfg.MFAEncryptionKey) != 32 || cfg.MFAEncryptionKey[31] != 0x1f {
		t.Fatalf("valid key: %v", err)
	}
	_, err = Load(env(map[string]string{"CORE_API_MFA_ENCRYPTION_KEY": "c2VjcmV0LXZhbHVlLXRoYXQtbXVzdC1ub3QtbGVhaw=="}))
	if err == nil || strings.Contains(err.Error(), "c2VjcmV0") || strings.Contains(err.Error(), "secret-value") {
		t.Fatalf("bad key must fail without echoing it: %v", err)
	}
}

func TestWebAuthnConfig(t *testing.T) {
	cfg, err := Load(env(map[string]string{
		"CORE_API_WEBAUTHN_RP_ID":   "Example.com",
		"CORE_API_WEBAUTHN_ORIGINS": "https://admin.example.com, https://example.com",
	}))
	if err != nil || cfg.WebAuthnRPID != "example.com" || len(cfg.WebAuthnOrigins) != 2 {
		t.Fatalf("valid config: %v %+v", err, cfg.WebAuthnOrigins)
	}
	if cfg, err := Load(env(nil)); err != nil || cfg.WebAuthnRPID != "" {
		t.Fatalf("passkeys must be optional: %v", err)
	}
	if _, err := Load(env(map[string]string{
		"CORE_API_WEBAUTHN_RP_ID": "localhost", "CORE_API_WEBAUTHN_ORIGINS": "http://localhost:3000",
	})); err != nil {
		t.Fatalf("http localhost in local: %v", err)
	}
	for name, m := range map[string]map[string]string{
		"origins without rp id": {"CORE_API_WEBAUTHN_ORIGINS": "https://example.com"},
		"rp id without origins": {"CORE_API_WEBAUTHN_RP_ID": "example.com"},
		"rp id with scheme":     {"CORE_API_WEBAUTHN_RP_ID": "https://example.com", "CORE_API_WEBAUTHN_ORIGINS": "https://example.com"},
		"foreign origin":        {"CORE_API_WEBAUTHN_RP_ID": "example.com", "CORE_API_WEBAUTHN_ORIGINS": "https://evilexample.com"},
		"plain http":            {"CORE_API_WEBAUTHN_RP_ID": "example.com", "CORE_API_WEBAUTHN_ORIGINS": "http://admin.example.com"},
		"origin with path":      {"CORE_API_WEBAUTHN_RP_ID": "example.com", "CORE_API_WEBAUTHN_ORIGINS": "https://example.com/admin"},
		"localhost in prod": {"CORE_API_ENV": "production", "CORE_API_LOG_LEVEL": "info",
			"CORE_API_CONTROL_PLANE_DATABASE_URL": "postgres://a:b@db/x?sslmode=verify-full",
			"CORE_API_WEBAUTHN_RP_ID":             "localhost", "CORE_API_WEBAUTHN_ORIGINS": "http://localhost:3000"},
	} {
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "WEBAUTHN") {
			t.Errorf("%s: want WEBAUTHN error, got %v", name, err)
		}
	}
}

func TestLoadReportsAllErrors(t *testing.T) {
	_, err := Load(env(map[string]string{"CORE_API_ENV": "x", "CORE_API_LOG_LEVEL": "y"}))
	if err == nil || !strings.Contains(err.Error(), "CORE_API_ENV") || !strings.Contains(err.Error(), "CORE_API_LOG_LEVEL") {
		t.Fatalf("expected both errors, got %v", err)
	}
}

// withStore adds valid OpenBao settings to m.
func withStore(m map[string]string) map[string]string {
	out := map[string]string{
		"CORE_API_SECRET_STORE":           "openbao",
		"CORE_API_OPENBAO_ADDR":           "https://bao.internal:8200",
		"CORE_API_OPENBAO_ROLE_ID_FILE":   "/run/secrets/role_id",
		"CORE_API_OPENBAO_SECRET_ID_FILE": "/run/secrets/secret_id",
		"CORE_API_VALKEY_ADDR":            "valkey.internal:6379",
		"CORE_API_VALKEY_TLS":             "true",
	}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestSecretStoreConfig(t *testing.T) {
	noPW := "postgres://app@h/db?sslmode=verify-full"
	cfg, err := Load(env(withStore(map[string]string{"CORE_API_ENV": "production", "CORE_API_CONTROL_PLANE_DATABASE_URL": noPW})))
	if err != nil || cfg.SecretStore != SecretStoreOpenBao || cfg.OpenBaoMount != "secret" || cfg.OpenBaoSecretIDFile != "/run/secrets/secret_id" {
		t.Fatalf("valid store config: %v %+v", err, cfg)
	}
	if _, err := Load(env(withStore(map[string]string{"CORE_API_OPENBAO_ADDR": "http://openbao:8200",
		"CORE_API_CONTROL_PLANE_DATABASE_URL": "postgres://app@localhost/db?sslmode=disable"}))); err != nil {
		t.Fatalf("http OpenBao in local: %v", err)
	}
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"no store in production":  {map[string]string{"CORE_API_ENV": "production", "CORE_API_CONTROL_PLANE_DATABASE_URL": noPW}, "CORE_API_SECRET_STORE"},
		"no store in staging":     {map[string]string{"CORE_API_ENV": "staging", "CORE_API_CONTROL_PLANE_DATABASE_URL": noPW}, "CORE_API_SECRET_STORE"},
		"unknown store":           {map[string]string{"CORE_API_SECRET_STORE": "vault"}, "CORE_API_SECRET_STORE"},
		"missing addr":            {withStore(map[string]string{"CORE_API_OPENBAO_ADDR": ""}), "CORE_API_OPENBAO_ADDR"},
		"addr with credentials":   {withStore(map[string]string{"CORE_API_OPENBAO_ADDR": "https://u:p@bao"}), "CORE_API_OPENBAO_ADDR"},
		"http addr in production": {withStore(map[string]string{"CORE_API_ENV": "production", "CORE_API_CONTROL_PLANE_DATABASE_URL": noPW, "CORE_API_OPENBAO_ADDR": "http://bao:8200"}), "https"},
		"bad mount":               {withStore(map[string]string{"CORE_API_OPENBAO_MOUNT": "../sys"}), "CORE_API_OPENBAO_MOUNT"},
		"missing secret id file":  {withStore(map[string]string{"CORE_API_OPENBAO_SECRET_ID_FILE": ""}), "CORE_API_OPENBAO_SECRET_ID_FILE"},
		"password in db url":      {withStore(map[string]string{"CORE_API_CONTROL_PLANE_DATABASE_URL": "postgres://app:pw@h/db?sslmode=disable"}), "must not contain a password"},
		"mfa key in env":          {withStore(map[string]string{"CORE_API_CONTROL_PLANE_DATABASE_URL": "postgres://app@h/db", "CORE_API_MFA_ENCRYPTION_KEY": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}), "must not be set with a secret store"},
	} {
		if _, err := Load(env(tc.env)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", name, tc.want, err)
		}
	}
}

func TestTenantClusterConfig(t *testing.T) {
	noPW := "postgres://app@h/db?sslmode=verify-full"
	cfg, err := Load(env(withStore(map[string]string{"CORE_API_ENV": "production", "CORE_API_CONTROL_PLANE_DATABASE_URL": noPW,
		"CORE_API_TENANT_CLUSTER_URL": "postgres://tenant_provisioner@tenants.internal/postgres?sslmode=verify-full"})))
	if err != nil || cfg.TenantClusterURL == "" {
		t.Fatalf("valid tenant cluster: %v", err)
	}
	if cfg, err := Load(env(nil)); err != nil || cfg.TenantClusterURL != "" {
		t.Fatalf("tenant cluster must be optional: %v", err)
	}
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"without a secret store": {map[string]string{"CORE_API_TENANT_CLUSTER_URL": "postgres://p@h/postgres?sslmode=disable"}, "requires CORE_API_SECRET_STORE"},
		"with a password": {withStore(map[string]string{"CORE_API_CONTROL_PLANE_DATABASE_URL": "postgres://app@h/db",
			"CORE_API_TENANT_CLUSTER_URL": "postgres://p:pw@h/postgres?sslmode=disable"}), "must not contain a password"},
		"no tls in production": {withStore(map[string]string{"CORE_API_ENV": "production", "CORE_API_CONTROL_PLANE_DATABASE_URL": noPW,
			"CORE_API_TENANT_CLUSTER_URL": "postgres://p@h/postgres?sslmode=disable"}), "CORE_API_TENANT_CLUSTER_URL"},
		"not a url": {withStore(map[string]string{"CORE_API_CONTROL_PLANE_DATABASE_URL": "postgres://app@h/db",
			"CORE_API_TENANT_CLUSTER_URL": "mysql://x"}), "CORE_API_TENANT_CLUSTER_URL"},
	} {
		if _, err := Load(env(tc.env)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", name, tc.want, err)
		}
	}
}

func TestValkeyConfig(t *testing.T) {
	if cfg, err := Load(env(nil)); err != nil || cfg.ValkeyAddr != "" || cfg.ValkeyTLS {
		t.Fatalf("Valkey must be optional in local: %+v %v", cfg.ValkeyAddr, err)
	}
	cfg, err := Load(env(map[string]string{"CORE_API_VALKEY_ADDR": "valkey:6379"}))
	if err != nil || cfg.ValkeyAddr != "valkey:6379" || cfg.ValkeyTLS {
		t.Fatalf("local Valkey: %+v %v", cfg.ValkeyAddr, err)
	}
	noPW := "postgres://app@h/db?sslmode=verify-full"
	prod := func(m map[string]string) map[string]string {
		m["CORE_API_ENV"], m["CORE_API_CONTROL_PLANE_DATABASE_URL"] = "production", noPW
		return m
	}
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"missing in production": {prod(withStore(map[string]string{"CORE_API_VALKEY_ADDR": ""})), "CORE_API_VALKEY_ADDR: is required"},
		"no tls in production":  {prod(withStore(map[string]string{"CORE_API_VALKEY_TLS": "false"})), "CORE_API_VALKEY_TLS"},
		"no port":               {map[string]string{"CORE_API_VALKEY_ADDR": "valkey"}, "CORE_API_VALKEY_ADDR: must be host:port"},
		"no host":               {map[string]string{"CORE_API_VALKEY_ADDR": ":6379"}, "CORE_API_VALKEY_ADDR: must be host:port"},
		"credentials":           {map[string]string{"CORE_API_VALKEY_ADDR": "user@valkey:6379"}, "CORE_API_VALKEY_ADDR: must be host:port"},
		"bad bool":              {map[string]string{"CORE_API_VALKEY_ADDR": "valkey:6379", "CORE_API_VALKEY_TLS": "yes please"}, "CORE_API_VALKEY_TLS: must be true or false"},
	} {
		if _, err := Load(env(tc.env)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", name, tc.want, err)
		}
	}
}
