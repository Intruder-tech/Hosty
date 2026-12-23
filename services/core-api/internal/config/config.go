// Package config loads and validates core-api configuration from environment
// variables. Invalid configuration is a startup error: the service never runs
// with silently defaulted or partially parsed settings.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Environment names the deployment environment.
type Environment string

const (
	EnvLocal      Environment = "local"
	EnvCI         Environment = "ci"
	EnvStaging    Environment = "staging"
	EnvProduction Environment = "production"
)

// Config is the validated runtime configuration.
type Config struct {
	Env               Environment
	HTTPAddr          string
	LogLevel          slog.Level
	MaxBodyBytes      int64
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration
	ReadinessTimeout  time.Duration

	// ControlPlaneDatabaseURL is the runtime (least-privilege) connection to
	// the control-plane database. Required. Contains a credential: never log it.
	ControlPlaneDatabaseURL string
	// ControlPlaneMigrationURL is the schema-owner connection used only by the
	// `migrate` command. Optional for the server.
	ControlPlaneMigrationURL string
	// TenantClusterURL connects to the tenant cluster's maintenance database
	// as the provisioner role (CREATEDB, CREATEROLE; never a superuser),
	// without a password: it comes from the secret store. Optional; empty
	// disables tenant provisioning.
	TenantClusterURL   string
	DBMaxConns         int32
	DBStatementTimeout time.Duration

	// AdminSessionIdleTimeout ends a platform-admin session after inactivity;
	// AdminSessionMaxAge ends it regardless of activity (NIST SP 800-63B).
	AdminSessionIdleTimeout time.Duration
	AdminSessionMaxAge      time.Duration
	// OrgSessionIdleTimeout and OrgSessionMaxAge do the same for
	// organization sessions.
	OrgSessionIdleTimeout time.Duration
	OrgSessionMaxAge      time.Duration

	// MFAEncryptionKey (32 bytes, given base64-encoded) seals TOTP secrets
	// and keys recovery-code hashes. Required by the server, not by the
	// migrate and admin commands. Secret: never log it.
	MFAEncryptionKey []byte

	// WebAuthnRPID is the passkey relying-party id (the admin app's domain,
	// e.g. admin.example.com); empty disables passkeys. WebAuthnOrigins are
	// the exact origins the admin app is served from; each must be on the RP
	// ID's domain and use https (http only for localhost in local and ci).
	WebAuthnRPID    string
	WebAuthnOrigins []string

	// SecretStore selects where credentials come from: "" (environment,
	// local and ci only) or "openbao". With "openbao" the control-plane
	// database password and the MFA key are read from the store, so the
	// environment carries no credential (only file paths for the AppRole
	// credentials). Required in staging and production.
	SecretStore         string
	OpenBaoAddr         string
	OpenBaoMount        string
	OpenBaoRoleIDFile   string
	OpenBaoSecretIDFile string
	OpenBaoCAFile       string

	// ValkeyAddr (host:port) is the shared rate-limit store. Empty (local
	// and ci only) keeps limits in process. Required, with TLS, in staging
	// and production. Its password is read from the secret store.
	ValkeyAddr string
	ValkeyTLS  bool
}

// SecretStoreOpenBao selects OpenBao.
const SecretStoreOpenBao = "openbao"

// mfaKeyLen is the decoded length of CORE_API_MFA_ENCRYPTION_KEY.
const mfaKeyLen = 32

// LookupFunc returns the value of an environment variable and whether it is set.
// os.LookupEnv satisfies it; tests pass a map-backed function.
type LookupFunc func(key string) (string, bool)

const prefix = "CORE_API_"

// Load reads configuration using lookup. All problems are reported together.
func Load(lookup LookupFunc) (Config, error) {
	p := parser{lookup: lookup}

	cfg := Config{
		Env:               Environment(p.str("ENV", "local")),
		HTTPAddr:          p.str("HTTP_ADDR", ":8080"),
		LogLevel:          p.level("LOG_LEVEL", slog.LevelInfo),
		MaxBodyBytes:      p.int64("MAX_BODY_BYTES", 1<<20),
		ReadHeaderTimeout: p.duration("READ_HEADER_TIMEOUT", 5*time.Second),
		ReadTimeout:       p.duration("READ_TIMEOUT", 15*time.Second),
		WriteTimeout:      p.duration("WRITE_TIMEOUT", 30*time.Second),
		IdleTimeout:       p.duration("IDLE_TIMEOUT", 120*time.Second),
		ShutdownTimeout:   p.duration("SHUTDOWN_TIMEOUT", 20*time.Second),
		ReadinessTimeout:  p.duration("READINESS_TIMEOUT", 2*time.Second),

		ControlPlaneDatabaseURL:  p.str("CONTROL_PLANE_DATABASE_URL", ""),
		ControlPlaneMigrationURL: p.str("CONTROL_PLANE_MIGRATION_DATABASE_URL", ""),
		TenantClusterURL:         p.str("TENANT_CLUSTER_URL", ""),
		DBMaxConns:               int32(p.int64("DB_MAX_CONNS", 10)),
		DBStatementTimeout:       p.duration("DB_STATEMENT_TIMEOUT", 5*time.Second),

		AdminSessionIdleTimeout: p.duration("ADMIN_SESSION_IDLE_TIMEOUT", 30*time.Minute),
		AdminSessionMaxAge:      p.duration("ADMIN_SESSION_MAX_AGE", 12*time.Hour),
		OrgSessionIdleTimeout:   p.duration("ORG_SESSION_IDLE_TIMEOUT", 30*time.Minute),
		OrgSessionMaxAge:        p.duration("ORG_SESSION_MAX_AGE", 12*time.Hour),
	}

	if cfg.ControlPlaneDatabaseURL == "" {
		p.fail("CONTROL_PLANE_DATABASE_URL", "is required")
	} else if msg := validateDatabaseURL(cfg.ControlPlaneDatabaseURL, cfg.Env); msg != "" {
		p.fail("CONTROL_PLANE_DATABASE_URL", msg)
	}
	if cfg.ControlPlaneMigrationURL != "" {
		if msg := validateDatabaseURL(cfg.ControlPlaneMigrationURL, cfg.Env); msg != "" {
			p.fail("CONTROL_PLANE_MIGRATION_DATABASE_URL", msg)
		}
	}
	if cfg.DBMaxConns < 1 || cfg.DBMaxConns > 200 {
		p.fail("DB_MAX_CONNS", "must be between 1 and 200")
	}
	if cfg.DBStatementTimeout < 100*time.Millisecond || cfg.DBStatementTimeout > 5*time.Minute {
		p.fail("DB_STATEMENT_TIMEOUT", "must be between 100ms and 5m")
	}

	if cfg.AdminSessionIdleTimeout < time.Minute || cfg.AdminSessionIdleTimeout > time.Hour {
		p.fail("ADMIN_SESSION_IDLE_TIMEOUT", "must be between 1m and 1h")
	}
	if cfg.OrgSessionIdleTimeout < time.Minute || cfg.OrgSessionIdleTimeout > time.Hour {
		p.fail("ORG_SESSION_IDLE_TIMEOUT", "must be between 1m and 1h")
	}
	if v, ok := p.raw("MFA_ENCRYPTION_KEY"); ok {
		key, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(key) != mfaKeyLen {
			p.fail("MFA_ENCRYPTION_KEY", "must be 32 random bytes, base64-encoded (openssl rand -base64 32)")
		} else {
			cfg.MFAEncryptionKey = key
		}
	}
	cfg.WebAuthnRPID = strings.ToLower(p.str("WEBAUTHN_RP_ID", ""))
	if v := p.str("WEBAUTHN_ORIGINS", ""); v != "" {
		for _, o := range strings.Split(v, ",") {
			if o = strings.TrimSpace(o); o != "" {
				cfg.WebAuthnOrigins = append(cfg.WebAuthnOrigins, o)
			}
		}
	}
	if msg := validateWebAuthn(cfg.WebAuthnRPID, cfg.WebAuthnOrigins, cfg.Env); msg != "" {
		p.fail("WEBAUTHN_ORIGINS", msg)
	}

	cfg.SecretStore = p.str("SECRET_STORE", "")
	cfg.OpenBaoAddr = p.str("OPENBAO_ADDR", "")
	cfg.OpenBaoMount = p.str("OPENBAO_MOUNT", "secret")
	cfg.OpenBaoRoleIDFile = p.str("OPENBAO_ROLE_ID_FILE", "")
	cfg.OpenBaoSecretIDFile = p.str("OPENBAO_SECRET_ID_FILE", "")
	cfg.OpenBaoCAFile = p.str("OPENBAO_CA_FILE", "")
	p.secretStore(&cfg)
	cfg.ValkeyAddr = p.str("VALKEY_ADDR", "")
	cfg.ValkeyTLS = p.bool("VALKEY_TLS", false)
	p.valkey(&cfg)
	if cfg.TenantClusterURL != "" {
		if msg := validateDatabaseURL(cfg.TenantClusterURL, cfg.Env); msg != "" {
			p.fail("TENANT_CLUSTER_URL", msg)
		} else if cfg.SecretStore == "" {
			p.fail("TENANT_CLUSTER_URL", "requires CORE_API_SECRET_STORE: tenant credentials are kept in the secret store")
		} else if u, err := url.Parse(cfg.TenantClusterURL); err == nil && u.User != nil {
			if _, has := u.User.Password(); has {
				p.fail("TENANT_CLUSTER_URL", "must not contain a password; the provisioner password is read from the secret store")
			}
		}
	}
	if cfg.AdminSessionMaxAge < cfg.AdminSessionIdleTimeout || cfg.AdminSessionMaxAge > 24*time.Hour {
		p.fail("ADMIN_SESSION_MAX_AGE", "must be at least the idle timeout and at most 24h")
	}
	if cfg.OrgSessionMaxAge < cfg.OrgSessionIdleTimeout || cfg.OrgSessionMaxAge > 24*time.Hour {
		p.fail("ORG_SESSION_MAX_AGE", "must be at least the idle timeout and at most 24h")
	}

	switch cfg.Env {
	case EnvLocal, EnvCI, EnvStaging, EnvProduction:
	default:
		p.fail("ENV", fmt.Sprintf("must be one of local, ci, staging, production; got %q", cfg.Env))
	}
	if _, _, err := net.SplitHostPort(cfg.HTTPAddr); err != nil {
		p.fail("HTTP_ADDR", "must be host:port or :port")
	}
	if cfg.MaxBodyBytes < 1024 || cfg.MaxBodyBytes > 64<<20 {
		p.fail("MAX_BODY_BYTES", "must be between 1024 and 67108864")
	}
	for name, d := range map[string]time.Duration{
		"READ_HEADER_TIMEOUT": cfg.ReadHeaderTimeout,
		"READ_TIMEOUT":        cfg.ReadTimeout,
		"WRITE_TIMEOUT":       cfg.WriteTimeout,
		"IDLE_TIMEOUT":        cfg.IdleTimeout,
		"SHUTDOWN_TIMEOUT":    cfg.ShutdownTimeout,
		"READINESS_TIMEOUT":   cfg.ReadinessTimeout,
	} {
		if d <= 0 || d > 10*time.Minute {
			p.fail(name, "must be > 0 and <= 10m")
		}
	}
	if cfg.Env == EnvProduction && cfg.LogLevel < slog.LevelInfo {
		p.fail("LOG_LEVEL", "debug logging is not allowed in production")
	}

	if len(p.errs) > 0 {
		return Config{}, errors.Join(p.errs...)
	}
	return cfg, nil
}

// validateDatabaseURL checks shape and transport security without echoing the
// URL (it contains a password). Outside local and ci, TLS with certificate
// verification is mandatory.
func validateDatabaseURL(raw string, env Environment) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" || len(u.Path) < 2 {
		return "must be a postgres:// URL with host and database name"
	}
	if env == EnvStaging || env == EnvProduction {
		switch u.Query().Get("sslmode") {
		case "verify-full", "verify-ca":
		default:
			return "sslmode=verify-full (or verify-ca) is required outside local and ci"
		}
	}
	return ""
}

// validateWebAuthn checks the relying-party settings. Browsers only accept
// an RP ID that is the origin's host or a parent domain of it.
func validateWebAuthn(rpID string, origins []string, env Environment) string {
	if rpID == "" {
		if len(origins) > 0 {
			return "requires CORE_API_WEBAUTHN_RP_ID"
		}
		return ""
	}
	if len(rpID) > 253 || strings.HasPrefix(rpID, ".") || strings.HasSuffix(rpID, ".") ||
		strings.Trim(rpID, "abcdefghijklmnopqrstuvwxyz0123456789-.") != "" {
		return "CORE_API_WEBAUTHN_RP_ID must be a bare domain name such as admin.example.com"
	}
	if len(origins) == 0 {
		return "at least one origin is required when CORE_API_WEBAUTHN_RP_ID is set"
	}
	for _, o := range origins {
		u, err := url.Parse(o)
		if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Sprintf("%q must be a bare origin such as https://admin.example.com", o)
		}
		host := strings.ToLower(u.Hostname())
		if host != rpID && !strings.HasSuffix(host, "."+rpID) {
			return fmt.Sprintf("%q is not on the domain of CORE_API_WEBAUTHN_RP_ID", o)
		}
		local := (env == EnvLocal || env == EnvCI) && host == "localhost"
		if u.Scheme != "https" && !(u.Scheme == "http" && local) {
			return fmt.Sprintf("%q must use https (http is allowed only for localhost in local and ci)", o)
		}
	}
	return ""
}

// secretStore validates the secret-store settings. Outside local and ci a
// store is mandatory and the environment may hold no credential.
func (p *parser) secretStore(cfg *Config) {
	production := cfg.Env == EnvStaging || cfg.Env == EnvProduction
	switch cfg.SecretStore {
	case "":
		if production {
			p.fail("SECRET_STORE", "must be openbao outside local and ci (credentials never come from the environment there)")
		}
		return
	case SecretStoreOpenBao:
	default:
		p.fail("SECRET_STORE", "must be empty or openbao")
		return
	}
	u, err := url.Parse(cfg.OpenBaoAddr)
	switch {
	case cfg.OpenBaoAddr == "":
		p.fail("OPENBAO_ADDR", "is required with CORE_API_SECRET_STORE=openbao")
	case err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http"):
		p.fail("OPENBAO_ADDR", "must be an http(s) URL without credentials")
	case u.Scheme != "https" && production:
		p.fail("OPENBAO_ADDR", "must use https outside local and ci")
	}
	if strings.ContainsAny(cfg.OpenBaoMount, "/.") || cfg.OpenBaoMount == "" {
		p.fail("OPENBAO_MOUNT", "must be a single path segment")
	}
	if cfg.OpenBaoRoleIDFile == "" || cfg.OpenBaoSecretIDFile == "" {
		p.fail("OPENBAO_SECRET_ID_FILE", "CORE_API_OPENBAO_ROLE_ID_FILE and CORE_API_OPENBAO_SECRET_ID_FILE are required with openbao")
	}
	if len(cfg.MFAEncryptionKey) > 0 {
		p.fail("MFA_ENCRYPTION_KEY", "must not be set with a secret store; the key is read from it")
	}
	if u, err := url.Parse(cfg.ControlPlaneDatabaseURL); err == nil && u.User != nil {
		if _, has := u.User.Password(); has {
			p.fail("CONTROL_PLANE_DATABASE_URL", "must not contain a password with a secret store; the password is read from it")
		}
	}
}

// valkey validates the rate-limit store settings: shared limits are
// mandatory outside local and ci, over TLS.
func (p *parser) valkey(cfg *Config) {
	production := cfg.Env == EnvStaging || cfg.Env == EnvProduction
	if cfg.ValkeyAddr == "" {
		if production {
			p.fail("VALKEY_ADDR", "is required outside local and ci (rate limits must be shared by all instances)")
		}
		return
	}
	if host, port, err := net.SplitHostPort(cfg.ValkeyAddr); err != nil || host == "" || port == "" || strings.Contains(cfg.ValkeyAddr, "@") {
		p.fail("VALKEY_ADDR", "must be host:port")
	}
	if production && !cfg.ValkeyTLS {
		p.fail("VALKEY_TLS", "must be true outside local and ci")
	}
}

type parser struct {
	lookup LookupFunc
	errs   []error
}

func (p *parser) fail(key, msg string) {
	p.errs = append(p.errs, fmt.Errorf("%s%s: %s", prefix, key, msg))
}

func (p *parser) raw(key string) (string, bool) {
	v, ok := p.lookup(prefix + key)
	v = strings.TrimSpace(v)
	return v, ok && v != ""
}

func (p *parser) str(key, def string) string {
	if v, ok := p.raw(key); ok {
		return v
	}
	return def
}

func (p *parser) bool(key string, def bool) bool {
	v, ok := p.raw(key)
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		p.fail(key, "must be true or false")
		return def
	}
	return b
}

func (p *parser) int64(key string, def int64) int64 {
	v, ok := p.raw(key)
	if !ok {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		p.fail(key, "must be an integer")
		return def
	}
	return n
}

func (p *parser) duration(key string, def time.Duration) time.Duration {
	v, ok := p.raw(key)
	if !ok {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		p.fail(key, "must be a Go duration such as 5s or 2m")
		return def
	}
	return d
}

func (p *parser) level(key string, def slog.Level) slog.Level {
	v, ok := p.raw(key)
	if !ok {
		return def
	}
	var l slog.Level
	if err := l.UnmarshalText([]byte(v)); err != nil {
		p.fail(key, "must be debug, info, warn or error")
		return def
	}
	return l
}
