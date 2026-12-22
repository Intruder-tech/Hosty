// Package config loads and validates core-api configuration from environment
// variables. Invalid configuration is a startup error: the service never runs
// with silently defaulted or partially parsed settings.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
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
}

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
