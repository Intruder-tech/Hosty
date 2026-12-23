// Command core-api runs the platform core HTTP API.
//
// Usage:
//
//	core-api              start the server
//	core-api healthcheck  probe the local /healthz endpoint (container HEALTHCHECK)
//	core-api migrate      apply control-plane migrations (schema-owner URL)
//	core-api admin <create|set-password|disable|enable|reset-mfa> -email <address>
//	                      manage platform admins (schema-owner URL); create and
//	                      set-password read the password from the first line of stdin;
//	                      reset-mfa removes the admin's authenticator and recovery codes
package main

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver

	"github.com/Intruder-tech/Hosty/services/core-api/internal/app"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/identity"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/migrate"
	"github.com/Intruder-tech/Hosty/services/core-api/migrations"
)

func main() {
	cfg, err := config.Load(os.LookupEnv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid configuration:\n%v\n", err)
		os.Exit(2)
	}

	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck(cfg))
	}

	logger := app.NewLogger(os.Stdout, cfg)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(os.Args) > 1 && os.Args[1] == "migrate" {
		os.Exit(runMigrate(ctx, cfg, logger))
	}
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		os.Exit(runAdmin(ctx, cfg, os.Args[2:], os.Stdin, logger))
	}
	if len(os.Args) > 1 {
		fmt.Fprintf(os.Stderr, "unknown command %q (want: healthcheck, migrate, admin, or none)\n", os.Args[1])
		os.Exit(2)
	}

	if err := app.Run(ctx, cfg, logger); err != nil {
		logger.Error("core-api stopped with error", "error", err.Error())
		os.Exit(1)
	}
}

// runMigrate applies control-plane migrations using the schema-owner URL.
func runMigrate(ctx context.Context, cfg config.Config, logger *slog.Logger) int {
	if cfg.ControlPlaneMigrationURL == "" {
		logger.Error("CORE_API_CONTROL_PLANE_MIGRATION_DATABASE_URL is required for migrate")
		return 2
	}
	db, err := sql.Open("pgx", cfg.ControlPlaneMigrationURL)
	if err != nil {
		logger.Error("open migration connection failed")
		return 1
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	res, err := migrate.Up(ctx, db, migrations.ControlPlane(), logger)
	if err != nil {
		logger.Error("control-plane migration failed", "error", err.Error())
		return 1
	}
	logger.Info("control-plane migrations complete", "applied", len(res.Applied), "version", res.Version)
	return 0
}

// runAdmin manages platform-admin accounts as the schema owner. The password
// is read from stdin, never from flags, so it stays out of shell history and
// process listings.
func runAdmin(ctx context.Context, cfg config.Config, args []string, stdin io.Reader, logger *slog.Logger) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: core-api admin <create|set-password|disable|enable|reset-mfa> -email <address>")
		return 2
	}
	action := args[0]
	fs := flag.NewFlagSet("admin "+action, flag.ContinueOnError)
	email := fs.String("email", "", "admin email address")
	if err := fs.Parse(args[1:]); err != nil || *email == "" || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: core-api admin <create|set-password|disable|enable|reset-mfa> -email <address>")
		return 2
	}
	if cfg.ControlPlaneMigrationURL == "" {
		logger.Error("CORE_API_CONTROL_PLANE_MIGRATION_DATABASE_URL is required for admin")
		return 2
	}

	var password string
	if action == "create" || action == "set-password" {
		line, err := bufio.NewReader(io.LimitReader(stdin, identity.MaxPasswordLen+2)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			logger.Error("read password from stdin failed")
			return 1
		}
		password = strings.TrimRight(line, "\r\n")
		if err := identity.CheckPolicy(password); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			return 2
		}
	}

	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	conn, err := pgx.Connect(ctx, cfg.ControlPlaneMigrationURL)
	if err != nil {
		logger.Error("connect to control plane failed")
		return 1
	}
	defer conn.Close(context.WithoutCancel(ctx))

	h := identity.NewHasher(identity.DefaultArgon2Params, 1)
	switch action {
	case "create":
		var id string
		if id, err = identity.CreateAdmin(ctx, conn, h, *email, password); err == nil {
			logger.Info("platform admin created", "admin_id", id)
		}
	case "set-password":
		if err = identity.SetAdminPassword(ctx, conn, h, *email, password); err == nil {
			logger.Info("platform admin password set; sessions revoked")
		}
	case "reset-mfa":
		if err = identity.ResetAdminMFA(ctx, conn, *email); err == nil {
			logger.Info("platform admin MFA reset; sessions revoked")
		}
	case "disable", "enable":
		if err = identity.SetAdminStatus(ctx, conn, *email, action == "enable"); err == nil {
			logger.Info("platform admin status changed; sessions revoked", "status", action+"d")
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown admin action %q\n", action)
		return 2
	}
	switch {
	case errors.Is(err, identity.ErrAdminExists), errors.Is(err, identity.ErrAdminNotFound), errors.Is(err, identity.ErrInvalidEmail):
		fmt.Fprintln(os.Stderr, err.Error())
		return 2
	case err != nil:
		logger.Error("admin command failed", "error", err.Error())
		return 1
	}
	return 0
}

// healthcheck returns 0 when the local server answers /healthz with 200.
func healthcheck(cfg config.Config) int {
	_, port, err := net.SplitHostPort(cfg.HTTPAddr)
	if err != nil {
		return 1
	}
	client := http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
