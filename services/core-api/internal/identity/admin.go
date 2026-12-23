package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Account administration. These functions run as the schema-owner role (the
// `core-api admin` command); the runtime role lacks the privileges for them.

// Errors returned by account administration.
var (
	ErrAdminExists   = errors.New("identity: admin with this email already exists")
	ErrAdminNotFound = errors.New("identity: admin not found")
	ErrInvalidEmail  = errors.New("identity: invalid email address")
)

// Execer is satisfied by *pgx.Conn, *pgxpool.Pool and pgx.Tx.
type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func validEmail(email string) bool {
	if len(email) < 3 || len(email) > 254 {
		return false
	}
	at := -1
	for i := 0; i < len(email); i++ {
		c := email[i]
		if c <= ' ' || c >= 0x7f {
			return false
		}
		if c == '@' {
			if at >= 0 {
				return false
			}
			at = i
		}
	}
	return at > 0 && at < len(email)-1
}

// CreateAdmin adds an active platform admin and returns its id.
func CreateAdmin(ctx context.Context, db Execer, h *Hasher, email, password string) (string, error) {
	email = NormalizeEmail(email)
	if !validEmail(email) {
		return "", ErrInvalidEmail
	}
	if err := CheckPolicy(password); err != nil {
		return "", err
	}
	hash, err := h.Hash(ctx, password)
	if err != nil {
		return "", err
	}
	var id string
	err = db.QueryRow(ctx,
		`INSERT INTO platform_admins (email, password_hash) VALUES ($1, $2) RETURNING id::text`, email, hash).Scan(&id)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return "", ErrAdminExists
	}
	if err != nil {
		return "", fmt.Errorf("identity: create admin: %w", err)
	}
	return id, nil
}

// SetAdminPassword replaces the password and revokes every open session.
func SetAdminPassword(ctx context.Context, db Execer, h *Hasher, email, password string) error {
	if err := CheckPolicy(password); err != nil {
		return err
	}
	hash, err := h.Hash(ctx, password)
	if err != nil {
		return err
	}
	return updateAndRevoke(ctx, db, email,
		`UPDATE platform_admins SET password_hash = $2, updated_at = now() WHERE email = $1 RETURNING id`, hash)
}

// SetAdminStatus enables or disables an admin; disabling revokes sessions.
func SetAdminStatus(ctx context.Context, db Execer, email string, active bool) error {
	status := "disabled"
	if active {
		status = "active"
	}
	return updateAndRevoke(ctx, db, email,
		`UPDATE platform_admins SET status = $2, updated_at = now() WHERE email = $1 RETURNING id`, status)
}

// Beginner is satisfied by *pgx.Conn and *pgxpool.Pool.
type Beginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// ResetAdminMFA removes the admin's authenticator, recovery codes and
// passkeys and revokes every session, so the admin must sign in and enroll again. Use it
// when an authenticator is lost; verify the admin's identity out of band first.
func ResetAdminMFA(ctx context.Context, db Beginner, email string) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(ctx, `SELECT id FROM platform_admins WHERE email = $1 FOR UPDATE`, NormalizeEmail(email)).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAdminNotFound
		}
		if err != nil {
			return fmt.Errorf("identity: find admin: %w", err)
		}
		for _, stmt := range []string{
			`DELETE FROM platform_admin_totp WHERE admin_id = $1`,
			`DELETE FROM platform_admin_recovery_codes WHERE admin_id = $1`,
			`DELETE FROM platform_admin_passkeys WHERE admin_id = $1`,
			`UPDATE platform_admin_sessions SET revoked_at = now() WHERE admin_id = $1 AND revoked_at IS NULL`,
		} {
			if _, err := tx.Exec(ctx, stmt, id); err != nil {
				return fmt.Errorf("identity: reset mfa: %w", err)
			}
		}
		return nil
	})
}

func updateAndRevoke(ctx context.Context, db Execer, email, update string, arg string) error {
	var id string
	err := db.QueryRow(ctx, update, NormalizeEmail(email), arg).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrAdminNotFound
	}
	if err != nil {
		return fmt.Errorf("identity: update admin: %w", err)
	}
	if _, err := db.Exec(ctx,
		`UPDATE platform_admin_sessions SET revoked_at = now() WHERE admin_id = $1 AND revoked_at IS NULL`, id); err != nil {
		return fmt.Errorf("identity: revoke sessions: %w", err)
	}
	return nil
}
