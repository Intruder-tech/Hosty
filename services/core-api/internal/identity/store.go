package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// tokenBytes is the session token entropy (256 bits).
const tokenBytes = 32

// errNoRows is returned by store lookups that match nothing.
var errNoRows = errors.New("identity: not found")

// newToken returns a random URL-safe session token and its SHA-256 digest.
// Only the digest is stored, so a database read does not yield usable tokens.
func newToken() (string, []byte, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", nil, fmt.Errorf("identity: token: %w", err)
	}
	tok := base64.RawURLEncoding.EncodeToString(b)
	return tok, hashToken(tok), nil
}

func hashToken(tok string) []byte {
	sum := sha256.Sum256([]byte(tok))
	return sum[:]
}

// validTokenShape rejects values that cannot be a token before any DB work.
func validTokenShape(tok string) bool {
	if len(tok) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(tok)
	return err == nil
}

type adminRecord struct {
	ID           string
	Email        string
	PasswordHash string
	Active       bool
}

// Session is an authenticated platform-admin session.
type Session struct {
	ID        string
	AdminID   string
	Email     string
	AAL       int
	ExpiresAt time.Time
}

// store holds the runtime-role queries. Every statement here must be allowed
// by the GRANTs in migration 00002; the integration tests run as that role.
type store struct{ pool *pgxpool.Pool }

func (s store) adminByEmail(ctx context.Context, email string) (adminRecord, error) {
	var a adminRecord
	var status string
	err := s.pool.QueryRow(ctx,
		`SELECT id::text, email, password_hash, status FROM platform_admins WHERE email = $1`, email).
		Scan(&a.ID, &a.Email, &a.PasswordHash, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return adminRecord{}, errNoRows
	}
	a.Active = status == "active"
	return a, err
}

func (s store) updatePasswordHash(ctx context.Context, adminID, hash string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE platform_admins SET password_hash = $2, updated_at = now() WHERE id = $1`, adminID, hash)
	return err
}

// createSession inserts a session and records the login. Expiry uses database
// time so every instance agrees on it.
func (s store) createSession(ctx context.Context, adminID string, tokenHash []byte, aal int,
	idle, maxAge time.Duration, ip netip.Addr, userAgent string) (Session, error) {
	var ipArg any
	if ip.IsValid() {
		ipArg = ip.String()
	}
	if len(userAgent) > 512 {
		userAgent = userAgent[:512]
	}
	var ses Session
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO platform_admin_sessions
			    (admin_id, token_hash, aal, idle_expires_at, expires_at, client_ip, user_agent)
			VALUES ($1, $2, $3, now() + make_interval(secs => $4), now() + make_interval(secs => $5), $6::inet, NULLIF($7, ''))
			RETURNING id::text, admin_id::text, aal, expires_at`,
			adminID, tokenHash, aal, idle.Seconds(), maxAge.Seconds(), ipArg, userAgent).
			Scan(&ses.ID, &ses.AdminID, &ses.AAL, &ses.ExpiresAt); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE platform_admins SET last_login_at = now() WHERE id = $1`, adminID)
		return err
	})
	return ses, err
}

// touchSession validates a session and slides its idle expiry in one
// statement. It matches only live sessions of active admins.
func (s store) touchSession(ctx context.Context, tokenHash []byte, idle time.Duration) (Session, error) {
	var ses Session
	err := s.pool.QueryRow(ctx, `
		UPDATE platform_admin_sessions AS s
		   SET last_seen_at = now(),
		       idle_expires_at = least(now() + make_interval(secs => $2), s.expires_at)
		  FROM platform_admins AS a
		 WHERE s.token_hash = $1
		   AND a.id = s.admin_id
		   AND a.status = 'active'
		   AND s.revoked_at IS NULL
		   AND s.idle_expires_at > now()
		   AND s.expires_at > now()
		RETURNING s.id::text, s.admin_id::text, a.email, s.aal, s.expires_at`,
		tokenHash, idle.Seconds()).
		Scan(&ses.ID, &ses.AdminID, &ses.Email, &ses.AAL, &ses.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, errNoRows
	}
	return ses, err
}

func (s store) revokeSession(ctx context.Context, sessionID string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE platform_admin_sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, sessionID)
	return err
}

func (s store) revokeAllSessions(ctx context.Context, adminID string) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE platform_admin_sessions SET revoked_at = now() WHERE admin_id = $1 AND revoked_at IS NULL`, adminID)
	return tag.RowsAffected(), err
}
