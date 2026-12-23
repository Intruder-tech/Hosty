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
	// AuthAt is when the session's second factor was proved, on this
	// server's clock (zero below aal 2). An aal 2 session is created only
	// by stepUpSession, after a second factor, so it is the session's
	// creation time; touchSession measures its age on the database clock.
	AuthAt time.Time
	// MFAEnrolled is set by Login and the session endpoint; Authenticate
	// leaves it false.
	MFAEnrolled     bool
	PasskeyEnrolled bool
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

// sessionSpec describes a session to insert.
type sessionSpec struct {
	adminID   string
	tokenHash []byte
	aal       int
	idle      time.Duration
	maxAge    time.Duration
	ip        netip.Addr
	userAgent string
}

// insertSession adds a session. Expiry uses database time so every instance
// agrees on it.
func insertSession(ctx context.Context, db Execer, sp sessionSpec) (Session, error) {
	var ipArg any
	if sp.ip.IsValid() {
		ipArg = sp.ip.String()
	}
	ua := clipUserAgent(sp.userAgent)
	var ses Session
	err := db.QueryRow(ctx, `
		INSERT INTO platform_admin_sessions
		    (admin_id, token_hash, aal, idle_expires_at, expires_at, client_ip, user_agent)
		VALUES ($1, $2, $3, now() + make_interval(secs => $4), now() + make_interval(secs => $5), $6::inet, NULLIF($7, ''))
		RETURNING id::text, admin_id::text, aal, expires_at`,
		sp.adminID, sp.tokenHash, sp.aal, sp.idle.Seconds(), sp.maxAge.Seconds(), ipArg, ua).
		Scan(&ses.ID, &ses.AdminID, &ses.AAL, &ses.ExpiresAt)
	return ses, err
}

// createSession opens a password-only (aal 1) session.
func (s store) createSession(ctx context.Context, sp sessionSpec) (Session, error) {
	sp.aal = 1
	return insertSession(ctx, s.pool, sp)
}

// stepUpSession replaces a live session with a new aal 2 session and records
// the completed sign-in. The old token stops working, so a token observed
// before multi-factor verification is worthless afterwards.
func stepUpSession(ctx context.Context, tx Execer, oldID string, sp sessionSpec) (Session, error) {
	var adminID string
	err := tx.QueryRow(ctx, `
		UPDATE platform_admin_sessions SET revoked_at = now()
		 WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()
		RETURNING admin_id::text`, oldID).Scan(&adminID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, errNoRows
	}
	if err != nil {
		return Session{}, err
	}
	if adminID != sp.adminID {
		return Session{}, errors.New("identity: session belongs to another admin")
	}
	sp.aal = 2
	ses, err := insertSession(ctx, tx, sp)
	if err != nil {
		return Session{}, err
	}
	_, err = tx.Exec(ctx, `UPDATE platform_admins SET last_login_at = now() WHERE id = $1`, sp.adminID)
	return ses, err
}

// touchSession validates a session and slides its idle expiry in one
// statement. It matches only live sessions of active admins.
func (s store) touchSession(ctx context.Context, tokenHash []byte, idle time.Duration) (Session, error) {
	var ses Session
	var authAgeMs *int64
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
		RETURNING s.id::text, s.admin_id::text, a.email, s.aal, s.expires_at,
		          CASE WHEN s.aal = 2 THEN (extract(epoch FROM now() - s.created_at) * 1000)::bigint END`,
		tokenHash, idle.Seconds()).
		Scan(&ses.ID, &ses.AdminID, &ses.Email, &ses.AAL, &ses.ExpiresAt, &authAgeMs)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, errNoRows
	}
	if err == nil && authAgeMs != nil {
		ses.AuthAt = time.Now().Add(-time.Duration(*authAgeMs) * time.Millisecond)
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
