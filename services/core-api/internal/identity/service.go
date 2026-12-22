package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Errors returned to handlers. They carry no detail about which check failed.
var (
	ErrInvalidCredentials = errors.New("identity: invalid credentials")
	ErrThrottled          = errors.New("identity: too many failed attempts")
	ErrUnauthenticated    = errors.New("identity: not authenticated")
)

// Login throttling (in-process; distributed limits arrive in unit 1.10).
const (
	emailFailures   = 5
	ipFailures      = 20
	loginWindow     = 15 * time.Minute
	limiterMaxKeys  = 10000
	hashConcurrency = 4
)

// Options configure a Service.
type Options struct {
	IdleTimeout time.Duration
	MaxAge      time.Duration
	Argon2      Argon2Params // zero value selects DefaultArgon2Params
}

// Service authenticates platform administrators and manages their sessions.
type Service struct {
	store     store
	hasher    *Hasher
	byEmail   *FailureLimiter
	byIP      *FailureLimiter
	dummyHash string
	opts      Options
	logger    *slog.Logger
}

// NewService builds a Service over the runtime-role pool.
func NewService(ctx context.Context, pool *pgxpool.Pool, opts Options, logger *slog.Logger) (*Service, error) {
	if opts.Argon2 == (Argon2Params{}) {
		opts.Argon2 = DefaultArgon2Params
	}
	h := NewHasher(opts.Argon2, hashConcurrency)
	// Unknown or disabled accounts are verified against this hash so their
	// response time matches that of a wrong password.
	dummy, err := h.Hash(ctx, "dummy-password-for-timing-equalization")
	if err != nil {
		return nil, fmt.Errorf("identity: dummy hash: %w", err)
	}
	return &Service{
		store:     store{pool: pool},
		hasher:    h,
		byEmail:   NewFailureLimiter(emailFailures, loginWindow, limiterMaxKeys),
		byIP:      NewFailureLimiter(ipFailures, loginWindow, limiterMaxKeys),
		dummyHash: dummy,
		opts:      opts,
		logger:    logger,
	}, nil
}

// NormalizeEmail lowercases and trims an address; it does not validate it.
func NormalizeEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

// Login verifies credentials and opens a session. It returns the session
// token, which the caller hands to the client and must never log.
func (s *Service) Login(ctx context.Context, email, password string, ip netip.Addr, userAgent string) (string, Session, error) {
	email = NormalizeEmail(email)
	emailKey, ipKey := "email:"+email, "ip:"+ip.String()
	if s.byIP.Blocked(ipKey) || s.byEmail.Blocked(emailKey) {
		s.logger.WarnContext(ctx, "platform admin login throttled")
		return "", Session{}, ErrThrottled
	}

	fail := func(reason string) (string, Session, error) {
		s.byEmail.Fail(emailKey)
		s.byIP.Fail(ipKey)
		s.logger.InfoContext(ctx, "platform admin login failed", "reason", reason)
		return "", Session{}, ErrInvalidCredentials
	}

	if len(email) > 254 || len(password) > MaxPasswordLen {
		return fail("input_too_long")
	}

	admin, err := s.store.adminByEmail(ctx, email)
	switch {
	case errors.Is(err, errNoRows):
		_, _ = s.hasher.Verify(ctx, s.dummyHash, password)
		return fail("unknown_account")
	case err != nil:
		return "", Session{}, fmt.Errorf("identity: lookup admin: %w", err)
	}

	ok, err := s.hasher.Verify(ctx, admin.PasswordHash, password)
	if err != nil {
		if ctx.Err() != nil {
			return "", Session{}, ctx.Err()
		}
		s.logger.ErrorContext(ctx, "stored password hash unreadable", "admin_id", admin.ID)
		return fail("bad_stored_hash")
	}
	if !ok {
		return fail("wrong_password")
	}
	if !admin.Active {
		return fail("account_disabled")
	}

	if s.hasher.NeedsRehash(admin.PasswordHash) {
		if h, err := s.hasher.Hash(ctx, password); err == nil {
			if err := s.store.updatePasswordHash(ctx, admin.ID, h); err != nil {
				s.logger.WarnContext(ctx, "password rehash not saved", "admin_id", admin.ID)
			}
		}
	}

	tok, tokHash, err := newToken()
	if err != nil {
		return "", Session{}, err
	}
	ses, err := s.store.createSession(ctx, admin.ID, tokHash, 1, s.opts.IdleTimeout, s.opts.MaxAge, ip, userAgent)
	if err != nil {
		return "", Session{}, fmt.Errorf("identity: create session: %w", err)
	}
	ses.Email = admin.Email
	s.byEmail.Reset(emailKey)
	s.logger.InfoContext(ctx, "platform admin login succeeded", "admin_id", admin.ID, "session_id", ses.ID)
	return tok, ses, nil
}

// Authenticate resolves a session token, extending its idle expiry.
func (s *Service) Authenticate(ctx context.Context, token string) (Session, error) {
	if !validTokenShape(token) {
		return Session{}, ErrUnauthenticated
	}
	ses, err := s.store.touchSession(ctx, hashToken(token), s.opts.IdleTimeout)
	if errors.Is(err, errNoRows) {
		return Session{}, ErrUnauthenticated
	}
	if err != nil {
		return Session{}, fmt.Errorf("identity: authenticate: %w", err)
	}
	return ses, nil
}

// Logout revokes one session.
func (s *Service) Logout(ctx context.Context, ses Session) error {
	if err := s.store.revokeSession(ctx, ses.ID); err != nil {
		return fmt.Errorf("identity: revoke session: %w", err)
	}
	s.logger.InfoContext(ctx, "platform admin logout", "admin_id", ses.AdminID, "session_id", ses.ID)
	return nil
}

// LogoutAll revokes every session of the session's admin.
func (s *Service) LogoutAll(ctx context.Context, ses Session) error {
	n, err := s.store.revokeAllSessions(ctx, ses.AdminID)
	if err != nil {
		return fmt.Errorf("identity: revoke sessions: %w", err)
	}
	s.logger.InfoContext(ctx, "platform admin logout all", "admin_id", ses.AdminID, "revoked", n)
	return nil
}
