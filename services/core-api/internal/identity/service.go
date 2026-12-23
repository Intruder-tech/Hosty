package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/ratelimit"
)

// Errors returned to handlers. They carry no detail about which check failed.
var (
	ErrInvalidCredentials = errors.New("identity: invalid credentials")
	ErrThrottled          = errors.New("identity: too many failed attempts")
	ErrUnauthenticated    = errors.New("identity: not authenticated")
	ErrMFARequired        = errors.New("identity: multi-factor authentication required")
	ErrMFAEnrolled        = errors.New("identity: an authenticator is already enrolled")
	ErrMFANotEnrolled     = errors.New("identity: no authenticator enrolled")
	ErrInvalidCode        = errors.New("identity: invalid verification code")
	ErrMFALocked          = errors.New("identity: authenticator locked after repeated failures")
)

// Failure lockouts, shared by every instance through the rate limiter's
// store (Valkey) and failing closed when it is unavailable: per email and
// per client address for passwords, per admin for second factors.
var (
	emailLockout = ratelimit.Lockout{Name: "admin-login-email", Max: 5, Window: 15 * time.Minute}
	ipLockout    = ratelimit.Lockout{Name: "admin-login-ip", Max: 20, Window: 15 * time.Minute}
	mfaLockout   = ratelimit.Lockout{Name: "admin-mfa", Max: 5, Window: 15 * time.Minute}
)

const hashConcurrency = 4

// Multi-factor limits. A password-only (aal 1) session exists only to
// complete MFA, so it is short-lived. TOTP locks after totpLockout
// consecutive failures (persisted, so restarts do not reset it; NIST SP
// 800-63B allows at most 100); a recovery code or an operator reset unlocks it.
const (
	totpLockout   = 10
	pendingIdle   = 5 * time.Minute
	pendingMaxAge = 10 * time.Minute
)

// Options configure a Service.
type Options struct {
	IdleTimeout time.Duration
	MaxAge      time.Duration
	Argon2      Argon2Params // zero value selects DefaultArgon2Params
	// MFAKey (MFAKeyLen bytes) seals TOTP secrets and keys recovery-code
	// hashes. Required. Secret: never log it.
	MFAKey []byte
	// WebAuthnRPID and WebAuthnOrigins configure passkeys; an empty RP ID
	// disables them.
	WebAuthnRPID    string
	WebAuthnOrigins []string
	// Limits keeps the failure lockouts (a *ratelimit.Limiter); nil keeps
	// them in process (tests, and local and ci without Valkey).
	Limits Lockouts
}

// Lockouts counts failures; *ratelimit.Limiter implements it. Errors wrap
// ratelimit.ErrUnavailable when the store cannot answer.
type Lockouts interface {
	Blocked(ctx context.Context, lo ratelimit.Lockout, key string) (bool, error)
	Fail(ctx context.Context, lo ratelimit.Lockout, key string) error
	Reset(ctx context.Context, lo ratelimit.Lockout, key string) error
}

// Service authenticates platform administrators and manages their sessions.
type Service struct {
	store     store
	hasher    *Hasher
	limits    Lockouts
	keys      *mfaKeys
	wa        *webauthn.WebAuthn // nil when passkeys are not configured
	rpID      string
	dummyHash string
	opts      Options
	logger    *slog.Logger
	audit     *audit.Recorder
	now       func() time.Time // TOTP clock; replaced in tests
}

// NewService builds a Service over the runtime-role pool.
func NewService(ctx context.Context, pool *pgxpool.Pool, opts Options, logger *slog.Logger) (*Service, error) {
	if opts.Argon2 == (Argon2Params{}) {
		opts.Argon2 = DefaultArgon2Params
	}
	keys, err := newMFAKeys(opts.MFAKey)
	if err != nil {
		return nil, err
	}
	wa, err := newWebAuthn(opts.WebAuthnRPID, opts.WebAuthnOrigins)
	if err != nil {
		return nil, fmt.Errorf("identity: webauthn config: %w", err)
	}
	var limits Lockouts = ratelimit.New(nil, logger)
	if opts.Limits != nil {
		limits = opts.Limits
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
		limits:    limits,
		keys:      keys,
		wa:        wa,
		rpID:      opts.WebAuthnRPID,
		dummyHash: dummy,
		opts:      opts,
		logger:    logger,
		audit:     audit.NewRecorder(pool, logger),
		now:       time.Now,
	}, nil
}

// NormalizeEmail lowercases and trims an address; it does not validate it.
func NormalizeEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

// Login verifies the password and opens a short-lived aal 1 session, which
// can only be used to enroll or verify a second factor. It returns the
// session token, which the caller hands to the client and must never log.
func (s *Service) Login(ctx context.Context, email, password string, ip netip.Addr, userAgent string) (string, Session, error) {
	email = NormalizeEmail(email)
	ipKey := ip.String()
	if err := s.throttled(ctx, lockCheck{ipLockout, ipKey}, lockCheck{emailLockout, email}); err != nil {
		if errors.Is(err, ErrThrottled) {
			s.logger.WarnContext(ctx, "platform admin login throttled")
		}
		return "", Session{}, err
	}

	// fail records every failed login, also for unknown accounts, so the
	// audit write cannot reveal whether an account exists by its timing. A
	// failure that cannot be counted is reported as unavailable, never as a
	// plain wrong password, so lockouts cannot be bypassed.
	fail := func(reason, adminID string) (string, Session, error) {
		counted := errors.Join(s.limits.Fail(ctx, emailLockout, email), s.limits.Fail(ctx, ipLockout, ipKey))
		s.logger.InfoContext(ctx, "platform admin login failed", "reason", reason)
		s.record(ctx, audit.Entry{
			ActorType: audit.ActorAnonymous, Action: "identity.login.failed", Outcome: audit.Failure,
			TargetType: "platform_admin", TargetID: adminID, IP: ipString(ip),
			Details: map[string]string{"reason": reason},
		})
		if counted != nil {
			return "", Session{}, fmt.Errorf("identity: count failed login: %w", counted)
		}
		return "", Session{}, ErrInvalidCredentials
	}

	if len(email) > 254 || len(password) > MaxPasswordLen {
		return fail("input_too_long", "")
	}

	admin, err := s.store.adminByEmail(ctx, email)
	switch {
	case errors.Is(err, errNoRows):
		_, _ = s.hasher.Verify(ctx, s.dummyHash, password)
		return fail("unknown_account", "")
	case err != nil:
		return "", Session{}, fmt.Errorf("identity: lookup admin: %w", err)
	}

	ok, err := s.hasher.Verify(ctx, admin.PasswordHash, password)
	if err != nil {
		if ctx.Err() != nil {
			return "", Session{}, ctx.Err()
		}
		s.logger.ErrorContext(ctx, "stored password hash unreadable", "admin_id", admin.ID)
		return fail("bad_stored_hash", admin.ID)
	}
	if !ok {
		return fail("wrong_password", admin.ID)
	}
	if !admin.Active {
		return fail("account_disabled", admin.ID)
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
	ses, err := s.store.createSession(ctx, sessionSpec{
		adminID: admin.ID, tokenHash: tokHash,
		idle: min(pendingIdle, s.opts.IdleTimeout), maxAge: min(pendingMaxAge, s.opts.MaxAge),
		ip: ip, userAgent: userAgent,
	})
	if err != nil {
		return "", Session{}, fmt.Errorf("identity: create session: %w", err)
	}
	ses.Email = admin.Email
	s.resetLockout(ctx, emailLockout, email)
	s.logger.InfoContext(ctx, "platform admin password accepted; MFA pending", "admin_id", admin.ID, "session_id", ses.ID)
	s.record(ctx, adminEvent(ses, "identity.login.password_accepted", audit.Success, ip, nil))
	return tok, ses, nil
}

// lockCheck names one lockout and the key it is checked for.
type lockCheck struct {
	lo  ratelimit.Lockout
	key string
}

// throttled returns ErrThrottled when one of the lockouts is exhausted, and
// wraps ratelimit.ErrUnavailable when the store cannot answer.
func (s *Service) throttled(ctx context.Context, checks ...lockCheck) error {
	return throttledBy(ctx, s.limits, checks...)
}

func throttledBy(ctx context.Context, limits Lockouts, checks ...lockCheck) error {
	for _, c := range checks {
		blocked, err := limits.Blocked(ctx, c.lo, c.key)
		if err != nil {
			return fmt.Errorf("identity: lockout check: %w", err)
		}
		if blocked {
			return ErrThrottled
		}
	}
	return nil
}

// resetLockout clears a lockout after a success; a failure only leaves the
// earlier failures counted until the window ends.
func (s *Service) resetLockout(ctx context.Context, lo ratelimit.Lockout, key string) {
	if err := s.limits.Reset(ctx, lo, key); err != nil {
		s.logger.WarnContext(ctx, "lockout reset failed", "lockout", lo.Name, "error", err.Error())
	}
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
	s.record(ctx, adminEvent(ses, "identity.session.logout", audit.Success, netip.Addr{}, nil))
	return nil
}

// LogoutAll revokes every session of the session's admin.
func (s *Service) LogoutAll(ctx context.Context, ses Session) error {
	n, err := s.store.revokeAllSessions(ctx, ses.AdminID)
	if err != nil {
		return fmt.Errorf("identity: revoke sessions: %w", err)
	}
	s.logger.InfoContext(ctx, "platform admin logout all", "admin_id", ses.AdminID, "revoked", n)
	s.record(ctx, adminEvent(ses, "identity.session.logout_all", audit.Success, netip.Addr{},
		map[string]string{"revoked": strconv.FormatInt(n, 10)}))
	return nil
}
