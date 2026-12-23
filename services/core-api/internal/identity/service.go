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

// Login throttling (in-process; distributed limits arrive in unit 1.10).
const (
	emailFailures   = 5
	ipFailures      = 20
	loginWindow     = 15 * time.Minute
	limiterMaxKeys  = 10000
	hashConcurrency = 4
)

// Multi-factor limits. A password-only (aal 1) session exists only to
// complete MFA, so it is short-lived. TOTP locks after totpLockout
// consecutive failures (persisted, so restarts do not reset it; NIST SP
// 800-63B allows at most 100); a recovery code or an operator reset unlocks it.
const (
	mfaFailures   = 5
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
}

// Service authenticates platform administrators and manages their sessions.
type Service struct {
	store     store
	hasher    *Hasher
	byEmail   *FailureLimiter
	byIP      *FailureLimiter
	byMFA     *FailureLimiter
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
		byMFA:     NewFailureLimiter(mfaFailures, loginWindow, limiterMaxKeys),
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
	emailKey, ipKey := "email:"+email, "ip:"+ip.String()
	if s.byIP.Blocked(ipKey) || s.byEmail.Blocked(emailKey) {
		s.logger.WarnContext(ctx, "platform admin login throttled")
		return "", Session{}, ErrThrottled
	}

	// fail records every failed login, also for unknown accounts, so the
	// audit write cannot reveal whether an account exists by its timing.
	fail := func(reason, adminID string) (string, Session, error) {
		s.byEmail.Fail(emailKey)
		s.byIP.Fail(ipKey)
		s.logger.InfoContext(ctx, "platform admin login failed", "reason", reason)
		s.record(ctx, audit.Entry{
			ActorType: audit.ActorAnonymous, Action: "identity.login.failed", Outcome: audit.Failure,
			TargetType: "platform_admin", TargetID: adminID, IP: ipString(ip),
			Details: map[string]string{"reason": reason},
		})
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
	s.byEmail.Reset(emailKey)
	s.logger.InfoContext(ctx, "platform admin password accepted; MFA pending", "admin_id", admin.ID, "session_id", ses.ID)
	s.record(ctx, adminEvent(ses, "identity.login.password_accepted", audit.Success, ip, nil))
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
