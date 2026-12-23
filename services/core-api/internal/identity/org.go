package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/authz"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/ratelimit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/tenancy"
)

// Organization accounts (unit 2.2c) live in each organization's tenant
// database (tenant migration 00003); their sessions live in the control
// plane (org_sessions, ADR-019). A sign-in names its organization; the
// organization of every later request comes from the session only.

// Failure lockouts for organization sign-in, shared through the rate
// limiter's store and failing closed: per organization and email, and per
// client address.
var (
	orgAccountLockout = ratelimit.Lockout{Name: "org-login-account", Max: 5, Window: 15 * time.Minute}
	orgIPLockout      = ratelimit.Lockout{Name: "org-login-ip", Max: 20, Window: 15 * time.Minute}
)

// TenantConnector hands out tenant database connections; *tenancy.Router
// implements it.
type TenantConnector interface {
	AcquireForSignIn(ctx context.Context, orgID string) (*pgxpool.Conn, error)
	Acquire(ctx context.Context, p authz.Principal) (*pgxpool.Conn, error)
}

// OrgOptions configure an OrgService.
type OrgOptions struct {
	IdleTimeout time.Duration
	MaxAge      time.Duration
	// Hasher verifies passwords; share the platform Service's (its
	// concurrency bounds memory). Nil: a new one with DefaultArgon2Params.
	Hasher *Hasher
	// Limits keeps the failure lockouts; nil keeps them in process.
	Limits Lockouts
	// MFAKey is the MFA master key (MFAKeyLen bytes), shared with the
	// platform Service; organization factors use their own subkeys.
	MFAKey []byte
}

// OrgSession is an authenticated organization session.
type OrgSession struct {
	ID               string
	OrganizationID   string
	OrganizationSlug string
	UserID           string
	AAL              int
	ExpiresAt        time.Time
	// AuthAt is when the session's second factor was proved, on this
	// server's clock (zero below aal 2). An aal 2 session is created only
	// by a second-factor verification (stepUp), so it is the session's
	// creation time; Authenticate measures its age on the database clock.
	AuthAt time.Time
	// MFAEnrolled is filled in where it was looked up (sign-in, step-up,
	// the session route); it is not stored with the session.
	MFAEnrolled bool
}

// Principal is the session's principal: the organization comes from the
// session, never from the request.
func (s OrgSession) Principal() authz.Principal {
	return authz.Principal{Realm: authz.RealmOrg, Kind: "org_user", ID: s.UserID, OrgID: s.OrganizationID, AAL: s.AAL, AuthAt: s.AuthAt}
}

// OrgService authenticates organization accounts and manages their
// sessions.
type OrgService struct {
	cp        *pgxpool.Pool
	tenants   TenantConnector
	hasher    *Hasher
	keys      *mfaKeys
	limits    Lockouts
	dummyHash string
	opts      OrgOptions
	logger    *slog.Logger
	now       func() time.Time // TOTP clock
}

// NewOrgService builds an OrgService over the control-plane runtime pool.
func NewOrgService(ctx context.Context, cp *pgxpool.Pool, tenants TenantConnector, opts OrgOptions, logger *slog.Logger) (*OrgService, error) {
	if cp == nil || tenants == nil {
		return nil, errors.New("identity: organization sign-in needs the control plane and tenant connections")
	}
	if opts.IdleTimeout <= 0 || opts.MaxAge < opts.IdleTimeout {
		return nil, errors.New("identity: organization sessions need an idle timeout and a max age at least as long")
	}
	keys, err := newRealmKeys(opts.MFAKey, orgMFARealm)
	if err != nil {
		return nil, err
	}
	if opts.Hasher == nil {
		opts.Hasher = NewHasher(DefaultArgon2Params, hashConcurrency)
	}
	var limits Lockouts = ratelimit.New(nil, logger)
	if opts.Limits != nil {
		limits = opts.Limits
	}
	dummy, err := opts.Hasher.Hash(ctx, "dummy-password-for-timing-equalization")
	if err != nil {
		return nil, fmt.Errorf("identity: dummy hash: %w", err)
	}
	opts.MFAKey = nil // the subkeys are all that is kept
	return &OrgService{cp: cp, tenants: tenants, hasher: opts.Hasher, keys: keys, limits: limits, dummyHash: dummy, opts: opts, logger: logger, now: time.Now}, nil
}

// Hasher returns the Service's password hasher, to share with OrgService.
func (s *Service) Hasher() *Hasher { return s.hasher }

// Login checks an organization account's password and opens a
// password-only session (aal 1, at most pendingMaxAge) in that
// organization, which can only complete MFA. It returns the session token,
// which the caller hands to the client and must never log. Unknown
// organizations, unknown accounts and wrong passwords all return
// ErrInvalidCredentials.
func (s *OrgService) Login(ctx context.Context, orgSlug, email, password string, ip netip.Addr, userAgent string) (string, OrgSession, error) {
	slug := strings.ToLower(strings.TrimSpace(orgSlug))
	email = NormalizeEmail(email)
	ipKey, accountKey := ip.String(), slug+"\n"+email
	if err := throttledBy(ctx, s.limits, lockCheck{orgIPLockout, ipKey}, lockCheck{orgAccountLockout, accountKey}); err != nil {
		if errors.Is(err, ErrThrottled) {
			s.logger.WarnContext(ctx, "organization login throttled")
		}
		return "", OrgSession{}, err
	}

	// fail counts and records every failure. Failures in a known
	// organization go to its audit chain; others are only logged. A failure
	// that cannot be counted is reported as unavailable, so lockouts cannot
	// be bypassed.
	fail := func(reason string, tenant *pgxpool.Conn, orgID, userID string) (string, OrgSession, error) {
		counted := errors.Join(s.limits.Fail(ctx, orgAccountLockout, accountKey), s.limits.Fail(ctx, orgIPLockout, ipKey))
		s.logger.InfoContext(ctx, "organization login failed", "reason", reason, "organization_id", orgID)
		if tenant != nil {
			s.recordTenant(ctx, tenant, orgID, audit.Entry{
				ActorType: audit.ActorAnonymous, Action: "identity.login.failed", Outcome: audit.Failure,
				TargetType: "user", TargetID: userID, IP: ipString(ip), Details: map[string]string{"reason": reason},
			})
		}
		if counted != nil {
			return "", OrgSession{}, fmt.Errorf("identity: count failed login: %w", counted)
		}
		return "", OrgSession{}, ErrInvalidCredentials
	}

	if !tenancy.ValidSlug(slug) || len(email) > 254 || len(password) > MaxPasswordLen {
		_, _ = s.hasher.Verify(ctx, s.dummyHash, password)
		return fail("invalid_input", nil, "", "")
	}
	var orgID string
	err := s.cp.QueryRow(ctx, `SELECT id::text FROM organizations WHERE slug = $1 AND status = 'active'`, slug).Scan(&orgID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		_, _ = s.hasher.Verify(ctx, s.dummyHash, password)
		return fail("unknown_organization", nil, "", "")
	case err != nil:
		return "", OrgSession{}, fmt.Errorf("identity: lookup organization: %w", err)
	}
	tenant, err := s.tenants.AcquireForSignIn(ctx, orgID)
	if err != nil {
		return "", OrgSession{}, fmt.Errorf("identity: organization database: %w", err)
	}
	defer tenant.Release()

	var userID, hash, status string
	err = tenant.QueryRow(ctx, `SELECT id::text, password_hash, status FROM users WHERE email = $1`, email).
		Scan(&userID, &hash, &status)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		_, _ = s.hasher.Verify(ctx, s.dummyHash, password)
		return fail("unknown_account", tenant, orgID, "")
	case err != nil:
		return "", OrgSession{}, fmt.Errorf("identity: lookup account: %w", err)
	}
	ok, err := s.hasher.Verify(ctx, hash, password)
	if err != nil {
		if ctx.Err() != nil {
			return "", OrgSession{}, ctx.Err()
		}
		s.logger.ErrorContext(ctx, "stored password hash unreadable", "organization_id", orgID, "user_id", userID)
		return fail("bad_stored_hash", tenant, orgID, userID)
	}
	if !ok {
		return fail("wrong_password", tenant, orgID, userID)
	}
	if status != "active" {
		return fail("account_disabled", tenant, orgID, userID)
	}

	enrolled, err := userMFAEnrolled(ctx, tenant, userID)
	if err != nil {
		return "", OrgSession{}, err
	}
	tok, tokHash, err := newToken()
	if err != nil {
		return "", OrgSession{}, err
	}
	ses, err := s.createSession(ctx, s.cp, sessionTerms{
		aal: 1, idle: min(pendingIdle, s.opts.IdleTimeout), maxAge: min(pendingMaxAge, s.opts.MaxAge),
	}, orgID, slug, userID, tokHash, ip, userAgent)
	if err != nil {
		return "", OrgSession{}, fmt.Errorf("identity: create session: %w", err)
	}
	ses.MFAEnrolled = enrolled
	// The accepted password and its record commit together in the tenant
	// database; if they cannot, the session is revoked and the sign-in
	// fails. The sign-in time is recorded once MFA completes.
	rehash := ""
	if s.hasher.NeedsRehash(hash) {
		if h, err := s.hasher.Hash(ctx, password); err == nil {
			rehash = h
		}
	}
	err = pgx.BeginFunc(ctx, tenant, func(tx pgx.Tx) error {
		if rehash != "" {
			if _, err := tx.Exec(ctx, `UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1`, userID, rehash); err != nil {
				return err
			}
		}
		_, err := audit.TenantChain(orgID).Append(ctx, tx, orgEvent(ses, "identity.login.password_accepted", audit.Success, ip, nil))
		return err
	})
	if err != nil {
		if rerr := s.revoke(context.WithoutCancel(ctx), ses.ID); rerr != nil {
			s.logger.ErrorContext(ctx, "revoking an unrecorded session failed", "session_id", ses.ID, "error", rerr.Error())
		}
		return "", OrgSession{}, fmt.Errorf("identity: record sign-in: %w", err)
	}
	if err := s.limits.Reset(ctx, orgAccountLockout, accountKey); err != nil {
		s.logger.WarnContext(ctx, "lockout reset failed", "lockout", orgAccountLockout.Name, "error", err.Error())
	}
	s.logger.InfoContext(ctx, "organization password accepted; MFA pending", "organization_id", orgID, "user_id", userID, "session_id", ses.ID)
	return tok, ses, nil
}

// Authenticate resolves a session token, extending its idle expiry. Only a
// live session of an active organization is accepted.
func (s *OrgService) Authenticate(ctx context.Context, token string) (OrgSession, error) {
	if !validTokenShape(token) {
		return OrgSession{}, ErrUnauthenticated
	}
	var ses OrgSession
	var authAgeMs *int64
	err := s.cp.QueryRow(ctx, `
		UPDATE org_sessions AS s
		   SET last_seen_at = now(),
		       idle_expires_at = least(now() + make_interval(secs => $2), s.expires_at)
		  FROM organizations AS o
		 WHERE s.token_hash = $1
		   AND o.id = s.organization_id
		   AND o.status = 'active'
		   AND s.revoked_at IS NULL
		   AND s.idle_expires_at > now()
		   AND s.expires_at > now()
		RETURNING s.id::text, s.organization_id::text, o.slug, s.user_id::text, s.aal, s.expires_at,
		          CASE WHEN s.aal = 2 THEN (extract(epoch FROM now() - s.created_at) * 1000)::bigint END`,
		hashToken(token), s.opts.IdleTimeout.Seconds()).
		Scan(&ses.ID, &ses.OrganizationID, &ses.OrganizationSlug, &ses.UserID, &ses.AAL, &ses.ExpiresAt, &authAgeMs)
	if errors.Is(err, pgx.ErrNoRows) {
		return OrgSession{}, ErrUnauthenticated
	}
	if err != nil {
		return OrgSession{}, fmt.Errorf("identity: authenticate: %w", err)
	}
	if authAgeMs != nil {
		ses.AuthAt = time.Now().Add(-time.Duration(*authAgeMs) * time.Millisecond)
	}
	return ses, nil
}

// Logout revokes the session and records it in the organization's chain
// (a failure to record is logged; the session stays revoked).
func (s *OrgService) Logout(ctx context.Context, ses OrgSession, ip netip.Addr) error {
	if err := s.revoke(ctx, ses.ID); err != nil {
		return fmt.Errorf("identity: revoke session: %w", err)
	}
	s.logger.InfoContext(ctx, "organization logout", "organization_id", ses.OrganizationID, "user_id", ses.UserID, "session_id", ses.ID)
	tenant, err := s.tenants.Acquire(ctx, ses.Principal())
	if err != nil {
		s.logger.ErrorContext(ctx, "audit record failed", "action", "identity.session.logout", "error", err.Error())
		return nil
	}
	defer tenant.Release()
	s.recordTenant(ctx, tenant, ses.OrganizationID, orgEvent(ses, "identity.session.logout", audit.Success, ip, nil))
	return nil
}

// sessionTerms are a new session's assurance level and lifetimes.
type sessionTerms struct {
	aal          int
	idle, maxAge time.Duration
}

func (s *OrgService) createSession(ctx context.Context, db Execer, terms sessionTerms, orgID, slug, userID string, tokenHash []byte, ip netip.Addr, userAgent string) (OrgSession, error) {
	var ipArg any
	if ip.IsValid() {
		ipArg = ip.String()
	}
	userAgent = clipUserAgent(userAgent)
	ses := OrgSession{OrganizationSlug: slug}
	err := db.QueryRow(ctx, `
		INSERT INTO org_sessions (organization_id, user_id, token_hash, aal, idle_expires_at, expires_at, client_ip, user_agent)
		VALUES ($1, $2, $3, $8, now() + make_interval(secs => $4), now() + make_interval(secs => $5), $6::inet, NULLIF($7, ''))
		RETURNING id::text, organization_id::text, user_id::text, aal, expires_at`,
		orgID, userID, tokenHash, terms.idle.Seconds(), terms.maxAge.Seconds(), ipArg, userAgent, terms.aal).
		Scan(&ses.ID, &ses.OrganizationID, &ses.UserID, &ses.AAL, &ses.ExpiresAt)
	return ses, err
}

// RevokeUserSessions ends every live session of an account (when it is
// disabled or its second factor is reset). It returns how many it ended.
func (s *OrgService) RevokeUserSessions(ctx context.Context, orgID, userID string) (int64, error) {
	tag, err := s.cp.Exec(ctx, `UPDATE org_sessions SET revoked_at = now()
		WHERE organization_id = $1 AND user_id = $2 AND revoked_at IS NULL`, orgID, userID)
	if err != nil {
		return 0, fmt.Errorf("identity: revoke sessions: %w", err)
	}
	return tag.RowsAffected(), nil
}

func (s *OrgService) revoke(ctx context.Context, sessionID string) error {
	_, err := s.cp.Exec(ctx, `UPDATE org_sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, sessionID)
	return err
}

// recordTenant appends e to the organization's chain in its own
// transaction; a failure is logged at error level.
func (s *OrgService) recordTenant(ctx context.Context, tenant *pgxpool.Conn, orgID string, e audit.Entry) {
	err := pgx.BeginFunc(ctx, tenant, func(tx pgx.Tx) error {
		_, err := audit.TenantChain(orgID).Append(ctx, tx, e)
		return err
	})
	if err != nil {
		s.logger.ErrorContext(ctx, "audit record failed", "action", e.Action, "organization_id", orgID, "error", err.Error())
	}
}

func orgEvent(ses OrgSession, action, outcome string, ip netip.Addr, details map[string]string) audit.Entry {
	d := map[string]string{"session_id": ses.ID}
	for k, v := range details {
		d[k] = v
	}
	return audit.Entry{
		ActorType: audit.ActorOrgUser, ActorID: ses.UserID,
		Action: action, Outcome: outcome,
		TargetType: "user", TargetID: ses.UserID,
		IP: ipString(ip), Details: d,
	}
}
