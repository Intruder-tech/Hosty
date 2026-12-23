package identity

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/ratelimit"
)

// Organization MFA (unit 2.2d): the same factors and rules as platform-admin
// MFA, with the factors in the organization's tenant database (tenant
// migration 00004) and the sessions in the control plane.

// orgMFALockout counts failed second factors per organization account.
var orgMFALockout = ratelimit.Lockout{Name: "org-mfa", Max: 5, Window: 15 * time.Minute}

// OrgMFAResult is the outcome of a successful second factor: a new aal 2
// session replaces the caller's session.
type OrgMFAResult struct {
	Token   string // new session token; never log it
	Session OrgSession
	// RecoveryCodes is set when new codes were issued (shown once).
	RecoveryCodes []string
	// RecoveryCodesRemaining is set after a recovery code was used.
	RecoveryCodesRemaining *int
}

// subject binds sealed secrets and recovery-code hashes to the organization
// and the account.
func (s OrgSession) subject() string { return s.OrganizationID + "/" + s.UserID }

func (s OrgSession) lockKey() string { return s.OrganizationID + "\n" + s.UserID }

// withTenant runs fn on a connection to the session's organization
// database, chosen from the session (never from the request).
func (s *OrgService) withTenant(ctx context.Context, ses OrgSession, fn func(*pgxpool.Conn) error) error {
	conn, err := s.tenants.Acquire(ctx, ses.Principal())
	if err != nil {
		return fmt.Errorf("identity: organization database: %w", err)
	}
	defer conn.Release()
	return fn(conn)
}

// MFAEnrolled reports whether the session's account has a confirmed
// authenticator.
func (s *OrgService) MFAEnrolled(ctx context.Context, ses OrgSession) (bool, error) {
	var enrolled bool
	err := s.withTenant(ctx, ses, func(c *pgxpool.Conn) error {
		var err error
		enrolled, err = userMFAEnrolled(ctx, c, ses.UserID)
		return err
	})
	return enrolled, err
}

func userMFAEnrolled(ctx context.Context, db Execer, userID string) (bool, error) {
	var enrolled bool
	err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM user_totp WHERE user_id = $1 AND confirmed_at IS NOT NULL)`, userID).Scan(&enrolled)
	if err != nil {
		return false, fmt.Errorf("identity: totp lookup: %w", err)
	}
	return enrolled, nil
}

// BeginTOTPEnrollment creates (or replaces) a pending TOTP secret for an
// account without a confirmed authenticator and returns it base32-encoded
// with its provisioning URI.
func (s *OrgService) BeginTOTPEnrollment(ctx context.Context, ses OrgSession) (secret, uri string, err error) {
	raw := make([]byte, totpSecretBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("identity: totp secret: %w", err)
	}
	sealed, err := s.keys.seal(ses.subject(), raw)
	if err != nil {
		return "", "", err
	}
	var email string
	err = s.withTenant(ctx, ses, func(c *pgxpool.Conn) error {
		return pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `
				INSERT INTO user_totp (user_id, secret_ciphertext) VALUES ($1, $2)
				ON CONFLICT (user_id) DO UPDATE
				   SET secret_ciphertext = EXCLUDED.secret_ciphertext, failed_attempts = 0, updated_at = now()
				 WHERE user_totp.confirmed_at IS NULL`, ses.UserID, sealed)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrMFAEnrolled
			}
			if err := tx.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, ses.UserID).Scan(&email); err != nil {
				return err
			}
			_, err = audit.TenantChain(ses.OrganizationID).Append(ctx, tx, orgEvent(ses, "identity.mfa.totp_enrollment_started", audit.Success, netip.Addr{}, nil))
			return err
		})
	})
	if errors.Is(err, ErrMFAEnrolled) {
		return "", "", err
	}
	if err != nil {
		return "", "", fmt.Errorf("identity: store totp: %w", err)
	}
	s.logger.InfoContext(ctx, "organization totp enrollment started", "organization_id", ses.OrganizationID, "user_id", ses.UserID, "session_id", ses.ID)
	return b32.EncodeToString(raw), otpauthURI(ses.OrganizationSlug+":"+email, raw), nil
}

// ConfirmTOTPEnrollment checks the first code from the pending secret,
// confirms it, issues recovery codes and steps the session up to aal 2.
func (s *OrgService) ConfirmTOTPEnrollment(ctx context.Context, ses OrgSession, code string, ip netip.Addr, ua string) (OrgMFAResult, error) {
	if err := s.mfaThrottled(ctx, ses); err != nil {
		return OrgMFAResult{}, err
	}
	var res OrgMFAResult
	err := s.withTenant(ctx, ses, func(c *pgxpool.Conn) error {
		var sealed []byte
		var confirmed bool
		err := c.QueryRow(ctx, `SELECT secret_ciphertext, confirmed_at IS NOT NULL FROM user_totp WHERE user_id = $1`, ses.UserID).
			Scan(&sealed, &confirmed)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrMFANotEnrolled
		case err != nil:
			return fmt.Errorf("identity: totp lookup: %w", err)
		case confirmed:
			return ErrMFAEnrolled
		}
		secret, err := s.keys.open(ses.subject(), sealed)
		if err != nil {
			s.logger.ErrorContext(ctx, "sealed totp secret unreadable", "organization_id", ses.OrganizationID, "user_id", ses.UserID)
			return err
		}
		step, ok := matchTOTP(secret, code, s.now())
		if !ok {
			return s.mfaFail(ctx, c, ses, "wrong_code")
		}
		codes, hashes, err := s.newRecoveryCodeSet(ses)
		if err != nil {
			return err
		}
		res, err = s.stepUp(ctx, c, ses, ip, ua, "totp_enrollment", func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `
				UPDATE user_totp
				   SET confirmed_at = now(), last_used_step = $3, failed_attempts = 0, updated_at = now()
				 WHERE user_id = $1 AND confirmed_at IS NULL AND secret_ciphertext = $2`, ses.UserID, sealed, step)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrMFANotEnrolled // replaced or confirmed concurrently
			}
			return replaceUserRecoveryCodes(ctx, tx, ses.UserID, hashes)
		})
		res.RecoveryCodes = codes
		return err
	})
	if err != nil {
		return OrgMFAResult{}, err
	}
	return res, nil
}

// VerifyTOTP checks a code from the confirmed authenticator and steps the
// session up to aal 2.
func (s *OrgService) VerifyTOTP(ctx context.Context, ses OrgSession, code string, ip netip.Addr, ua string) (OrgMFAResult, error) {
	if err := s.mfaThrottled(ctx, ses); err != nil {
		return OrgMFAResult{}, err
	}
	var res OrgMFAResult
	err := s.withTenant(ctx, ses, func(c *pgxpool.Conn) error {
		if err := s.checkTOTP(ctx, c, ses, code); err != nil {
			return err
		}
		var err error
		res, err = s.stepUp(ctx, c, ses, ip, ua, "totp", nil)
		return err
	})
	return res, err
}

// VerifyRecoveryCode consumes a recovery code, unlocks a locked TOTP factor
// and steps the session up to aal 2.
func (s *OrgService) VerifyRecoveryCode(ctx context.Context, ses OrgSession, code string, ip netip.Addr, ua string) (OrgMFAResult, error) {
	if err := s.mfaThrottled(ctx, ses); err != nil {
		return OrgMFAResult{}, err
	}
	var res OrgMFAResult
	err := s.withTenant(ctx, ses, func(c *pgxpool.Conn) error {
		norm, ok := normalizeRecoveryCode(code)
		if !ok {
			return s.mfaFail(ctx, c, ses, "malformed_recovery_code")
		}
		hash := s.keys.recoveryHash(ses.subject(), norm)
		var remaining int
		var err error
		res, err = s.stepUp(ctx, c, ses, ip, ua, "recovery_code", func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `
				UPDATE user_recovery_codes SET used_at = now()
				 WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL AND revoked_at IS NULL`, ses.UserID, hash)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrInvalidCode
			}
			if _, err := tx.Exec(ctx, `UPDATE user_totp SET failed_attempts = 0, updated_at = now() WHERE user_id = $1`, ses.UserID); err != nil {
				return err
			}
			return tx.QueryRow(ctx, `
				SELECT count(*) FROM user_recovery_codes
				 WHERE user_id = $1 AND used_at IS NULL AND revoked_at IS NULL`, ses.UserID).Scan(&remaining)
		})
		if errors.Is(err, ErrInvalidCode) {
			return s.mfaFail(ctx, c, ses, "wrong_recovery_code")
		}
		res.RecoveryCodesRemaining = &remaining
		return err
	})
	if err != nil {
		return OrgMFAResult{}, err
	}
	return res, nil
}

// RegenerateRecoveryCodes replaces every unused recovery code. It requires
// an aal 2 session and a fresh TOTP code.
func (s *OrgService) RegenerateRecoveryCodes(ctx context.Context, ses OrgSession, totpCode string) ([]string, error) {
	if ses.AAL < 2 {
		return nil, ErrMFARequired
	}
	if err := s.mfaThrottled(ctx, ses); err != nil {
		return nil, err
	}
	var codes []string
	err := s.withTenant(ctx, ses, func(c *pgxpool.Conn) error {
		if err := s.checkTOTP(ctx, c, ses, totpCode); err != nil {
			return err
		}
		var hashes [][]byte
		var err error
		codes, hashes, err = s.newRecoveryCodeSet(ses)
		if err != nil {
			return err
		}
		if err := pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
			if err := replaceUserRecoveryCodes(ctx, tx, ses.UserID, hashes); err != nil {
				return err
			}
			_, err := audit.TenantChain(ses.OrganizationID).Append(ctx, tx, orgEvent(ses, "identity.mfa.recovery_codes_regenerated", audit.Success, netip.Addr{}, nil))
			return err
		}); err != nil {
			return fmt.Errorf("identity: store recovery codes: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.logger.InfoContext(ctx, "organization recovery codes regenerated", "organization_id", ses.OrganizationID, "user_id", ses.UserID, "session_id", ses.ID)
	return codes, nil
}

// checkTOTP verifies a code against the confirmed authenticator, enforcing
// the persistent lockout and single use of each time step.
func (s *OrgService) checkTOTP(ctx context.Context, c *pgxpool.Conn, ses OrgSession, code string) error {
	if _, ok := normalizeTOTPCode(code); !ok {
		return s.mfaFail(ctx, c, ses, "malformed_code")
	}
	// The attempt is counted before the code is checked, so parallel
	// guesses cannot exceed the limit.
	var sealed []byte
	err := c.QueryRow(ctx, `
		UPDATE user_totp SET failed_attempts = failed_attempts + 1, updated_at = now()
		 WHERE user_id = $1 AND confirmed_at IS NOT NULL AND failed_attempts < $2
		RETURNING secret_ciphertext`, ses.UserID, totpLockout).Scan(&sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		enrolled, lerr := userMFAEnrolled(ctx, c, ses.UserID)
		if lerr != nil {
			return lerr
		}
		if !enrolled {
			return ErrMFANotEnrolled
		}
		s.logger.WarnContext(ctx, "organization totp locked", "organization_id", ses.OrganizationID, "user_id", ses.UserID)
		return ErrMFALocked
	}
	if err != nil {
		return fmt.Errorf("identity: totp attempt: %w", err)
	}
	secret, err := s.keys.open(ses.subject(), sealed)
	if err != nil {
		s.logger.ErrorContext(ctx, "sealed totp secret unreadable", "organization_id", ses.OrganizationID, "user_id", ses.UserID)
		return err
	}
	step, ok := matchTOTP(secret, code, s.now())
	if !ok {
		return s.mfaFail(ctx, c, ses, "wrong_code")
	}
	tag, err := c.Exec(ctx, `
		UPDATE user_totp SET last_used_step = $2, failed_attempts = 0, updated_at = now()
		 WHERE user_id = $1 AND confirmed_at IS NOT NULL
		   AND (last_used_step IS NULL OR last_used_step < $2)`, ses.UserID, step)
	if err != nil {
		return fmt.Errorf("identity: totp accept: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return s.mfaFail(ctx, c, ses, "replayed_code")
	}
	return nil
}

// stepUp replaces the session with an aal 2 session. The control-plane
// transaction that revokes the old session and creates the new one stays
// open while the tenant transaction consumes the factor (fn), records the
// sign-in time and appends the audit entry; it commits only after the tenant
// transaction did. So no aal 2 session exists without its factor and record.
func (s *OrgService) stepUp(ctx context.Context, c *pgxpool.Conn, ses OrgSession, ip netip.Addr, ua, factor string, fn func(pgx.Tx) error) (OrgMFAResult, error) {
	tok, tokHash, err := newToken()
	if err != nil {
		return OrgMFAResult{}, err
	}
	cpTx, err := s.cp.Begin(ctx)
	if err != nil {
		return OrgMFAResult{}, fmt.Errorf("identity: step up session: %w", err)
	}
	defer func() { _ = cpTx.Rollback(context.WithoutCancel(ctx)) }()

	var orgID, userID string
	err = cpTx.QueryRow(ctx, `
		UPDATE org_sessions SET revoked_at = now()
		 WHERE id = $1 AND revoked_at IS NULL AND idle_expires_at > now() AND expires_at > now()
		RETURNING organization_id::text, user_id::text`, ses.ID).Scan(&orgID, &userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return OrgMFAResult{}, ErrUnauthenticated
	}
	if err != nil {
		return OrgMFAResult{}, fmt.Errorf("identity: step up session: %w", err)
	}
	if orgID != ses.OrganizationID || userID != ses.UserID {
		return OrgMFAResult{}, errors.New("identity: session belongs to another account")
	}
	newSes, err := s.createSession(ctx, cpTx, sessionTerms{aal: 2, idle: s.opts.IdleTimeout, maxAge: s.opts.MaxAge},
		ses.OrganizationID, ses.OrganizationSlug, ses.UserID, tokHash, ip, ua)
	if err != nil {
		return OrgMFAResult{}, fmt.Errorf("identity: step up session: %w", err)
	}

	err = pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
		if fn != nil {
			if err := fn(tx); err != nil {
				return err
			}
		}
		// A disabled account gets no session, even with a valid factor.
		tag, err := tx.Exec(ctx, `UPDATE users SET last_login_at = now() WHERE id = $1 AND status = 'active'`, ses.UserID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrUnauthenticated
		}
		_, err = audit.TenantChain(ses.OrganizationID).Append(ctx, tx, orgEvent(newSes, "identity.mfa.verified", audit.Success, ip,
			map[string]string{"factor": factor, "previous_session_id": ses.ID}))
		return err
	})
	switch {
	case errors.Is(err, ErrInvalidCode), errors.Is(err, ErrMFANotEnrolled), errors.Is(err, ErrUnauthenticated):
		return OrgMFAResult{}, err
	case err != nil:
		return OrgMFAResult{}, fmt.Errorf("identity: record second factor: %w", err)
	}
	if err := cpTx.Commit(ctx); err != nil {
		// The factor was consumed and recorded, but no session was issued:
		// the account signs in again.
		s.logger.ErrorContext(ctx, "second factor recorded but session not issued", "organization_id", ses.OrganizationID,
			"user_id", ses.UserID, "session_id", newSes.ID, "error", err.Error())
		return OrgMFAResult{}, fmt.Errorf("identity: step up session: %w", err)
	}
	if err := s.limits.Reset(ctx, orgMFALockout, ses.lockKey()); err != nil {
		s.logger.WarnContext(ctx, "lockout reset failed", "lockout", orgMFALockout.Name, "error", err.Error())
	}
	s.logger.InfoContext(ctx, "organization sign-in completed", "organization_id", ses.OrganizationID, "user_id", ses.UserID,
		"session_id", newSes.ID, "factor", factor)
	newSes.MFAEnrolled = true
	return OrgMFAResult{Token: tok, Session: newSes}, nil
}

func (s *OrgService) newRecoveryCodeSet(ses OrgSession) ([]string, [][]byte, error) {
	codes, err := newRecoveryCodes()
	if err != nil {
		return nil, nil, err
	}
	hashes := make([][]byte, len(codes))
	for i, c := range codes {
		norm, _ := normalizeRecoveryCode(c)
		hashes[i] = s.keys.recoveryHash(ses.subject(), norm)
	}
	return codes, hashes, nil
}

// replaceUserRecoveryCodes revokes every unused code and stores the new
// hashes.
func replaceUserRecoveryCodes(ctx context.Context, tx pgx.Tx, userID string, hashes [][]byte) error {
	if _, err := tx.Exec(ctx, `
		UPDATE user_recovery_codes SET revoked_at = now()
		 WHERE user_id = $1 AND used_at IS NULL AND revoked_at IS NULL`, userID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO user_recovery_codes (user_id, code_hash)
		SELECT $1::uuid, h FROM unnest($2::bytea[]) AS h`, userID, hashes)
	return err
}

func (s *OrgService) mfaThrottled(ctx context.Context, ses OrgSession) error {
	err := throttledBy(ctx, s.limits, lockCheck{orgMFALockout, ses.lockKey()})
	if errors.Is(err, ErrThrottled) {
		s.logger.WarnContext(ctx, "organization mfa verification throttled", "organization_id", ses.OrganizationID, "user_id", ses.UserID)
	}
	return err
}

// mfaFail counts and records a failed second factor. A failure that cannot
// be counted is reported as unavailable rather than as a wrong code.
func (s *OrgService) mfaFail(ctx context.Context, c *pgxpool.Conn, ses OrgSession, reason string) error {
	counted := s.limits.Fail(ctx, orgMFALockout, ses.lockKey())
	s.logger.InfoContext(ctx, "organization mfa verification failed", "organization_id", ses.OrganizationID,
		"user_id", ses.UserID, "session_id", ses.ID, "reason", reason)
	s.recordTenant(ctx, c, ses.OrganizationID, orgEvent(ses, "identity.mfa.failed", audit.Failure, netip.Addr{}, map[string]string{"reason": reason}))
	if counted != nil {
		return fmt.Errorf("identity: count failed code: %w", counted)
	}
	return ErrInvalidCode
}
