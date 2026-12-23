package identity

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"

	"github.com/jackc/pgx/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
)

// MFAResult is the outcome of a successful second-factor verification: a new
// aal 2 session replaces the caller's session.
type MFAResult struct {
	Token   string // new session token; never log it
	Session Session
	// RecoveryCodes is set when new codes were issued (shown once).
	RecoveryCodes []string
	// RecoveryCodesRemaining is set after a recovery code was used.
	RecoveryCodesRemaining *int
}

// MFAEnrolled reports whether the admin has a confirmed authenticator.
func (s *Service) MFAEnrolled(ctx context.Context, adminID string) (bool, error) {
	rec, err := s.store.totpByAdmin(ctx, adminID)
	if errors.Is(err, errNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("identity: totp lookup: %w", err)
	}
	return rec.Confirmed, nil
}

// BeginTOTPEnrollment creates (or replaces) a pending TOTP secret for an
// admin without a confirmed authenticator and returns it base32-encoded with
// its provisioning URI. A confirmed authenticator is replaced only through an
// operator reset.
func (s *Service) BeginTOTPEnrollment(ctx context.Context, ses Session) (secret, uri string, err error) {
	raw := make([]byte, totpSecretBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("identity: totp secret: %w", err)
	}
	sealed, err := s.keys.seal(ses.AdminID, raw)
	if err != nil {
		return "", "", err
	}
	ok, err := s.store.upsertPendingTOTP(ctx, ses.AdminID, sealed)
	if err != nil {
		return "", "", fmt.Errorf("identity: store totp: %w", err)
	}
	if !ok {
		return "", "", ErrMFAEnrolled
	}
	s.logger.InfoContext(ctx, "totp enrollment started", "admin_id", ses.AdminID, "session_id", ses.ID)
	s.record(ctx, adminEvent(ses, "identity.mfa.totp_enrollment_started", audit.Success, netip.Addr{}, nil))
	return b32.EncodeToString(raw), otpauthURI(ses.Email, raw), nil
}

// ConfirmTOTPEnrollment checks the first code from the pending secret,
// confirms it, issues recovery codes and steps the session up to aal 2.
func (s *Service) ConfirmTOTPEnrollment(ctx context.Context, ses Session, code string, ip netip.Addr, ua string) (MFAResult, error) {
	if err := s.mfaThrottled(ctx, ses); err != nil {
		return MFAResult{}, err
	}
	rec, err := s.store.totpByAdmin(ctx, ses.AdminID)
	switch {
	case errors.Is(err, errNoRows):
		return MFAResult{}, ErrMFANotEnrolled
	case err != nil:
		return MFAResult{}, fmt.Errorf("identity: totp lookup: %w", err)
	case rec.Confirmed:
		return MFAResult{}, ErrMFAEnrolled
	}
	secret, err := s.keys.open(ses.AdminID, rec.Sealed)
	if err != nil {
		s.logger.ErrorContext(ctx, "sealed totp secret unreadable", "admin_id", ses.AdminID)
		return MFAResult{}, err
	}
	step, ok := matchTOTP(secret, code, s.now())
	if !ok {
		return MFAResult{}, s.mfaFail(ctx, ses, "wrong_code")
	}
	codes, hashes, err := s.newRecoveryCodeSet(ses.AdminID)
	if err != nil {
		return MFAResult{}, err
	}

	res, err := s.stepUp(ctx, ses, ip, ua, "totp_enrollment", func(tx pgx.Tx) error {
		confirmed, err := confirmTOTP(ctx, tx, ses.AdminID, rec.Sealed, step)
		if err != nil {
			return err
		}
		if !confirmed {
			return ErrMFANotEnrolled // replaced or confirmed concurrently
		}
		return replaceRecoveryCodes(ctx, tx, ses.AdminID, hashes)
	})
	if err != nil {
		return MFAResult{}, err
	}
	res.RecoveryCodes = codes
	s.logger.InfoContext(ctx, "totp enrolled", "admin_id", ses.AdminID, "session_id", res.Session.ID)
	return res, nil
}

// VerifyTOTP checks a code from the confirmed authenticator and steps the
// session up to aal 2.
func (s *Service) VerifyTOTP(ctx context.Context, ses Session, code string, ip netip.Addr, ua string) (MFAResult, error) {
	if err := s.mfaThrottled(ctx, ses); err != nil {
		return MFAResult{}, err
	}
	if err := s.checkTOTP(ctx, ses, code); err != nil {
		return MFAResult{}, err
	}
	res, err := s.stepUp(ctx, ses, ip, ua, "totp", nil)
	if err != nil {
		return MFAResult{}, err
	}
	s.logger.InfoContext(ctx, "platform admin login succeeded", "admin_id", ses.AdminID,
		"session_id", res.Session.ID, "factor", "totp")
	return res, nil
}

// VerifyRecoveryCode consumes a recovery code, unlocks a locked TOTP factor
// and steps the session up to aal 2.
func (s *Service) VerifyRecoveryCode(ctx context.Context, ses Session, code string, ip netip.Addr, ua string) (MFAResult, error) {
	if err := s.mfaThrottled(ctx, ses); err != nil {
		return MFAResult{}, err
	}
	norm, ok := normalizeRecoveryCode(code)
	if !ok {
		return MFAResult{}, s.mfaFail(ctx, ses, "malformed_recovery_code")
	}
	hash := s.keys.recoveryHash(ses.AdminID, norm)
	var remaining int
	res, err := s.stepUp(ctx, ses, ip, ua, "recovery_code", func(tx pgx.Tx) error {
		used, err := useRecoveryCode(ctx, tx, ses.AdminID, hash)
		if err != nil {
			return err
		}
		if !used {
			return ErrInvalidCode
		}
		if err := unlockTOTP(ctx, tx, ses.AdminID); err != nil {
			return err
		}
		remaining, err = remainingRecoveryCodes(ctx, tx, ses.AdminID)
		return err
	})
	if errors.Is(err, ErrInvalidCode) {
		return MFAResult{}, s.mfaFail(ctx, ses, "wrong_recovery_code")
	}
	if err != nil {
		return MFAResult{}, err
	}
	res.RecoveryCodesRemaining = &remaining
	s.logger.InfoContext(ctx, "platform admin login succeeded", "admin_id", ses.AdminID,
		"session_id", res.Session.ID, "factor", "recovery_code", "recovery_codes_remaining", remaining)
	return res, nil
}

// RegenerateRecoveryCodes replaces every unused recovery code. It requires an
// aal 2 session and a fresh TOTP code, so a stolen session alone cannot
// mint codes.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, ses Session, totpCode string) ([]string, error) {
	if ses.AAL < 2 {
		return nil, ErrMFARequired
	}
	if err := s.mfaThrottled(ctx, ses); err != nil {
		return nil, err
	}
	if err := s.checkTOTP(ctx, ses, totpCode); err != nil {
		return nil, err
	}
	codes, hashes, err := s.newRecoveryCodeSet(ses.AdminID)
	if err != nil {
		return nil, err
	}
	if err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := replaceRecoveryCodes(ctx, tx, ses.AdminID, hashes); err != nil {
			return err
		}
		return appendTx(ctx, tx, adminEvent(ses, "identity.mfa.recovery_codes_regenerated", audit.Success, netip.Addr{}, nil))
	}); err != nil {
		return nil, fmt.Errorf("identity: store recovery codes: %w", err)
	}
	s.logger.InfoContext(ctx, "recovery codes regenerated", "admin_id", ses.AdminID, "session_id", ses.ID)
	return codes, nil
}

// checkTOTP verifies a code against the confirmed authenticator, enforcing
// the persistent lockout and single use of each time step.
func (s *Service) checkTOTP(ctx context.Context, ses Session, code string) error {
	if _, ok := normalizeTOTPCode(code); !ok {
		return s.mfaFail(ctx, ses, "malformed_code")
	}
	sealed, err := s.store.reserveTOTPAttempt(ctx, ses.AdminID, totpLockout)
	if errors.Is(err, errNoRows) {
		enrolled, lerr := s.MFAEnrolled(ctx, ses.AdminID)
		if lerr != nil {
			return lerr
		}
		if !enrolled {
			return ErrMFANotEnrolled
		}
		s.logger.WarnContext(ctx, "totp locked", "admin_id", ses.AdminID, "session_id", ses.ID)
		return ErrMFALocked
	}
	if err != nil {
		return fmt.Errorf("identity: totp attempt: %w", err)
	}
	secret, err := s.keys.open(ses.AdminID, sealed)
	if err != nil {
		s.logger.ErrorContext(ctx, "sealed totp secret unreadable", "admin_id", ses.AdminID)
		return err
	}
	step, ok := matchTOTP(secret, code, s.now())
	if !ok {
		return s.mfaFail(ctx, ses, "wrong_code")
	}
	accepted, err := s.store.acceptTOTP(ctx, ses.AdminID, step)
	if err != nil {
		return fmt.Errorf("identity: totp accept: %w", err)
	}
	if !accepted {
		return s.mfaFail(ctx, ses, "replayed_code")
	}
	s.resetLockout(ctx, mfaLockout, ses.AdminID)
	return nil
}

// stepUp runs fn, the session replacement and the audit record of the
// completed sign-in in one transaction.
func (s *Service) stepUp(ctx context.Context, ses Session, ip netip.Addr, ua, factor string, fn func(pgx.Tx) error) (MFAResult, error) {
	tok, tokHash, err := newToken()
	if err != nil {
		return MFAResult{}, err
	}
	var newSes Session
	err = pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if fn != nil {
			if err := fn(tx); err != nil {
				return err
			}
		}
		var err error
		newSes, err = stepUpSession(ctx, tx, ses.ID, sessionSpec{
			adminID: ses.AdminID, tokenHash: tokHash,
			idle: s.opts.IdleTimeout, maxAge: s.opts.MaxAge, ip: ip, userAgent: ua,
		})
		if err != nil {
			return err
		}
		return appendTx(ctx, tx, adminEvent(newSes, "identity.mfa.verified", audit.Success, ip,
			map[string]string{"factor": factor, "previous_session_id": ses.ID}))
	})
	switch {
	case errors.Is(err, errNoRows):
		return MFAResult{}, ErrUnauthenticated
	case errors.Is(err, ErrInvalidCode), errors.Is(err, ErrMFANotEnrolled):
		return MFAResult{}, err
	case err != nil:
		return MFAResult{}, fmt.Errorf("identity: step up session: %w", err)
	}
	s.resetLockout(ctx, mfaLockout, ses.AdminID)
	newSes.Email, newSes.MFAEnrolled = ses.Email, true
	return MFAResult{Token: tok, Session: newSes}, nil
}

func (s *Service) newRecoveryCodeSet(adminID string) ([]string, [][]byte, error) {
	codes, err := newRecoveryCodes()
	if err != nil {
		return nil, nil, err
	}
	hashes := make([][]byte, len(codes))
	for i, c := range codes {
		norm, _ := normalizeRecoveryCode(c)
		hashes[i] = s.keys.recoveryHash(adminID, norm)
	}
	return codes, hashes, nil
}

func (s *Service) mfaThrottled(ctx context.Context, ses Session) error {
	err := s.throttled(ctx, lockCheck{mfaLockout, ses.AdminID})
	if errors.Is(err, ErrThrottled) {
		s.logger.WarnContext(ctx, "mfa verification throttled", "admin_id", ses.AdminID, "session_id", ses.ID)
	}
	return err
}

// mfaFail counts a failed second factor. A failure that cannot be counted is
// reported as unavailable rather than as a wrong code.
func (s *Service) mfaFail(ctx context.Context, ses Session, reason string) error {
	counted := s.limits.Fail(ctx, mfaLockout, ses.AdminID)
	s.logger.InfoContext(ctx, "mfa verification failed", "admin_id", ses.AdminID, "session_id", ses.ID, "reason", reason)
	s.record(ctx, adminEvent(ses, "identity.mfa.failed", audit.Failure, netip.Addr{}, map[string]string{"reason": reason}))
	if counted != nil {
		return fmt.Errorf("identity: count failed code: %w", counted)
	}
	return ErrInvalidCode
}
