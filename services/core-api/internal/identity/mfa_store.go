package identity

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Runtime-role queries for multi-factor authentication. Every statement must
// be allowed by the GRANTs in migration 00003.

type totpRecord struct {
	Sealed    []byte
	Confirmed bool
}

func (s store) totpByAdmin(ctx context.Context, adminID string) (totpRecord, error) {
	var r totpRecord
	err := s.pool.QueryRow(ctx,
		`SELECT secret_ciphertext, confirmed_at IS NOT NULL FROM platform_admin_totp WHERE admin_id = $1`, adminID).
		Scan(&r.Sealed, &r.Confirmed)
	if errors.Is(err, pgx.ErrNoRows) {
		return totpRecord{}, errNoRows
	}
	return r, err
}

// upsertPendingTOTP stores a new unconfirmed secret, replacing an earlier
// pending one. It reports false when a confirmed authenticator exists.
func (s store) upsertPendingTOTP(ctx context.Context, adminID string, sealed []byte) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO platform_admin_totp (admin_id, secret_ciphertext) VALUES ($1, $2)
		ON CONFLICT (admin_id) DO UPDATE
		   SET secret_ciphertext = EXCLUDED.secret_ciphertext, failed_attempts = 0, updated_at = now()
		 WHERE platform_admin_totp.confirmed_at IS NULL`, adminID, sealed)
	return tag.RowsAffected() == 1, err
}

// confirmTOTP marks the pending secret confirmed, provided it is still the
// one the code was checked against.
func confirmTOTP(ctx context.Context, tx Execer, adminID string, sealed []byte, step int64) (bool, error) {
	tag, err := tx.Exec(ctx, `
		UPDATE platform_admin_totp
		   SET confirmed_at = now(), last_used_step = $3, failed_attempts = 0, updated_at = now()
		 WHERE admin_id = $1 AND confirmed_at IS NULL AND secret_ciphertext = $2`, adminID, sealed, step)
	return tag.RowsAffected() == 1, err
}

// reserveTOTPAttempt counts an attempt before the code is checked, so
// parallel guesses cannot exceed the lockout limit. It returns errNoRows
// when there is no confirmed authenticator or it is locked.
func (s store) reserveTOTPAttempt(ctx context.Context, adminID string, limit int) ([]byte, error) {
	var sealed []byte
	err := s.pool.QueryRow(ctx, `
		UPDATE platform_admin_totp SET failed_attempts = failed_attempts + 1, updated_at = now()
		 WHERE admin_id = $1 AND confirmed_at IS NOT NULL AND failed_attempts < $2
		RETURNING secret_ciphertext`, adminID, limit).Scan(&sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNoRows
	}
	return sealed, err
}

// acceptTOTP records a verified step and clears the failure count. It
// reports false when the step was already used (a replay).
func (s store) acceptTOTP(ctx context.Context, adminID string, step int64) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE platform_admin_totp SET last_used_step = $2, failed_attempts = 0, updated_at = now()
		 WHERE admin_id = $1 AND confirmed_at IS NOT NULL
		   AND (last_used_step IS NULL OR last_used_step < $2)`, adminID, step)
	return tag.RowsAffected() == 1, err
}

func unlockTOTP(ctx context.Context, tx Execer, adminID string) error {
	_, err := tx.Exec(ctx,
		`UPDATE platform_admin_totp SET failed_attempts = 0, updated_at = now() WHERE admin_id = $1`, adminID)
	return err
}

// replaceRecoveryCodes revokes every unused code and stores the new hashes.
func replaceRecoveryCodes(ctx context.Context, tx Execer, adminID string, hashes [][]byte) error {
	if _, err := tx.Exec(ctx, `
		UPDATE platform_admin_recovery_codes SET revoked_at = now()
		 WHERE admin_id = $1 AND used_at IS NULL AND revoked_at IS NULL`, adminID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO platform_admin_recovery_codes (admin_id, code_hash)
		SELECT $1::uuid, h FROM unnest($2::bytea[]) AS h`, adminID, hashes)
	return err
}

// useRecoveryCode consumes a code; it reports false if none matched.
func useRecoveryCode(ctx context.Context, tx Execer, adminID string, hash []byte) (bool, error) {
	tag, err := tx.Exec(ctx, `
		UPDATE platform_admin_recovery_codes SET used_at = now()
		 WHERE admin_id = $1 AND code_hash = $2 AND used_at IS NULL AND revoked_at IS NULL`, adminID, hash)
	return tag.RowsAffected() == 1, err
}

func remainingRecoveryCodes(ctx context.Context, tx Execer, adminID string) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `
		SELECT count(*) FROM platform_admin_recovery_codes
		 WHERE admin_id = $1 AND used_at IS NULL AND revoked_at IS NULL`, adminID).Scan(&n)
	return n, err
}
