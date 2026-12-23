package identity

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"
)

// Runtime-role queries for passkeys. Every statement must be allowed by the
// GRANTs in migration 00004.

type passkeyRow struct {
	ID         string
	Name       string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	Cred       webauthn.Credential
}

// webauthnHandle returns the admin's user handle for rpID, creating it once.
func (s store) webauthnHandle(ctx context.Context, rpID, adminID string) ([]byte, error) {
	h := make([]byte, 32)
	if _, err := rand.Read(h); err != nil {
		return nil, fmt.Errorf("identity: user handle: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO platform_admin_webauthn_users (rp_id, admin_id, handle) VALUES ($1, $2, $3)
		ON CONFLICT (rp_id, admin_id) DO NOTHING`, rpID, adminID, h); err != nil {
		return nil, err
	}
	var handle []byte
	err := s.pool.QueryRow(ctx,
		`SELECT handle FROM platform_admin_webauthn_users WHERE rp_id = $1 AND admin_id = $2`, rpID, adminID).Scan(&handle)
	return handle, err
}

// activePasskeys loads the admin's unrevoked passkeys. The credential id,
// public key and backup eligibility come from their immutable columns, not
// from the rewritable record.
func (s store) activePasskeys(ctx context.Context, rpID, adminID string) ([]passkeyRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, name, created_at, last_used_at, credential_id, public_key, backup_eligible, record
		  FROM platform_admin_passkeys
		 WHERE rp_id = $1 AND admin_id = $2 AND revoked_at IS NULL
		 ORDER BY created_at`, rpID, adminID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []passkeyRow
	for rows.Next() {
		var p passkeyRow
		var credID, pub, record []byte
		var be bool
		if err := rows.Scan(&p.ID, &p.Name, &p.CreatedAt, &p.LastUsedAt, &credID, &pub, &be, &record); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(record, &p.Cred); err != nil {
			return nil, fmt.Errorf("identity: passkey record %s: %w", p.ID, err)
		}
		p.Cred.ID, p.Cred.PublicKey, p.Cred.Flags.BackupEligible = credID, pub, be
		out = append(out, p)
	}
	return out, rows.Err()
}

// insertPasskey stores a new credential; it reports false when the
// credential id is already registered.
// insertPasskey stores a new credential and runs after (the audit record)
// in the same transaction. It returns false if the credential exists.
func (s store) insertPasskey(ctx context.Context, rpID, adminID, name string, c *webauthn.Credential, after func(pgx.Tx, string) error) (string, bool, error) {
	record, err := json.Marshal(c)
	if err != nil {
		return "", false, err
	}
	var id string
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO platform_admin_passkeys (admin_id, rp_id, credential_id, public_key, backup_eligible, record, name)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (rp_id, credential_id) DO NOTHING
			RETURNING id::text`,
			adminID, rpID, c.ID, c.PublicKey, c.Flags.BackupEligible, record, name).Scan(&id); err != nil {
			return err
		}
		return after(tx, id)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	return id, err == nil, err
}

// touchPasskey writes back the record after a successful assertion.
func touchPasskey(ctx context.Context, tx Execer, id string, c *webauthn.Credential) (bool, error) {
	record, err := json.Marshal(c)
	if err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx, `
		UPDATE platform_admin_passkeys SET record = $2, last_used_at = now()
		 WHERE id = $1 AND revoked_at IS NULL`, id, record)
	return tag.RowsAffected() == 1, err
}

// revokePasskey revokes an active credential of the admin and runs after
// (the audit record) in the same transaction.
func (s store) revokePasskey(ctx context.Context, adminID, id string, after func(pgx.Tx) error) (bool, error) {
	revoked := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE platform_admin_passkeys SET revoked_at = now()
			 WHERE id = $1::uuid AND admin_id = $2 AND revoked_at IS NULL`, id, adminID)
		if err != nil || tag.RowsAffected() != 1 {
			return err
		}
		revoked = true
		return after(tx)
	})
	return revoked && err == nil, err
}

type ceremony struct {
	Data webauthn.SessionData
	Name string
}

// saveCeremony stores (or replaces) the session's in-progress ceremony.
func (s store) saveCeremony(ctx context.Context, sessionID, kind string, sd *webauthn.SessionData, name string, ttl time.Duration) error {
	data, err := json.Marshal(sd)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO platform_admin_webauthn_ceremonies (session_id, kind, data, name, expires_at)
		VALUES ($1, $2, $3, NULLIF($4, ''), now() + make_interval(secs => $5))
		ON CONFLICT (session_id) DO UPDATE
		   SET kind = EXCLUDED.kind, data = EXCLUDED.data, name = EXCLUDED.name, expires_at = EXCLUDED.expires_at`,
		sessionID, kind, data, name, ttl.Seconds())
	return err
}

// takeCeremony consumes the session's ceremony of the given kind, so each
// challenge can be answered once. An expired ceremony is deleted and not
// returned.
func (s store) takeCeremony(ctx context.Context, sessionID, kind string) (ceremony, error) {
	var data []byte
	var name *string
	var live bool
	err := s.pool.QueryRow(ctx, `
		DELETE FROM platform_admin_webauthn_ceremonies
		 WHERE session_id = $1 AND kind = $2
		RETURNING data, name, expires_at > now()`, sessionID, kind).Scan(&data, &name, &live)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !live) {
		return ceremony{}, errNoRows
	}
	if err != nil {
		return ceremony{}, err
	}
	var c ceremony
	if err := json.Unmarshal(data, &c.Data); err != nil {
		return ceremony{}, fmt.Errorf("identity: ceremony data: %w", err)
	}
	if name != nil {
		c.Name = *name
	}
	return c, nil
}
