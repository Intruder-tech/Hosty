package tenancy

import (
	"context"
	"errors"
	"strconv"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
)

// StatusSuspended: an organization stopped by the platform. Its users
// cannot sign in, its sessions are revoked and its database is not routed
// to; nothing is deleted.
const StatusSuspended = "suspended"

// ErrWrongStatus: the organization is not in the status the change starts
// from (only active organizations are suspended, only suspended ones are
// reactivated).
var ErrWrongStatus = errors.New("tenancy: organization is not in a status this change applies to")

// maxReasonLen bounds the free-text reason recorded with a status change.
const maxReasonLen = 500

// CleanReason checks a status-change reason: at most 500 characters, valid
// UTF-8, no control characters. An empty reason is allowed.
func CleanReason(s string) (string, bool) {
	if !utf8.ValidString(s) {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return s, utf8.RuneCountInString(s) <= maxReasonLen
}

// Suspend moves an active organization to suspended and revokes every live
// session of its users, in one transaction with the platform audit entry
// tenancy.organization.suspended. Members' sign-in and session checks
// already require an active organization, and the router stops routing
// within its status TTL (callers on this instance evict the cached pool at
// once with Router.Forget).
func (s *Store) Suspend(ctx context.Context, id, reason string, actor Actor) (Organization, error) {
	return s.setStatus(ctx, id, StatusActive, StatusSuspended, "tenancy.organization.suspended", reason, actor, true)
}

// Reactivate moves a suspended organization back to active, with the audit
// entry tenancy.organization.reactivated. Sessions revoked by the suspension
// stay revoked: members sign in again.
func (s *Store) Reactivate(ctx context.Context, id, reason string, actor Actor) (Organization, error) {
	return s.setStatus(ctx, id, StatusSuspended, StatusActive, "tenancy.organization.reactivated", reason, actor, false)
}

func (s *Store) setStatus(ctx context.Context, id, from, to, action, reason string, actor Actor, endSessions bool) (Organization, error) {
	if !uuidPattern.MatchString(id) {
		return Organization{}, ErrNotFound
	}
	reason, ok := CleanReason(reason)
	if !ok {
		return Organization{}, ErrInvalid
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Organization{}, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var status string
	err = tx.QueryRow(ctx, `SELECT status FROM organizations WHERE id = $1 FOR UPDATE`, id).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return Organization{}, ErrNotFound
	}
	if err != nil {
		return Organization{}, err
	}
	if status != from {
		return Organization{}, ErrWrongStatus
	}
	if _, err := tx.Exec(ctx, `UPDATE organizations SET status = $2, updated_at = now() WHERE id = $1`, id, to); err != nil {
		return Organization{}, err
	}
	details := map[string]string{"from": from, "to": to}
	if reason != "" {
		details["reason"] = reason
	}
	if endSessions {
		tag, err := tx.Exec(ctx, `UPDATE org_sessions SET revoked_at = now() WHERE organization_id = $1 AND revoked_at IS NULL`, id)
		if err != nil {
			return Organization{}, err
		}
		details["sessions_revoked"] = strconv.FormatInt(tag.RowsAffected(), 10)
	}
	if _, err := audit.Append(ctx, tx, actor.entry(action, audit.Success, id, details)); err != nil {
		return Organization{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Organization{}, err
	}
	return s.Get(ctx, id)
}

// Forget closes this router's cached pool for the organization, if any, so
// the next request re-checks its status at once instead of after StatusTTL.
// A pool still being opened is left alone: opening checks the status itself.
func (r *Router) Forget(orgID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if tp, ok := r.pools[orgID]; ok && tp.pool != nil {
		delete(r.pools, orgID)
		go tp.pool.Close() // waits for acquired connections
	}
}
