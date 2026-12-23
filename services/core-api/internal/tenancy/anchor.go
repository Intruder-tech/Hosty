package tenancy

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
)

// anchorActor is the actor of tenant audit verification records.
var anchorActor = Actor{Type: audit.ActorSystem, ID: "tenant-audit-anchorer"}

// anchorTimeout bounds the verification and anchoring of one organization.
const anchorTimeout = 30 * time.Second

// anchorMaxEntries bounds the entries verified per organization and pass, so
// a large backlog is anchored over several passes instead of exceeding the
// statement timeout on every one.
const anchorMaxEntries = 10_000

// lastAnchor returns the organization's newest control-plane anchor, or its
// genesis (seq 0) when there is none.
func (s *Store) lastAnchor(ctx context.Context, orgID string) (audit.Anchor, error) {
	a := audit.Anchor{}
	err := s.db.QueryRow(ctx, `SELECT seq, hash FROM tenant_audit_anchors WHERE organization_id = $1 ORDER BY seq DESC LIMIT 1`,
		orgID).Scan(&a.Seq, &a.Hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return audit.Anchor{Seq: 0, Hash: audit.TenantGenesis(orgID)}, nil
	}
	return a, err
}

// anchors returns every control-plane anchor of the organization.
func (s *Store) anchors(ctx context.Context, orgID string) ([]audit.Anchor, error) {
	rows, err := s.db.Query(ctx, `SELECT seq, hash FROM tenant_audit_anchors WHERE organization_id = $1 ORDER BY seq`, orgID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (audit.Anchor, error) {
		var a audit.Anchor
		err := row.Scan(&a.Seq, &a.Hash)
		return a, err
	})
}

// addAnchor records a. Another instance may have recorded the same seq
// first; its hash must then be the same, or the chain has forked.
func (s *Store) addAnchor(ctx context.Context, orgID string, a audit.Anchor) error {
	tag, err := s.db.Exec(ctx, `INSERT INTO tenant_audit_anchors (organization_id, seq, hash) VALUES ($1, $2, $3)
		ON CONFLICT (organization_id, seq) DO NOTHING`, orgID, a.Seq, a.Hash)
	if err != nil || tag.RowsAffected() == 1 {
		return err
	}
	var h []byte
	if err := s.db.QueryRow(ctx, `SELECT hash FROM tenant_audit_anchors WHERE organization_id = $1 AND seq = $2`,
		orgID, a.Seq).Scan(&h); err != nil {
		return err
	}
	if !bytes.Equal(h, a.Hash) {
		return &audit.TamperError{Seq: a.Seq, Reason: "hash differs from anchor"}
	}
	return nil
}

// anchorBatch lists up to limit active organizations on the cluster whose
// id sorts after the cursor ("" starts from the beginning).
func (s *Store) anchorBatch(ctx context.Context, after string, limit int) ([]string, error) {
	if after == "" {
		after = "00000000-0000-0000-0000-000000000000"
	}
	rows, err := s.db.Query(ctx, `SELECT o.id::text FROM organizations o JOIN tenant_databases d ON d.organization_id = o.id
		WHERE o.status = 'active' AND d.cluster = $1 AND o.id > $2::uuid ORDER BY o.id LIMIT $3`, s.cluster, after, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// recordTamper appends the failed verification to the platform audit log.
func (s *Store) recordTamper(ctx context.Context, orgID string, te *audit.TamperError) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		_, err := audit.Append(ctx, tx, anchorActor.entry("tenancy.audit.verification_failed", audit.Failure, orgID,
			map[string]string{"seq": strconv.FormatInt(te.Seq, 10), "reason": te.Reason}))
		return err
	})
}

// AnchorAudit verifies organization orgID's audit chain from its last
// control-plane anchor and, when the head has advanced, records the head as
// a new anchor. It returns the anchor (the head, or the last entry checked
// when more than anchorMaxEntries were new). A broken chain is returned as an error
// wrapping the *audit.TamperError, logged, and recorded in the platform
// audit log (once per instance and reason); the anchor is not advanced.
func (r *Router) AnchorAudit(ctx context.Context, orgID string) (audit.Anchor, error) {
	ctx, cancel := context.WithTimeout(ctx, anchorTimeout)
	defer cancel()
	if !uuidPattern.MatchString(orgID) {
		return audit.Anchor{}, ErrTenantUnavailable
	}
	last, err := r.store.lastAnchor(ctx, orgID)
	if err != nil {
		return audit.Anchor{}, err
	}
	var rep audit.Report
	err = r.withTenant(ctx, orgID, func(tx pgx.Tx) error {
		var err error
		rep, err = audit.TenantChain(orgID).VerifyFrom(ctx, tx, last, r.anchorMax)
		return err
	})
	if err == nil && rep.LastSeq > last.Seq {
		err = r.store.addAnchor(ctx, orgID, audit.Anchor{Seq: rep.LastSeq, Hash: rep.LastHash})
	}
	if err != nil {
		r.tampered(ctx, orgID, err)
		return audit.Anchor{}, err
	}
	return audit.Anchor{Seq: rep.LastSeq, Hash: rep.LastHash}, nil
}

// VerifyAudit recomputes organization orgID's whole audit chain and checks
// it against every control-plane anchor.
func (r *Router) VerifyAudit(ctx context.Context, orgID string) (audit.Report, error) {
	if !uuidPattern.MatchString(orgID) {
		return audit.Report{}, ErrTenantUnavailable
	}
	anchors, err := r.store.anchors(ctx, orgID)
	if err != nil {
		return audit.Report{}, err
	}
	var rep audit.Report
	err = r.withTenant(ctx, orgID, func(tx pgx.Tx) error {
		var err error
		rep, err = audit.TenantChain(orgID).Verify(ctx, tx, anchors)
		return err
	})
	if err != nil {
		r.tampered(ctx, orgID, err)
		return audit.Report{}, err
	}
	return rep, nil
}

// tampered logs and records err when it reports a broken chain, once per
// organization and reason for the life of the router.
func (r *Router) tampered(ctx context.Context, orgID string, err error) {
	var te *audit.TamperError
	if !errors.As(err, &te) {
		return
	}
	key := strconv.FormatInt(te.Seq, 10) + ":" + te.Reason
	r.mu.Lock()
	seen := r.tamperSeen[orgID] == key
	r.tamperSeen[orgID] = key
	r.mu.Unlock()
	if seen {
		return
	}
	r.logger.ErrorContext(ctx, "tenant audit chain verification FAILED", "organization_id", orgID, "error", te.Error())
	if err := r.store.recordTamper(context.WithoutCancel(ctx), orgID, te); err != nil {
		r.logger.ErrorContext(ctx, "recording a failed tenant audit verification failed", "organization_id", orgID, "error", err.Error())
	}
}

// withTenant runs fn in a read-only REPEATABLE READ transaction (one
// snapshot of log and head) on orgID's database as its runtime role. It uses
// the organization's open pool when there is one, else a one-off
// connection, so a sweep over many tenants does not displace the pools that
// serve requests. Only for system tasks: requests go through Acquire.
func (r *Router) withTenant(ctx context.Context, orgID string, fn func(pgx.Tx) error) error {
	n, err := r.active(ctx, orgID)
	if err != nil {
		return err
	}
	run := func(c *pgx.Conn) error {
		return pgx.BeginTxFunc(ctx, c, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, fn)
	}
	r.mu.Lock()
	tp, ok := r.pools[orgID]
	r.mu.Unlock()
	if ok {
		select {
		case <-tp.ready:
			if tp.err == nil {
				if c, err := tp.pool.Acquire(ctx); err == nil {
					defer c.Release()
					return run(c.Conn())
				}
			}
		default:
		}
	}
	pc, err := r.poolConfig(orgID, n)
	if err != nil {
		return err
	}
	cc := pc.ConnConfig.Copy()
	if err := pc.BeforeConnect(ctx, cc); err != nil {
		return err
	}
	c, err := pgx.ConnectConfig(ctx, cc)
	if err != nil {
		return err
	}
	defer c.Close(context.WithoutCancel(ctx))
	if err := pc.AfterConnect(ctx, c); err != nil {
		return err
	}
	return run(c)
}

// RunAnchors verifies and anchors the audit chains of active organizations
// every interval, batch organizations per pass, until ctx ends. Passes
// resume where the previous one stopped and wrap around, so every
// organization is covered every ceil(organizations / batch) intervals.
func (r *Router) RunAnchors(ctx context.Context, interval time.Duration, batch int) {
	t := time.NewTicker(interval)
	defer t.Stop()
	cursor := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cursor = r.anchorPass(ctx, cursor, batch)
	}
}

// anchorPass anchors one batch after cursor and returns the next cursor.
func (r *Router) anchorPass(ctx context.Context, cursor string, batch int) string {
	ids, err := r.store.anchorBatch(ctx, cursor, batch)
	if err != nil {
		if ctx.Err() == nil {
			r.logger.ErrorContext(ctx, "listing organizations to anchor failed", "error", err.Error())
		}
		return cursor
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return cursor
		}
		_, err := r.AnchorAudit(ctx, id)
		if err != nil && !audit.IsTampered(err) && !errors.Is(err, ErrTenantUnavailable) && ctx.Err() == nil {
			r.logger.WarnContext(ctx, "tenant audit anchoring failed", "organization_id", id, "error", err.Error())
		}
		cursor = id
	}
	if len(ids) < batch {
		return ""
	}
	return cursor
}
