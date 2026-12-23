// Package audit writes and verifies tamper-evident audit logs (ADR-015):
// append-only hash chains. The platform chain lives in the control plane;
// each organization has its own chain in its tenant database (TenantChain),
// anchored in the control plane.
//
// Entry n stores H(n) = SHA-256(encode(entry n) || H(n-1)). H(0), the
// genesis hash, is all zeros for the platform chain and binds a tenant
// chain to its organization, so one organization's entries never verify
// in another's chain. The encoding is versioned and length-prefixed, so no two different
// entries encode to the same bytes. Changing, removing or reordering any
// entry breaks every later hash and is found by Verify. Removing entries
// from the end is caught by the head row, and rewriting the whole chain
// (which needs the schema owner) is caught by comparing against an anchor:
// a (seq, hash) pair recorded outside the database, such as the periodic
// "audit anchor" log line.
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
)

// Actor types.
const (
	ActorPlatformAdmin = "platform_admin"
	ActorOrgUser       = "org_user" // tenant chains only
	ActorAnonymous     = "anonymous"
	ActorOperator      = "operator" // the core-api admin CLI (schema owner)
	ActorSystem        = "system"
)

// Chain names one hash chain: its log and head tables, the function that
// locks its head, its genesis hash and the actor types it accepts.
type Chain struct {
	log, head, lockHead string
	genesis             []byte
	actors              []string
}

// Platform is the platform audit chain in the control plane.
var Platform = Chain{
	log: "platform_audit_log", head: "platform_audit_head", lockHead: "platform_audit_lock_head",
	genesis: make([]byte, 32),
	actors:  []string{ActorPlatformAdmin, ActorAnonymous, ActorOperator, ActorSystem},
}

// TenantChain is organization orgID's audit chain, kept in its own tenant
// database (tenant migration 00002).
func TenantChain(orgID string) Chain {
	return Chain{
		log: "audit_log", head: "audit_head", lockHead: "audit_lock_head",
		genesis: TenantGenesis(orgID),
		actors:  []string{ActorOrgUser, ActorPlatformAdmin, ActorAnonymous, ActorOperator, ActorSystem},
	}
}

// TenantGenesis is H(0) of organization orgID's chain: SHA-256 of
// "hosty-tenant-audit-v1:" and the lowercase organization id, as the tenant
// migration computes it from tenant_identity.
func TenantGenesis(orgID string) []byte {
	h := sha256.Sum256([]byte("hosty-tenant-audit-v1:" + strings.ToLower(orgID)))
	return h[:]
}

// Genesis returns the chain's H(0).
func (c Chain) Genesis() []byte { return bytes.Clone(c.genesis) }

// Outcomes.
const (
	Success = "success"
	Failure = "failure"
	Denied  = "denied"
)

const (
	encodingVersion = "hosty-audit-v1"
	maxDetails      = 4096
)

// Entry is one audit record. Callers fill the descriptive fields; Append
// assigns Seq, OccurredAt, PrevHash and Hash.
type Entry struct {
	Seq        int64             `json:"seq"`
	OccurredAt time.Time         `json:"occurred_at"`
	ActorType  string            `json:"actor_type"`
	ActorID    string            `json:"actor_id"`
	Action     string            `json:"action"`
	Outcome    string            `json:"outcome"`
	TargetType string            `json:"target_type"`
	TargetID   string            `json:"target_id"`
	RequestID  string            `json:"request_id"`
	IP         string            `json:"ip"`
	Details    map[string]string `json:"details"`
	PrevHash   []byte            `json:"prev_hash"`
	Hash       []byte            `json:"hash"`
}

var actionPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,3}$`)

func (e *Entry) validate(actors []string) error {
	if !slices.Contains(actors, e.ActorType) {
		return fmt.Errorf("audit: invalid actor type %q", e.ActorType)
	}
	switch e.Outcome {
	case Success, Failure, Denied:
	default:
		return fmt.Errorf("audit: invalid outcome %q", e.Outcome)
	}
	if !actionPattern.MatchString(e.Action) {
		return fmt.Errorf("audit: invalid action %q", e.Action)
	}
	if e.IP != "" {
		if _, err := netip.ParseAddr(e.IP); err != nil {
			return fmt.Errorf("audit: invalid ip %q", e.IP)
		}
	}
	for _, f := range []struct {
		v string
		n int
	}{{e.ActorID, 128}, {e.TargetType, 64}, {e.TargetID, 128}, {e.RequestID, 64}} {
		if len(f.v) > f.n || !utf8.ValidString(f.v) {
			return errors.New("audit: field too long or not UTF-8")
		}
	}
	return nil
}

// canonicalDetails is JSON with sorted keys (encoding/json sorts map keys);
// "{}" when empty.
func canonicalDetails(d map[string]string) ([]byte, error) {
	if len(d) == 0 {
		return []byte("{}"), nil
	}
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	if len(b) > maxDetails {
		return nil, errors.New("audit: details too large")
	}
	return b, nil
}

// computeHash returns SHA-256 over the versioned, length-prefixed encoding
// of the entry followed by the previous hash.
func computeHash(e *Entry, details []byte) []byte {
	h := sha256.New()
	field := func(b []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	field([]byte(encodingVersion))
	var num [8]byte
	binary.BigEndian.PutUint64(num[:], uint64(e.Seq))
	field(num[:])
	binary.BigEndian.PutUint64(num[:], uint64(e.OccurredAt.UnixMicro()))
	field(num[:])
	for _, s := range []string{e.ActorType, e.ActorID, e.Action, e.Outcome, e.TargetType, e.TargetID, e.RequestID, e.IP} {
		field([]byte(s))
	}
	field(details)
	field(e.PrevHash)
	return h.Sum(nil)
}

// DB is satisfied by pgx.Tx, *pgx.Conn and *pgxpool.Pool.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Beginner starts transactions (*pgx.Conn, *pgxpool.Pool).
type Beginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Append adds e to the platform chain; see Chain.Append.
func Append(ctx context.Context, tx pgx.Tx, e Entry) (Entry, error) {
	return Platform.Append(ctx, tx, e)
}

// Append adds e to the chain inside tx, so the record commits or rolls back
// with the change it describes. It locks the chain head until tx ends.
func (c Chain) Append(ctx context.Context, tx pgx.Tx, e Entry) (Entry, error) {
	if e.RequestID == "" {
		e.RequestID = httpserver.RequestID(ctx)
	}
	if err := e.validate(c.actors); err != nil {
		return Entry{}, err
	}
	details, err := canonicalDetails(e.Details)
	if err != nil {
		return Entry{}, err
	}
	var headSeq int64
	var headHash []byte
	var ts time.Time
	if err := tx.QueryRow(ctx, `SELECT seq, hash, ts FROM `+c.lockHead+`()`).Scan(&headSeq, &headHash, &ts); err != nil {
		return Entry{}, fmt.Errorf("audit: lock head: %w", err)
	}
	e.Seq = headSeq + 1
	e.OccurredAt = ts.UTC().Truncate(time.Microsecond) // PostgreSQL stores microseconds
	e.PrevHash = headHash
	e.Hash = computeHash(&e, details)
	if _, err := tx.Exec(ctx, `
		INSERT INTO `+c.log+`
		  (seq, occurred_at, actor_type, actor_id, action, outcome, target_type, target_id, request_id, ip, details, prev_hash, hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		e.Seq, e.OccurredAt, e.ActorType, e.ActorID, e.Action, e.Outcome, e.TargetType, e.TargetID,
		e.RequestID, e.IP, string(details), e.PrevHash, e.Hash); err != nil {
		return Entry{}, fmt.Errorf("audit: insert: %w", err)
	}
	return e, nil
}

// Recorder appends entries in their own transaction.
type Recorder struct {
	db     Beginner
	logger *slog.Logger
}

// NewRecorder returns a Recorder.
func NewRecorder(db Beginner, logger *slog.Logger) *Recorder {
	return &Recorder{db: db, logger: logger}
}

// Record appends e in its own transaction. Use Append inside the
// transaction of the change being recorded when one exists. A failure is
// logged and returned.
func (r *Recorder) Record(ctx context.Context, e Entry) error {
	err := pgx.BeginFunc(ctx, r.db, func(tx pgx.Tx) error {
		_, err := Append(ctx, tx, e)
		return err
	})
	if err != nil {
		r.logger.ErrorContext(ctx, "audit record failed", "action", e.Action, "error", err.Error())
	}
	return err
}

// Head returns the platform chain head.
func Head(ctx context.Context, db DB) (seq int64, hash []byte, err error) {
	return Platform.Head(ctx, db)
}

// Head returns the chain head.
func (c Chain) Head(ctx context.Context, db DB) (seq int64, hash []byte, err error) {
	err = db.QueryRow(ctx, `SELECT seq, hash FROM `+c.head+` WHERE id = 1`).Scan(&seq, &hash)
	return seq, hash, err
}

// LogAnchors logs the chain head now and every interval until ctx ends.
// Shipped logs live outside the database, so each line is an anchor that
// `core-api audit verify -anchor` can check the chain against.
func (r *Recorder) LogAnchors(ctx context.Context, db DB, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if seq, hash, err := Head(ctx, db); err != nil {
			if ctx.Err() == nil {
				r.logger.WarnContext(ctx, "audit anchor unavailable", "error", err.Error())
			}
		} else {
			r.logger.InfoContext(ctx, "audit anchor", "seq", seq, "hash", fmt.Sprintf("%x", hash))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
