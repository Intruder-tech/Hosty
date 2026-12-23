package audit

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Anchor is a (seq, hash) pair recorded outside the database.
type Anchor struct {
	Seq  int64
	Hash []byte
}

// ParseAnchor parses "seq:hexhash" as printed by the "audit anchor" log line.
func ParseAnchor(s string) (Anchor, error) {
	seqStr, hashStr, ok := strings.Cut(s, ":")
	seq, err := strconv.ParseInt(seqStr, 10, 64)
	if !ok || err != nil || seq < 0 {
		return Anchor{}, fmt.Errorf("anchor %q: want <seq>:<sha256 hex>", s)
	}
	h, err := hex.DecodeString(hashStr)
	if err != nil || len(h) != 32 {
		return Anchor{}, fmt.Errorf("anchor %q: want <seq>:<sha256 hex>", s)
	}
	return Anchor{Seq: seq, Hash: h}, nil
}

// TamperError reports the first point where the chain is inconsistent.
type TamperError struct {
	Seq    int64
	Reason string
}

func (e *TamperError) Error() string {
	return fmt.Sprintf("audit chain broken at seq %d: %s", e.Seq, e.Reason)
}

// Report summarises a successful verification.
type Report struct {
	Entries  int64
	LastSeq  int64
	LastHash []byte
	// Partial: VerifyFrom stopped at its limit; entries after LastSeq and
	// the head were not checked.
	Partial bool
}

// Verify verifies the platform chain; see Chain.Verify.
func Verify(ctx context.Context, db DB, anchors []Anchor) (Report, error) {
	return Platform.Verify(ctx, db, anchors)
}

// Verify recomputes the whole chain: contiguous sequence numbers from 1,
// entry 1 linked to the genesis hash, each prev_hash equal to the previous
// hash, each hash equal to the recomputed one, the head row equal to the
// last entry, and every anchor matching. It returns a *TamperError for an
// inconsistent chain. Run it in a REPEATABLE READ transaction when entries
// may be appended meanwhile, so the log and head are read from one snapshot.
func (c Chain) Verify(ctx context.Context, db DB, anchors []Anchor) (Report, error) {
	want := map[int64][]byte{}
	for _, a := range anchors {
		want[a.Seq] = a.Hash
	}
	if h, ok := want[0]; ok && !bytes.Equal(h, c.genesis) {
		return Report{}, &TamperError{Seq: 0, Reason: "anchor for seq 0 must be the genesis hash"}
	}
	return c.verify(ctx, db, Anchor{Seq: 0, Hash: c.genesis}, want, 0)
}

// VerifyFrom verifies the chain from a trusted anchor onwards: the anchored
// entry must still be there with the anchored hash, and every later entry
// and the head are checked as Verify does. Entries before the anchor are
// not read (Verify covers them). An anchor at seq 0 must be the genesis.
// With max > 0, at most max entries after the anchor are checked; if more
// remain, the report is Partial and the head is not checked.
func (c Chain) VerifyFrom(ctx context.Context, db DB, from Anchor, max int64) (Report, error) {
	if from.Seq < 0 || (from.Seq == 0 && !bytes.Equal(from.Hash, c.genesis)) {
		return Report{}, &TamperError{Seq: 0, Reason: "anchor for seq 0 must be the genesis hash"}
	}
	return c.verify(ctx, db, from, nil, max)
}

func (c Chain) verify(ctx context.Context, db DB, from Anchor, want map[int64][]byte, max int64) (Report, error) {
	limit := int64(-1) // all
	if max > 0 {
		// The anchored entry, max entries after it, and one more to tell
		// whether any remain.
		limit = max + 2
	}
	rows, err := db.Query(ctx, `
		SELECT seq, occurred_at, actor_type, actor_id, action, outcome, target_type, target_id, request_id, ip, details, prev_hash, hash
		  FROM `+c.log+` WHERE seq >= $1 ORDER BY seq LIMIT NULLIF($2::bigint, -1)`, from.Seq, limit)
	if err != nil {
		return Report{}, fmt.Errorf("audit: read log: %w", err)
	}
	defer rows.Close()
	rep := Report{LastSeq: from.Seq, LastHash: from.Hash}
	// The anchored entry itself (seq > 0) is checked against the anchor.
	pending := from.Seq > 0
	var checked int64 // entries after the anchor
	for rows.Next() {
		var e Entry
		var details string
		if err := rows.Scan(&e.Seq, &e.OccurredAt, &e.ActorType, &e.ActorID, &e.Action, &e.Outcome, &e.TargetType,
			&e.TargetID, &e.RequestID, &e.IP, &details, &e.PrevHash, &e.Hash); err != nil {
			return Report{}, fmt.Errorf("audit: read entry: %w", err)
		}
		e.OccurredAt = e.OccurredAt.UTC().Truncate(time.Microsecond)
		if pending {
			pending = false
			switch {
			case e.Seq != from.Seq:
				return Report{}, &TamperError{Seq: from.Seq, Reason: "anchored entry is missing"}
			case !bytes.Equal(e.Hash, from.Hash):
				return Report{}, &TamperError{Seq: e.Seq, Reason: "hash differs from anchor"}
			case !bytes.Equal(computeHash(&e, []byte(details)), e.Hash):
				return Report{}, &TamperError{Seq: e.Seq, Reason: "content does not match its hash"}
			}
			rep.Entries++
			continue
		}
		if max > 0 && checked == max {
			rep.Partial = true
			break
		}
		switch {
		case e.Seq != rep.LastSeq+1:
			return Report{}, &TamperError{Seq: rep.LastSeq + 1, Reason: fmt.Sprintf("entry missing (next present is %d)", e.Seq)}
		case !bytes.Equal(e.PrevHash, rep.LastHash):
			return Report{}, &TamperError{Seq: e.Seq, Reason: "previous-hash link does not match"}
		case !bytes.Equal(computeHash(&e, []byte(details)), e.Hash):
			return Report{}, &TamperError{Seq: e.Seq, Reason: "content does not match its hash"}
		}
		if h, ok := want[e.Seq]; ok && !bytes.Equal(h, e.Hash) {
			return Report{}, &TamperError{Seq: e.Seq, Reason: "hash differs from anchor"}
		}
		rep.Entries++
		checked++
		rep.LastSeq, rep.LastHash = e.Seq, e.Hash
	}
	if err := rows.Err(); err != nil {
		return Report{}, fmt.Errorf("audit: read log: %w", err)
	}
	if pending {
		return Report{}, &TamperError{Seq: from.Seq, Reason: "anchored entry is missing (log truncated)"}
	}
	if rep.Partial {
		return rep, nil
	}
	for seq := range want {
		if seq > rep.LastSeq {
			return Report{}, &TamperError{Seq: seq, Reason: "anchored entry is missing (log truncated)"}
		}
	}
	headSeq, headHash, err := c.Head(ctx, db)
	if err != nil {
		return Report{}, fmt.Errorf("audit: read head: %w", err)
	}
	if headSeq != rep.LastSeq || !bytes.Equal(headHash, rep.LastHash) {
		return Report{}, &TamperError{Seq: headSeq, Reason: fmt.Sprintf("head (seq %d) does not match the last entry (seq %d)", headSeq, rep.LastSeq)}
	}
	return rep, nil
}

// IsTampered reports whether err is a *TamperError.
func IsTampered(err error) bool {
	var te *TamperError
	return errors.As(err, &te)
}
