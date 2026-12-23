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
}

// Verify recomputes the whole chain: contiguous sequence numbers from 1,
// each prev_hash equal to the previous hash, each hash equal to the
// recomputed one, the head row equal to the last entry, and every anchor
// matching. It returns a *TamperError for an inconsistent chain.
func Verify(ctx context.Context, db DB, anchors []Anchor) (Report, error) {
	want := map[int64][]byte{}
	for _, a := range anchors {
		want[a.Seq] = a.Hash
	}
	if h, ok := want[0]; ok && !bytes.Equal(h, make([]byte, 32)) {
		return Report{}, &TamperError{Seq: 0, Reason: "anchor for seq 0 must be the zero hash"}
	}
	rows, err := db.Query(ctx, `
		SELECT seq, occurred_at, actor_type, actor_id, action, outcome, target_type, target_id, request_id, ip, details, prev_hash, hash
		  FROM platform_audit_log ORDER BY seq`)
	if err != nil {
		return Report{}, fmt.Errorf("audit: read log: %w", err)
	}
	defer rows.Close()
	rep := Report{LastHash: make([]byte, 32)}
	for rows.Next() {
		var e Entry
		var details string
		if err := rows.Scan(&e.Seq, &e.OccurredAt, &e.ActorType, &e.ActorID, &e.Action, &e.Outcome, &e.TargetType,
			&e.TargetID, &e.RequestID, &e.IP, &details, &e.PrevHash, &e.Hash); err != nil {
			return Report{}, fmt.Errorf("audit: read entry: %w", err)
		}
		e.OccurredAt = e.OccurredAt.UTC().Truncate(time.Microsecond)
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
		rep.LastSeq, rep.LastHash = e.Seq, e.Hash
	}
	if err := rows.Err(); err != nil {
		return Report{}, fmt.Errorf("audit: read log: %w", err)
	}
	for seq := range want {
		if seq > rep.LastSeq {
			return Report{}, &TamperError{Seq: seq, Reason: "anchored entry is missing (log truncated)"}
		}
	}
	headSeq, headHash, err := Head(ctx, db)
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
