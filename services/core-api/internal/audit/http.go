package audit

import (
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
)

// Routes mounts the read API under /platform/v1/audit behind authn (the
// platform authentication middleware) and authz (the read permission):
//
//	GET /entries?after=&limit=  entries in sequence order, paginated
//	GET /head                   the chain head, usable as an anchor
func Routes(r chi.Router, authn, authz func(http.Handler) http.Handler, db DB, logger *slog.Logger) {
	r.Route("/platform/v1/audit", func(r chi.Router) {
		r.Use(authn, authz)
		r.Get("/entries", ListHandler(db, logger))
		r.Get("/head", func(w http.ResponseWriter, r *http.Request) {
			seq, hash, err := Head(r.Context(), db)
			if err != nil {
				logger.ErrorContext(r.Context(), "audit head failed", "error", err.Error())
				httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(map[string]any{"seq": seq, "hash": hex.EncodeToString(hash)})
		})
	})
}

const (
	defaultPage = 50
	maxPage     = 200
)

type entryView struct {
	Seq        int64           `json:"seq"`
	OccurredAt time.Time       `json:"occurred_at"`
	ActorType  string          `json:"actor_type"`
	ActorID    string          `json:"actor_id"`
	Action     string          `json:"action"`
	Outcome    string          `json:"outcome"`
	TargetType string          `json:"target_type"`
	TargetID   string          `json:"target_id"`
	RequestID  string          `json:"request_id"`
	IP         string          `json:"ip"`
	Details    json.RawMessage `json:"details"`
	PrevHash   string          `json:"prev_hash"`
	Hash       string          `json:"hash"`
}

type listResponse struct {
	Entries []entryView `json:"entries"`
	// Next is the "after" value for the next page; omitted at the end.
	Next *int64 `json:"next,omitempty"`
}

// ListHandler serves GET ?after=<seq>&limit=<n>: entries with seq > after
// in ascending order, at most limit (1-200, default 50). Mount it behind
// authentication and an authorization check.
func ListHandler(db DB, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		after, limit := int64(0), defaultPage
		if v := q.Get("after"); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				httpserver.WriteProblem(w, r, http.StatusBadRequest, "after must be a non-negative integer")
				return
			}
			after = n
		}
		if v := q.Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > maxPage {
				httpserver.WriteProblem(w, r, http.StatusBadRequest, "limit must be between 1 and 200")
				return
			}
			limit = n
		}
		fail := func(err error) {
			logger.ErrorContext(r.Context(), "audit list failed", "error", err.Error())
			httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
		}
		rows, err := db.Query(r.Context(), `
			SELECT seq, occurred_at, actor_type, actor_id, action, outcome, target_type, target_id, request_id, ip, details, prev_hash, hash
			  FROM platform_audit_log WHERE seq > $1 ORDER BY seq LIMIT $2`, after, limit+1)
		if err != nil {
			fail(err)
			return
		}
		defer rows.Close()
		out := listResponse{Entries: []entryView{}}
		for rows.Next() {
			var v entryView
			var details string
			var prev, hash []byte
			if err := rows.Scan(&v.Seq, &v.OccurredAt, &v.ActorType, &v.ActorID, &v.Action, &v.Outcome, &v.TargetType,
				&v.TargetID, &v.RequestID, &v.IP, &details, &prev, &hash); err != nil {
				fail(err)
				return
			}
			v.OccurredAt = v.OccurredAt.UTC()
			v.Details, v.PrevHash, v.Hash = json.RawMessage(details), hex.EncodeToString(prev), hex.EncodeToString(hash)
			out.Entries = append(out.Entries, v)
		}
		if err := rows.Err(); err != nil {
			fail(err)
			return
		}
		if len(out.Entries) > limit {
			out.Entries = out.Entries[:limit]
			next := out.Entries[limit-1].Seq
			out.Next = &next
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(out)
	}
}
