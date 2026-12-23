package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/migrate"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/testdb"
	"github.com/Intruder-tech/Hosty/services/core-api/migrations"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

type env struct {
	app   *pgxpool.Pool // runtime role (cp_app_rw only)
	owner *pgx.Conn     // superuser on the test database
	rec   *Recorder
}

func testCtx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return c
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := testCtx(t)
	dbURL := testdb.New(t)
	sqlDB, err := sql.Open("pgx", dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	if _, err := migrate.Up(ctx, sqlDB, migrations.ControlPlane(), discard); err != nil {
		t.Fatal(err)
	}
	adminURL := testdb.AdminURL(t)
	role, pw := testdb.RandomName(t, "app"), testdb.RandomName(t, "pw")
	cfg, _ := pgx.ParseConfig(dbURL)
	testdb.Exec(t, adminURL, "CREATE ROLE "+role+" LOGIN PASSWORD '"+pw+"' IN ROLE cp_app_rw")
	testdb.Exec(t, adminURL, "GRANT CONNECT ON DATABASE "+cfg.Database+" TO "+role)
	pool, err := pgxpool.New(ctx, testdb.WithUser(t, dbURL, role, pw))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		testdb.Exec(t, adminURL, "DROP DATABASE IF EXISTS "+cfg.Database+" WITH (FORCE)")
		testdb.Exec(t, adminURL, "DROP ROLE IF EXISTS "+role)
	})
	t.Cleanup(func() { pool.Close(); _ = owner.Close(context.Background()) })
	return &env{app: pool, owner: owner, rec: NewRecorder(pool, discard)}
}

// seed appends n varied entries through the runtime role.
func (e *env) seed(t *testing.T, n int) {
	t.Helper()
	ctx := testCtx(t)
	for i := range n {
		err := e.rec.Record(ctx, Entry{
			ActorType: []string{ActorPlatformAdmin, ActorAnonymous, ActorOperator, ActorSystem}[i%4],
			ActorID:   fmt.Sprintf("actor-%d", i), Action: "test.event.happened", Outcome: Success,
			TargetType: "thing", TargetID: fmt.Sprintf("t-%d", i), RequestID: fmt.Sprintf("req-%d", i),
			IP: "192.0.2.10", Details: map[string]string{"i": fmt.Sprint(i)},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func mustVerify(t *testing.T, db DB, anchors ...Anchor) Report {
	t.Helper()
	rep, err := Verify(testCtx(t), db, anchors)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return rep
}

func sqlState(err error) string {
	if pe, ok := errors.AsType[*pgconn.PgError](err); ok {
		return pe.Code
	}
	return ""
}

func TestEmptyChainVerifies(t *testing.T) {
	e := newEnv(t)
	rep := mustVerify(t, e.app)
	if rep.Entries != 0 || rep.LastSeq != 0 {
		t.Fatalf("report %+v", rep)
	}
}

func TestAppendBuildsVerifiableChain(t *testing.T) {
	e := newEnv(t)
	e.seed(t, 10)
	rep := mustVerify(t, e.app)
	if rep.Entries != 10 || rep.LastSeq != 10 {
		t.Fatalf("report %+v", rep)
	}
	seq, hash, err := Head(testCtx(t), e.app)
	if err != nil || seq != 10 || string(hash) != string(rep.LastHash) {
		t.Fatalf("head %d %x %v", seq, hash, err)
	}
	mustVerify(t, e.app, Anchor{Seq: 10, Hash: hash}, Anchor{Seq: 0, Hash: make([]byte, 32)})
}

func TestRecordRejectsInvalid(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	if err := e.rec.Record(ctx, Entry{ActorType: "root", Action: "a.b", Outcome: Success}); err == nil {
		t.Fatal("invalid entry recorded")
	}
	if seq, _, _ := Head(ctx, e.app); seq != 0 {
		t.Fatalf("invalid entry advanced the head to %d", seq)
	}
}

// Appends from many goroutines serialize on the head and form one chain.
func TestConcurrentAppends(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	const n = 40
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Go(func() {
			errs <- e.rec.Record(ctx, Entry{ActorType: ActorSystem, ActorID: fmt.Sprint(i), Action: "test.concurrent.append", Outcome: Success})
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if rep := mustVerify(t, e.app); rep.Entries != n {
		t.Fatalf("entries %d, want %d", rep.Entries, n)
	}
}

// The runtime role can only append, and only entries that extend the head.
func TestRuntimeRoleCannotTamper(t *testing.T) {
	e := newEnv(t)
	e.seed(t, 3)
	ctx := testCtx(t)
	for _, stmt := range []string{
		`UPDATE platform_audit_log SET actor_id = 'x' WHERE seq = 2`,
		`DELETE FROM platform_audit_log WHERE seq = 3`,
		`TRUNCATE platform_audit_log`,
		`UPDATE platform_audit_head SET seq = 0`,
		`DELETE FROM platform_audit_head`,
		`INSERT INTO platform_audit_head (id, seq, hash) VALUES (2, 0, '\x00')`,
	} {
		if _, err := e.app.Exec(ctx, stmt); sqlState(err) != "42501" {
			t.Errorf("%s: err = %v, want permission denied", stmt, err)
		}
	}
	// An insert that does not extend the head is refused by the trigger.
	for _, stmt := range []string{
		`INSERT INTO platform_audit_log (seq, occurred_at, actor_type, actor_id, action, outcome, target_type, target_id, request_id, ip, details, prev_hash, hash)
		 SELECT 4, now(), 'system', '', 'a.b', 'success', '', '', '', '', '{}', hash, sha256('x') FROM platform_audit_log WHERE seq = 1`,
		`INSERT INTO platform_audit_log (seq, occurred_at, actor_type, actor_id, action, outcome, target_type, target_id, request_id, ip, details, prev_hash, hash)
		 SELECT 6, now(), 'system', '', 'a.b', 'success', '', '', '', '', '{}', hash, sha256('y') FROM platform_audit_head`,
	} {
		if _, err := e.app.Exec(ctx, stmt); sqlState(err) != "40001" {
			t.Errorf("non-extending insert: err = %v, want 40001", err)
		}
	}
	mustVerify(t, e.app)
}

// Even the table owner cannot change entries while the triggers are on.
func TestOwnerBlockedByTriggers(t *testing.T) {
	e := newEnv(t)
	e.seed(t, 2)
	ctx := testCtx(t)
	for _, stmt := range []string{
		`UPDATE platform_audit_log SET actor_id = 'x' WHERE seq = 1`,
		`DELETE FROM platform_audit_log WHERE seq = 2`,
		`TRUNCATE platform_audit_log`,
		`DELETE FROM platform_audit_head`,
	} {
		if _, err := e.owner.Exec(ctx, stmt); sqlState(err) != "42501" {
			t.Errorf("%s: err = %v, want 42501", stmt, err)
		}
	}
	mustVerify(t, e.app)
}

// tamper runs stmts with triggers disabled (as a superuser or the schema
// owner could) inside a transaction that is rolled back, and returns the
// verification result seen inside it.
func (e *env) tamper(t *testing.T, anchors []Anchor, stmts ...string) error {
	t.Helper()
	ctx := testCtx(t)
	tx, err := e.owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	for _, s := range stmts {
		if _, err := tx.Exec(ctx, s); err != nil {
			t.Fatalf("tamper %q: %v", s, err)
		}
	}
	_, err = Verify(ctx, tx, anchors)
	return err
}

// The roadmap exit criterion: tampering with any entry is detected.
func TestVerifierDetectsTamperingWithAnyEntry(t *testing.T) {
	e := newEnv(t)
	const n = 5
	e.seed(t, n)
	mustVerify(t, e.app)

	columns := map[string]string{
		"seq":         `seq = seq + 1000`,
		"occurred_at": `occurred_at = occurred_at + interval '1 microsecond'`,
		"actor_type":  `actor_type = CASE WHEN actor_type = 'system' THEN 'operator' ELSE 'system' END`,
		"actor_id":    `actor_id = actor_id || 'x'`,
		"action":      `action = action || 'x'`,
		"outcome":     `outcome = CASE WHEN outcome = 'success' THEN 'failure' ELSE 'success' END`,
		"target_type": `target_type = target_type || 'x'`,
		"target_id":   `target_id = target_id || 'x'`,
		"request_id":  `request_id = request_id || 'x'`,
		"ip":          `ip = '198.51.100.1'`,
		"details":     `details = '{"i":"999"}'`,
		"details_fmt": `details = replace(details, ':', ': ')`,
		"prev_hash":   `prev_hash = sha256(prev_hash)`,
		"hash":        `hash = sha256(hash)`,
	}
	for seq := 1; seq <= n; seq++ {
		for col, set := range columns {
			t.Run(fmt.Sprintf("modify_%s_at_%d", col, seq), func(t *testing.T) {
				err := e.tamper(t, nil, fmt.Sprintf(`UPDATE platform_audit_log SET %s WHERE seq = %d`, set, seq))
				if !IsTampered(err) {
					t.Fatalf("not detected: %v", err)
				}
			})
		}
		t.Run(fmt.Sprintf("delete_%d", seq), func(t *testing.T) {
			err := e.tamper(t, nil, fmt.Sprintf(`DELETE FROM platform_audit_log WHERE seq = %d`, seq))
			te, ok := errors.AsType[*TamperError](err)
			if !ok {
				t.Fatalf("not detected: %v", err)
			}
			// A missing middle entry is reported as such, at its position.
			if seq < n && (te.Seq != int64(seq) || !strings.Contains(te.Reason, "missing")) {
				t.Fatalf("reported %v", te)
			}
		})
	}
	t.Run("swap_adjacent", func(t *testing.T) {
		err := e.tamper(t, nil,
			`UPDATE platform_audit_log SET seq = 1002 WHERE seq = 2`,
			`UPDATE platform_audit_log SET seq = 2 WHERE seq = 3`,
			`UPDATE platform_audit_log SET seq = 3 WHERE seq = 1002`)
		if !IsTampered(err) {
			t.Fatalf("not detected: %v", err)
		}
	})
	t.Run("insert_forged_entry_at_end", func(t *testing.T) {
		err := e.tamper(t, nil, `INSERT INTO platform_audit_log
			(seq, occurred_at, actor_type, actor_id, action, outcome, target_type, target_id, request_id, ip, details, prev_hash, hash)
			SELECT seq + 1, now(), 'system', '', 'a.b', 'success', '', '', '', '', '{}', hash, sha256(hash) FROM platform_audit_log WHERE seq = 5`)
		if !IsTampered(err) {
			t.Fatalf("not detected: %v", err)
		}
	})
	t.Run("move_head_back", func(t *testing.T) {
		if err := e.tamper(t, nil, `UPDATE platform_audit_head SET seq = 4`); !IsTampered(err) {
			t.Fatalf("not detected: %v", err)
		}
	})
}

// Replacing an entry with a forgery whose own hash is correct (computed
// with the code, linked to its predecessor) is caught by the next entry's
// link.
func TestVerifierDetectsSelfConsistentForgery(t *testing.T) {
	e := newEnv(t)
	e.seed(t, 4)
	ctx := testCtx(t)
	var f Entry
	var details string
	if err := e.owner.QueryRow(ctx, `SELECT seq, occurred_at, actor_type, actor_id, action, outcome, target_type, target_id, request_id, ip, details, prev_hash
		FROM platform_audit_log WHERE seq = 3`).Scan(&f.Seq, &f.OccurredAt, &f.ActorType, &f.ActorID, &f.Action, &f.Outcome,
		&f.TargetType, &f.TargetID, &f.RequestID, &f.IP, &details, &f.PrevHash); err != nil {
		t.Fatal(err)
	}
	f.OccurredAt = f.OccurredAt.UTC()
	f.ActorID = "forger"
	h := computeHash(&f, []byte(details))
	err := e.tamper(t, nil, fmt.Sprintf(`UPDATE platform_audit_log SET actor_id = 'forger', hash = '\x%x' WHERE seq = 3`, h))
	te, ok := errors.AsType[*TamperError](err)
	if !ok || te.Seq != 4 || !strings.Contains(te.Reason, "previous-hash") {
		t.Fatalf("got %v, want a broken link at seq 4", err)
	}
}

func TestVerifyRejectsBadGenesisAnchor(t *testing.T) {
	e := newEnv(t)
	e.seed(t, 1)
	if _, err := Verify(testCtx(t), e.app, []Anchor{{Seq: 0, Hash: make([]byte, 31)}}); !IsTampered(err) {
		t.Fatalf("seq 0 anchor with a non-zero hash accepted: %v", err)
	}
}

// Truncating the tail and rewinding the head leaves a consistent chain;
// only an anchor recorded outside the database exposes it.
func TestAnchorDetectsTruncatedTail(t *testing.T) {
	e := newEnv(t)
	e.seed(t, 4)
	seq, hash, err := Head(testCtx(t), e.app)
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`DELETE FROM platform_audit_log WHERE seq = 4`,
		`UPDATE platform_audit_head SET seq = 3, hash = (SELECT hash FROM platform_audit_log WHERE seq = 3)`,
	}
	if err := e.tamper(t, nil, stmts...); err != nil {
		t.Fatalf("without an anchor the rewound chain is consistent, got %v", err)
	}
	if err := e.tamper(t, []Anchor{{Seq: seq, Hash: hash}}, stmts...); !IsTampered(err) {
		t.Fatalf("anchor did not detect truncation: %v", err)
	}
}

// Rewriting an entry and recomputing every later hash (and the head) is
// detected by an earlier anchor.
func TestAnchorDetectsRecomputedChain(t *testing.T) {
	e := newEnv(t)
	e.seed(t, 4)
	ctx := testCtx(t)
	_, oldHash, err := Head(ctx, e.app)
	if err != nil {
		t.Fatal(err)
	}

	// Recompute the chain in Go after changing entry 2, as an attacker with
	// the source code would.
	rows, err := e.owner.Query(ctx, `SELECT seq, occurred_at, actor_type, actor_id, action, outcome, target_type, target_id, request_id, ip, details FROM platform_audit_log ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		e       Entry
		details string
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.e.Seq, &r.e.OccurredAt, &r.e.ActorType, &r.e.ActorID, &r.e.Action, &r.e.Outcome,
			&r.e.TargetType, &r.e.TargetID, &r.e.RequestID, &r.e.IP, &r.details); err != nil {
			t.Fatal(err)
		}
		r.e.OccurredAt = r.e.OccurredAt.UTC()
		all = append(all, r)
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	all[1].e.ActorID = "someone-else"
	prev := make([]byte, 32)
	var stmts []string
	for _, r := range all {
		r.e.PrevHash = prev
		h := computeHash(&r.e, []byte(r.details))
		stmts = append(stmts, fmt.Sprintf(`UPDATE platform_audit_log SET actor_id = '%s', prev_hash = '\x%x', hash = '\x%x' WHERE seq = %d`,
			r.e.ActorID, prev, h, r.e.Seq))
		prev = h
	}
	stmts = append(stmts, fmt.Sprintf(`UPDATE platform_audit_head SET hash = '\x%x'`, prev))

	if err := e.tamper(t, nil, stmts...); err != nil {
		t.Fatalf("a fully recomputed chain is self-consistent, got %v", err)
	}
	if err := e.tamper(t, []Anchor{{Seq: 4, Hash: oldHash}}, stmts...); !IsTampered(err) {
		t.Fatalf("anchor did not detect the rewrite: %v", err)
	}
}

func TestListHandler(t *testing.T) {
	e := newEnv(t)
	e.seed(t, 5)
	srv := httptest.NewServer(ListHandler(e.app, discard))
	t.Cleanup(srv.Close)

	get := func(q string) (int, listResponse) {
		t.Helper()
		resp, err := http.Get(srv.URL + q)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out listResponse
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
				t.Fatal(err)
			}
			if resp.Header.Get("Cache-Control") != "no-store" {
				t.Error("missing Cache-Control: no-store")
			}
		}
		return resp.StatusCode, out
	}

	code, page := get("?limit=2")
	if code != 200 || len(page.Entries) != 2 || page.Entries[0].Seq != 1 || page.Next == nil || *page.Next != 2 {
		t.Fatalf("page 1: %d %+v", code, page)
	}
	if string(page.Entries[0].Details) != `{"i":"0"}` || len(page.Entries[0].Hash) != 64 {
		t.Fatalf("entry view: %+v", page.Entries[0])
	}
	code, page = get("?after=4&limit=2")
	if code != 200 || len(page.Entries) != 1 || page.Entries[0].Seq != 5 || page.Next != nil {
		t.Fatalf("last page: %d %+v", code, page)
	}
	code, page = get("")
	if code != 200 || len(page.Entries) != 5 {
		t.Fatalf("default page: %d %+v", code, page)
	}
	for _, bad := range []string{"?limit=0", "?limit=201", "?limit=x", "?after=-1", "?after=x"} {
		if code, _ := get(bad); code != http.StatusBadRequest {
			t.Errorf("%s: status %d", bad, code)
		}
	}
}
