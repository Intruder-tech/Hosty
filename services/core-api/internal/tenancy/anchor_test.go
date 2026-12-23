package tenancy

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
)

// appendTenant appends n entries to the organization's chain as its runtime
// role.
func (e *env) appendTenant(t *testing.T, orgID string, n int) {
	t.Helper()
	if err := e.appendTenantErr(t, orgID, n); err != nil {
		t.Fatalf("append: %v", err)
	}
}

// appendTenantErr is appendTenant for other goroutines: it returns errors.
func (e *env) appendTenantErr(t *testing.T, orgID string, n int) error {
	ctx := testCtx(t)
	np, _ := NamesFor(orgID)
	s, err := e.sec.Read(ctx, np.SecretPath)
	if err != nil {
		return err
	}
	c, err := e.connectAs(ctx, s.Data["username"], s.Data["password"], np.Database)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	for i := range n {
		err := pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
			_, err := audit.TenantChain(orgID).Append(ctx, tx, audit.Entry{
				ActorType: audit.ActorOrgUser, ActorID: "u1", Action: "identity.session.created", Outcome: audit.Success,
				TargetType: "user", TargetID: "u1", Details: map[string]string{"i": strconv.Itoa(i)},
			})
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// superConnIn connects to database db as the superuser.
func (e *env) superConnIn(t *testing.T, db string) *pgx.Conn {
	t.Helper()
	u, _ := url.Parse(e.adminURL)
	u.Path = "/" + db
	c, err := pgx.Connect(testCtx(t), u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(testCtx(t)) })
	return c
}

func (e *env) anchorRows(t *testing.T, orgID string) []audit.Anchor {
	t.Helper()
	as, err := e.store.anchors(testCtx(t), orgID)
	if err != nil {
		t.Fatal(err)
	}
	return as
}

func (e *env) countAction(t *testing.T, orgID, action string) int {
	t.Helper()
	n := 0
	for _, a := range e.auditActions(t, orgID) {
		if a == action {
			n++
		}
	}
	return n
}

func TestTenantAuditChainIsAppendOnly(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "chain-shape")[0]
	n, _ := NamesFor(o.ID)

	// The genesis computed by the migration matches the Go definition.
	c, err := e.appConn(t, o.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	seq, head, err := audit.TenantChain(o.ID).Head(ctx, c)
	if err != nil || seq != 0 || !bytes.Equal(head, audit.TenantGenesis(o.ID)) {
		t.Fatalf("genesis head: %d %x %v", seq, head, err)
	}

	e.appendTenant(t, o.ID, 3)
	rep, err := audit.TenantChain(o.ID).Verify(ctx, c, nil)
	if err != nil || rep.Entries != 3 || rep.LastSeq != 3 {
		t.Fatalf("verify: %+v %v", rep, err)
	}
	// Another organization's genesis does not verify this chain.
	if _, err := audit.TenantChain("01a2a38d-0000-7000-8000-000000000000").Verify(ctx, c, nil); !audit.IsTampered(err) {
		t.Fatalf("foreign genesis accepted: %v", err)
	}

	forged := `INSERT INTO audit_log VALUES (9, now(), 'system', 's', 'a.b', 'success', '', '', '', '', '{}', '\x` +
		fmt.Sprintf("%064x", 0) + `', '\x` + fmt.Sprintf("%064x", 1) + `')`
	for _, tc := range []struct{ q, want string }{
		{`UPDATE audit_log SET outcome = 'failure' WHERE seq = 1`, "42501"},
		{`DELETE FROM audit_log WHERE seq = 3`, "42501"},
		{`TRUNCATE audit_log`, "42501"},
		{`UPDATE audit_head SET seq = 0`, "42501"},
		{`DELETE FROM audit_head`, "42501"},
		{`ALTER TABLE audit_log DISABLE TRIGGER USER`, "42501"},
		{forged, "40001"}, // does not extend the head
	} {
		if _, err := c.Exec(ctx, tc.q); sqlState(err) != tc.want {
			t.Errorf("%s: got %v, want SQLSTATE %s", tc.q, err, tc.want)
		}
	}
	// An unknown actor type is refused by the database even when the entry
	// extends the head.
	_, head, _ = audit.TenantChain(o.ID).Head(ctx, c)
	if _, err := c.Exec(ctx, `INSERT INTO audit_log VALUES (4, now(), 'robot', 's', 'a.b', 'success', '', '', '', '', '{}', $1, $2)`,
		head, bytes.Repeat([]byte{9}, 32)); sqlState(err) != "23514" {
		t.Errorf("unknown actor type: %v", err)
	}
	var owner string
	if err := c.QueryRow(ctx, `SELECT tableowner FROM pg_tables WHERE tablename = 'audit_log'`).Scan(&owner); err != nil || owner != n.Owner {
		t.Fatalf("owner %q %v", owner, err)
	}
	if rep, err := audit.TenantChain(o.ID).Verify(ctx, c, nil); err != nil || rep.Entries != 3 {
		t.Fatalf("after refused writes: %+v %v", rep, err)
	}
}

func TestAnchorAuditRecordsTheHead(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "anchor-me")[0]
	r := e.newRouter(t, RouterOptions{StatusTTL: -1, MinMigration: shippedVersion(t)})

	a, err := r.AnchorAudit(ctx, o.ID)
	if err != nil || a.Seq != 0 || !bytes.Equal(a.Hash, audit.TenantGenesis(o.ID)) || len(e.anchorRows(t, o.ID)) != 0 {
		t.Fatalf("empty chain: %+v %v", a, err)
	}
	e.appendTenant(t, o.ID, 2)
	if a, err = r.AnchorAudit(ctx, o.ID); err != nil || a.Seq != 2 {
		t.Fatalf("anchor: %+v %v", a, err)
	}
	// Unchanged head: no new row. A second instance agrees.
	other := e.newRouter(t, RouterOptions{StatusTTL: -1})
	if _, err := other.AnchorAudit(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	e.appendTenant(t, o.ID, 1)
	if a, err = r.AnchorAudit(ctx, o.ID); err != nil || a.Seq != 3 {
		t.Fatalf("anchor: %+v %v", a, err)
	}
	if rows := e.anchorRows(t, o.ID); len(rows) != 2 || rows[0].Seq != 2 || rows[1].Seq != 3 || !bytes.Equal(rows[1].Hash, a.Hash) {
		t.Fatalf("anchors: %+v", rows)
	}
	// Anchoring reads tenants without opening request pools.
	if n := r.poolCount(); n != 0 {
		t.Fatalf("%d pools opened by anchoring", n)
	}
	// With a request pool open, anchoring uses it.
	conn, err := r.Acquire(ctx, orgPrincipal(o.ID))
	if err != nil {
		t.Fatal(err)
	}
	conn.Release()
	e.appendTenant(t, o.ID, 1)
	if a, err = r.AnchorAudit(ctx, o.ID); err != nil || a.Seq != 4 || r.poolCount() != 1 {
		t.Fatalf("anchor with an open pool: %+v %v", a, err)
	}
	if rep, err := r.VerifyAudit(ctx, o.ID); err != nil || rep.Entries != 4 {
		t.Fatalf("full verification: %+v %v", rep, err)
	}
	// The runtime role cannot change or remove anchors.
	for _, q := range []string{
		`UPDATE tenant_audit_anchors SET seq = 99`,
		`DELETE FROM tenant_audit_anchors`,
		`TRUNCATE tenant_audit_anchors`,
	} {
		if _, err := e.cp.Exec(ctx, q); sqlState(err) != "42501" {
			t.Errorf("%s: %v", q, err)
		}
	}
	// Unknown and malformed organizations are refused.
	for _, id := range []string{"not-an-id", "01a2a38d-0000-7000-8000-000000000000"} {
		if _, err := r.AnchorAudit(ctx, id); !errors.Is(err, ErrTenantUnavailable) {
			t.Errorf("%s: %v", id, err)
		}
		if _, err := r.VerifyAudit(ctx, id); !errors.Is(err, ErrTenantUnavailable) {
			t.Errorf("verify %s: %v", id, err)
		}
	}
}

// Changing an entry after it was anchored, or rewriting the whole chain
// (which needs the tenant owner or a superuser), is detected, recorded in
// the platform audit log once, and stops the anchor from advancing.
func TestAnchorAuditDetectsTampering(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	orgs := e.activeOrgs(t, "tamper-edit", "tamper-rewrite")
	r := e.newRouter(t, RouterOptions{StatusTTL: -1})
	for _, o := range orgs {
		e.appendTenant(t, o.ID, 3)
		if _, err := r.AnchorAudit(ctx, o.ID); err != nil {
			t.Fatal(err)
		}
	}

	edited := orgs[0]
	ne, _ := NamesFor(edited.ID)
	e.superExecIn(t, ne.Database, `ALTER TABLE audit_log DISABLE TRIGGER USER;
		UPDATE audit_log SET outcome = 'failure' WHERE seq = 3;
		ALTER TABLE audit_log ENABLE TRIGGER USER`)
	e.appendTenant(t, edited.ID, 1)
	for range 2 {
		if _, err := r.AnchorAudit(ctx, edited.ID); !audit.IsTampered(err) {
			t.Fatalf("edited anchored entry: %v", err)
		}
	}
	if n := e.countAction(t, edited.ID, "tenancy.audit.verification_failed"); n != 1 {
		t.Fatalf("%d failure records, want 1", n)
	}
	if rows := e.anchorRows(t, edited.ID); rows[len(rows)-1].Seq != 3 {
		t.Fatalf("anchor advanced past tampering: %+v", rows)
	}

	// Rewritten from scratch, with valid hashes: only the anchor shows it.
	rewritten := orgs[1]
	nr, _ := NamesFor(rewritten.ID)
	e.superExecIn(t, nr.Database, fmt.Sprintf(`ALTER TABLE audit_log DISABLE TRIGGER USER;
		ALTER TABLE audit_head DISABLE TRIGGER USER;
		DELETE FROM audit_log;
		UPDATE audit_head SET seq = 0, hash = '\x%x';
		ALTER TABLE audit_log ENABLE TRIGGER USER;
		ALTER TABLE audit_head ENABLE TRIGGER USER`, audit.TenantGenesis(rewritten.ID)))
	e.appendTenant(t, rewritten.ID, 4)
	c, err := e.appConn(t, rewritten.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	if _, err := audit.TenantChain(rewritten.ID).Verify(ctx, c, nil); err != nil {
		t.Fatalf("the rewritten chain is self-consistent: %v", err)
	}
	if _, err := r.AnchorAudit(ctx, rewritten.ID); !audit.IsTampered(err) {
		t.Fatalf("rewritten chain anchored: %v", err)
	}
	if _, err := r.VerifyAudit(ctx, rewritten.ID); !audit.IsTampered(err) {
		t.Fatalf("rewritten chain verified against its anchors: %v", err)
	}
	if n := e.countAction(t, rewritten.ID, "tenancy.audit.verification_failed"); n != 1 {
		t.Fatalf("%d failure records, want 1", n)
	}
	if _, err := audit.Verify(ctx, e.cp, nil); err != nil {
		t.Fatalf("platform chain: %v", err)
	}
}

// One organization's entries never verify in another's chain: the genesis
// binds each chain to its organization.
func TestTenantChainsAreBoundToTheirOrganization(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	orgs := e.activeOrgs(t, "chain-source", "chain-target")
	src, dst := orgs[0], orgs[1]
	e.appendTenant(t, src.ID, 2)
	ns, _ := NamesFor(src.ID)
	nd, _ := NamesFor(dst.ID)
	sc, dc := e.superConnIn(t, ns.Database), e.superConnIn(t, nd.Database)

	rows, err := sc.Query(ctx, `SELECT seq, occurred_at, actor_type, actor_id, action, outcome, target_type, target_id,
		request_id, ip, details, prev_hash, hash FROM audit_log ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	copied, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) ([]any, error) { return r.Values() })
	if err != nil {
		t.Fatal(err)
	}
	_, srcHead, err := audit.TenantChain(src.ID).Head(ctx, sc)
	if err != nil {
		t.Fatal(err)
	}
	// Copy the entries and head as a superuser, bypassing the triggers.
	for _, q := range []string{`ALTER TABLE audit_log DISABLE TRIGGER USER`, `ALTER TABLE audit_head DISABLE TRIGGER USER`} {
		if _, err := dc.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range copied {
		if _, err := dc.Exec(ctx, `INSERT INTO audit_log VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`, v...); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := dc.Exec(ctx, `UPDATE audit_head SET seq = $1, hash = $2`, len(copied), srcHead); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`ALTER TABLE audit_log ENABLE TRIGGER USER`, `ALTER TABLE audit_head ENABLE TRIGGER USER`} {
		if _, err := dc.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}

	rt := e.newRouter(t, RouterOptions{StatusTTL: -1})
	if _, err := rt.VerifyAudit(ctx, dst.ID); !audit.IsTampered(err) {
		t.Fatalf("copied chain verified: %v", err)
	}
	if _, err := rt.AnchorAudit(ctx, dst.ID); !audit.IsTampered(err) {
		t.Fatalf("copied chain anchored: %v", err)
	}
	if rep, err := rt.VerifyAudit(ctx, src.ID); err != nil || rep.Entries != 2 {
		t.Fatalf("source chain: %+v %v", rep, err)
	}
}

func TestAnchorConflictIsAFork(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "anchor-fork")[0]
	a := audit.Anchor{Seq: 5, Hash: bytes.Repeat([]byte{1}, 32)}
	if err := e.store.addAnchor(ctx, o.ID, a); err != nil {
		t.Fatal(err)
	}
	if err := e.store.addAnchor(ctx, o.ID, a); err != nil {
		t.Fatalf("same anchor twice: %v", err)
	}
	if err := e.store.addAnchor(ctx, o.ID, audit.Anchor{Seq: 5, Hash: bytes.Repeat([]byte{2}, 32)}); !audit.IsTampered(err) {
		t.Fatalf("conflicting anchor: %v", err)
	}
}

// Passes cover active organizations in batches and wrap around.
func TestAnchorPassCoversActiveOrganizations(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	orgs := e.activeOrgs(t, "pass-a", "pass-b", "pass-c")
	suspended := e.activeOrgs(t, "pass-suspended")[0]
	if err := e.superExec(ctx, `UPDATE organizations SET status = 'suspended' WHERE id = '`+suspended.ID+`'`); err != nil {
		t.Fatal(err)
	}
	for _, o := range append(orgs, suspended) {
		e.appendTenant(t, o.ID, 1)
	}
	r := e.newRouter(t, RouterOptions{StatusTTL: -1})
	cursor := r.anchorPass(ctx, "", 2)
	if cursor == "" {
		t.Fatal("a full batch must leave a cursor")
	}
	if next := r.anchorPass(ctx, cursor, 2); next != "" {
		t.Fatalf("the last batch must wrap around, got %q", next)
	}
	for _, o := range orgs {
		if rows := e.anchorRows(t, o.ID); len(rows) != 1 || rows[0].Seq != 1 {
			t.Errorf("%s: anchors %+v", o.Slug, rows)
		}
	}
	if rows := e.anchorRows(t, suspended.ID); len(rows) != 0 {
		t.Errorf("suspended organization anchored: %+v", rows)
	}
}

func tamperReason(t *testing.T, err error) string {
	t.Helper()
	var te *audit.TamperError
	if !errors.As(err, &te) {
		t.Fatalf("want a broken chain, got %v", err)
	}
	return te.Reason
}

// Removing the anchored entry, or everything from it on, is reported as
// such.
func TestAnchorAuditDetectsRemovedEntries(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	orgs := e.activeOrgs(t, "removed-anchor", "truncated-log")
	r := e.newRouter(t, RouterOptions{StatusTTL: -1})
	for _, o := range orgs {
		e.appendTenant(t, o.ID, 3)
		if _, err := r.AnchorAudit(ctx, o.ID); err != nil {
			t.Fatal(err)
		}
		e.appendTenant(t, o.ID, 1)
	}
	for i, q := range []string{`seq = 3`, `seq >= 3`} {
		n, _ := NamesFor(orgs[i].ID)
		e.superExecIn(t, n.Database, `ALTER TABLE audit_log DISABLE TRIGGER USER;
			ALTER TABLE audit_head DISABLE TRIGGER USER;
			DELETE FROM audit_log WHERE `+q+`;
			ALTER TABLE audit_log ENABLE TRIGGER USER;
			ALTER TABLE audit_head ENABLE TRIGGER USER`)
	}
	_, err := r.AnchorAudit(ctx, orgs[0].ID)
	if got := tamperReason(t, err); got != "anchored entry is missing" {
		t.Errorf("removed anchored entry: %q", got)
	}
	_, err = r.AnchorAudit(ctx, orgs[1].ID)
	if got := tamperReason(t, err); got != "anchored entry is missing (log truncated)" {
		t.Errorf("truncated log: %q", got)
	}
}

// The one-off connection used for anchoring checks the tenant identity, as
// request pools do.
func TestAnchorAuditChecksTenantIdentity(t *testing.T) {
	e := newEnv(t)
	o := e.activeOrgs(t, "anchor-identity")[0]
	n, _ := NamesFor(o.ID)
	e.superExecIn(t, n.Database, `ALTER TABLE tenant_identity DISABLE TRIGGER USER;
		UPDATE tenant_identity SET organization_id = gen_random_uuid();
		ALTER TABLE tenant_identity ENABLE TRIGGER USER`)
	r := e.newRouter(t, RouterOptions{StatusTTL: -1})
	if _, err := r.AnchorAudit(testCtx(t), o.ID); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("want identity mismatch, got %v", err)
	}
}

// Entries appended while a chain is anchored never look like tampering:
// log and head are read from one snapshot.
func TestAnchorAuditDuringAppends(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "busy-chain")[0]
	r := e.newRouter(t, RouterOptions{StatusTTL: -1})
	done := make(chan error, 1)
	go func() { done <- e.appendTenantErr(t, o.ID, 200) }()
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("append: %v", err)
			}
			if a, err := r.AnchorAudit(ctx, o.ID); err != nil || a.Seq != 200 {
				t.Fatalf("final anchor: %+v %v", a, err)
			}
			return
		default:
		}
		if _, err := r.AnchorAudit(ctx, o.ID); err != nil {
			t.Fatalf("anchoring during appends: %v", err)
		}
	}
}

// A backlog larger than the per-pass bound is anchored over several passes.
func TestAnchorAuditBoundsEachPass(t *testing.T) {
	e := newEnv(t)
	ctx := testCtx(t)
	o := e.activeOrgs(t, "backlog")[0]
	r := e.newRouter(t, RouterOptions{StatusTTL: -1})
	r.anchorMax = 2
	e.appendTenant(t, o.ID, 5)
	for _, want := range []int64{2, 4, 5, 5} {
		if a, err := r.AnchorAudit(ctx, o.ID); err != nil || a.Seq != want {
			t.Fatalf("anchor: %+v %v; want seq %d", a, err, want)
		}
	}
	if rows := e.anchorRows(t, o.ID); len(rows) != 3 {
		t.Fatalf("anchors: %+v", rows)
	}
	// Tampering beyond the bound is found by a later pass.
	e.appendTenant(t, o.ID, 3)
	n, _ := NamesFor(o.ID)
	e.superExecIn(t, n.Database, `ALTER TABLE audit_log DISABLE TRIGGER USER;
		UPDATE audit_log SET outcome = 'failure' WHERE seq = 8;
		ALTER TABLE audit_log ENABLE TRIGGER USER`)
	if a, err := r.AnchorAudit(ctx, o.ID); err != nil || a.Seq != 7 {
		t.Fatalf("anchor before the tampered entry: %+v %v", a, err)
	}
	if _, err := r.AnchorAudit(ctx, o.ID); !audit.IsTampered(err) {
		t.Fatalf("tampered entry beyond the bound: %v", err)
	}
}
