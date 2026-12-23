package authz

import (
	"context"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// testPolicy covers both realms, conditions and an AAL 1 action.
func testPolicy() Policy {
	return Policy{
		Actions: []ActionSpec{
			{Name: "platform.organizations.read", MinAAL: 2, Description: "d"},
			{Name: "platform.organizations.create", MinAAL: 2, Description: "d"},
			{Name: "org.members.read", MinAAL: 1, Description: "d"},
			{Name: "org.members.invite", MinAAL: 2, Description: "d"},
			{Name: "org.tasks.update", MinAAL: 1, Description: "d"},
			{Name: "org.branch_reports.read", MinAAL: 1, Description: "d"},
		},
		Roles: []Role{
			{Name: "platform_admin", Realm: RealmPlatform, Grants: []Grant{
				{Action: "platform.organizations.read"}, {Action: "platform.organizations.create"},
			}},
			{Name: "platform_viewer", Realm: RealmPlatform, Grants: []Grant{{Action: "platform.organizations.read"}}},
			{Name: "org_admin", Realm: RealmOrg, Grants: []Grant{
				{Action: "org.members.read"}, {Action: "org.members.invite"}, {Action: "org.tasks.update"},
			}},
			{Name: "employee", Realm: RealmOrg, Grants: []Grant{
				{Action: "org.members.read"},
				{Action: "org.tasks.update", When: []Condition{{Resource: "assignee_id", Principal: "id"}}},
				{Action: "org.branch_reports.read", When: []Condition{{Resource: "branch_id", Principal: "branch_id"}}},
			}},
		},
	}
}

func mustEvaluator(t *testing.T, p Policy) *Evaluator {
	t.Helper()
	e, err := NewEvaluator(p)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestAuthorizeDecisions(t *testing.T) {
	e := mustEvaluator(t, testPolicy())
	padmin := Principal{Realm: RealmPlatform, ID: "pa1", AAL: 2, Roles: []string{"platform_admin"}}
	viewer := Principal{Realm: RealmPlatform, ID: "pv1", AAL: 2, Roles: []string{"platform_viewer"}}
	oadmin := Principal{Realm: RealmOrg, ID: "u1", OrgID: "orgA", AAL: 2, Roles: []string{"org_admin"}}
	emp := Principal{Realm: RealmOrg, ID: "u2", OrgID: "orgA", AAL: 1, Roles: []string{"employee"},
		Attrs: map[string]string{"branch_id": "b1"}}
	inA := Resource{OrgID: "orgA"}
	with := func(p Principal, f func(*Principal)) Principal { f(&p); return p }

	tests := []struct {
		name   string
		p      Principal
		action Action
		res    Resource
		allow  bool
		reason Reason
	}{
		{"platform admin creates org", padmin, "platform.organizations.create", Resource{}, true, Allowed},
		{"viewer reads orgs", viewer, "platform.organizations.read", Resource{}, true, Allowed},
		{"viewer cannot create orgs", viewer, "platform.organizations.create", Resource{}, false, NoGrant},
		{"unknown action denied", padmin, "platform.organizations.delete", Resource{}, false, UnknownAction},
		{"empty action denied", padmin, "", Resource{}, false, UnknownAction},
		{"aal 1 platform admin denied", with(padmin, func(p *Principal) { p.AAL = 1 }), "platform.organizations.read", Resource{}, false, InsufficientAAL},
		{"no roles denied", with(padmin, func(p *Principal) { p.Roles = nil }), "platform.organizations.read", Resource{}, false, NoGrant},
		{"unknown role ignored", with(padmin, func(p *Principal) { p.Roles = []string{"root", "superuser"} }), "platform.organizations.read", Resource{}, false, NoGrant},
		{"missing principal id", with(padmin, func(p *Principal) { p.ID = "" }), "platform.organizations.read", Resource{}, false, InvalidPrincipal},
		{"missing realm", with(padmin, func(p *Principal) { p.Realm = "" }), "platform.organizations.read", Resource{}, false, InvalidPrincipal},
		{"bogus realm", with(padmin, func(p *Principal) { p.Realm = "root" }), "platform.organizations.read", Resource{}, false, InvalidPrincipal},
		{"platform admin cannot act in org realm", padmin, "org.members.read", inA, false, RealmMismatch},
		{"org role on platform principal ignored", with(padmin, func(p *Principal) { p.Roles = []string{"org_admin"} }), "platform.organizations.read", Resource{}, false, NoGrant},
		{"org admin cannot act in platform realm", oadmin, "platform.organizations.read", Resource{}, false, RealmMismatch},
		{"platform role on org principal ignored", with(oadmin, func(p *Principal) { p.Roles = []string{"platform_admin"} }), "org.members.read", inA, false, NoGrant},
		{"org admin reads own org", oadmin, "org.members.read", inA, true, Allowed},
		{"org admin invites", oadmin, "org.members.invite", inA, true, Allowed},
		{"cross-tenant denied", oadmin, "org.members.read", Resource{OrgID: "orgB"}, false, TenantMismatch},
		{"resource without org denied", oadmin, "org.members.read", Resource{}, false, TenantMismatch},
		{"org principal without org", with(oadmin, func(p *Principal) { p.OrgID = "" }), "org.members.read", Resource{}, false, InvalidPrincipal},
		{"employee aal 1 meets aal 1 action", emp, "org.members.read", inA, true, Allowed},
		{"employee aal 1 below aal 2 action", emp, "org.members.invite", inA, false, InsufficientAAL},
		{"employee updates own task", emp, "org.tasks.update", Resource{OrgID: "orgA", Attrs: map[string]string{"assignee_id": "u2"}}, true, Allowed},
		{"employee cannot update others' task", emp, "org.tasks.update", Resource{OrgID: "orgA", Attrs: map[string]string{"assignee_id": "u9"}}, false, NoGrant},
		{"condition attribute missing on resource", emp, "org.tasks.update", inA, false, NoGrant},
		{"empty attribute never matches", with(emp, func(p *Principal) { p.Attrs = map[string]string{"branch_id": ""} }), "org.branch_reports.read",
			Resource{OrgID: "orgA", Attrs: map[string]string{"branch_id": ""}}, false, NoGrant},
		{"employee reads own branch report", emp, "org.branch_reports.read", Resource{OrgID: "orgA", Attrs: map[string]string{"branch_id": "b1"}}, true, Allowed},
		{"employee cannot read other branch", emp, "org.branch_reports.read", Resource{OrgID: "orgA", Attrs: map[string]string{"branch_id": "b2"}}, false, NoGrant},
		{"principal attribute missing", with(emp, func(p *Principal) { p.Attrs = nil }), "org.branch_reports.read", Resource{OrgID: "orgA", Attrs: map[string]string{"branch_id": "b1"}}, false, NoGrant},
		{"second role grants", with(emp, func(p *Principal) { p.AAL = 2; p.Roles = []string{"employee", "org_admin"} }), "org.members.invite", inA, true, Allowed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d, err := e.Authorize(context.Background(), tc.p, tc.action, tc.res)
			if err != nil {
				t.Fatal(err)
			}
			if d.Allow != tc.allow || d.Reason != tc.reason {
				t.Fatalf("got allow=%v reason=%s, want allow=%v reason=%s", d.Allow, d.Reason, tc.allow, tc.reason)
			}
			if d.Allow && d.Role == "" {
				t.Fatal("an allow must name the granting role")
			}
		})
	}
}

func TestPolicyValidation(t *testing.T) {
	spec := func(n Action) ActionSpec { return ActionSpec{Name: n, MinAAL: 2, Description: "d"} }
	for name, tc := range map[string]struct {
		p    Policy
		want string
	}{
		"bad action name":       {Policy{Actions: []ActionSpec{spec("organizations.read")}}, "name must be"},
		"wildcard action":       {Policy{Actions: []ActionSpec{spec("platform.*.read")}}, "name must be"},
		"unknown realm prefix":  {Policy{Actions: []ActionSpec{spec("root.users.read")}}, "name must be"},
		"aal out of range":      {Policy{Actions: []ActionSpec{{Name: "org.a.b", MinAAL: 0, Description: "d"}}}, "MinAAL"},
		"missing description":   {Policy{Actions: []ActionSpec{{Name: "org.a.b", MinAAL: 1}}}, "description"},
		"duplicate action":      {Policy{Actions: []ActionSpec{spec("org.a.b"), spec("org.a.b")}}, "duplicate"},
		"grant of unknown":      {Policy{Roles: []Role{{Name: "r", Realm: RealmOrg, Grants: []Grant{{Action: "org.a.b"}}}}}, "unknown action"},
		"cross-realm grant":     {Policy{Actions: []ActionSpec{spec("platform.a.b")}, Roles: []Role{{Name: "r", Realm: RealmOrg, Grants: []Grant{{Action: "platform.a.b"}}}}}, "cannot grant"},
		"bad role name":         {Policy{Roles: []Role{{Name: "Root!", Realm: RealmOrg}}}, "invalid name"},
		"bad role realm":        {Policy{Roles: []Role{{Name: "r", Realm: "root"}}}, "invalid realm"},
		"duplicate role":        {Policy{Roles: []Role{{Name: "r", Realm: RealmOrg}, {Name: "r", Realm: RealmOrg}}}, "duplicate"},
		"duplicate grant":       {Policy{Actions: []ActionSpec{spec("org.a.b")}, Roles: []Role{{Name: "r", Realm: RealmOrg, Grants: []Grant{{Action: "org.a.b"}, {Action: "org.a.b"}}}}}, "duplicate grant"},
		"empty condition field": {Policy{Actions: []ActionSpec{spec("org.a.b")}, Roles: []Role{{Name: "r", Realm: RealmOrg, Grants: []Grant{{Action: "org.a.b", When: []Condition{{Resource: "owner_id"}}}}}}}, "invalid condition"},
	} {
		_, err := NewEvaluator(tc.p)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want error containing %q", name, err, tc.want)
		}
	}
}

func TestDefaultPolicy(t *testing.T) {
	e := mustEvaluator(t, DefaultPolicy())
	admin := Principal{Realm: RealmPlatform, Kind: "platform_admin", ID: "a", AAL: 2, Roles: []string{RolePlatformAdmin}}
	if got := e.Allowed(admin); len(got) != platformActions(e) {
		t.Fatalf("platform_admin should hold every platform action: %v", got)
	}
	// Held actions are listed whether or not the second factor is recent.
	admin.AuthAt = time.Now()
	if got := e.Allowed(admin); len(got) != platformActions(e) {
		t.Fatalf("with a recent factor: %v", got)
	}
	for _, spec := range e.Catalog() {
		if spec.MinAAL != 2 {
			t.Errorf("%s: every action requires aal 2 (MFA is mandatory in both realms)", spec.Name)
		}
	}
	admin.AAL = 1
	if got := e.Allowed(admin); len(got) != 0 {
		t.Fatalf("aal 1 must hold nothing: %v", got)
	}
}

func TestEvaluatorIsImmutable(t *testing.T) {
	p := testPolicy()
	e := mustEvaluator(t, p)
	// Mutating the caller's policy afterwards must not widen access.
	p.Roles[1].Grants[0].Action = "platform.organizations.create"
	p.Roles[3].Grants[1].When[0] = Condition{Resource: "org_id", Principal: "org_id"}
	viewer := Principal{Realm: RealmPlatform, ID: "v", AAL: 2, Roles: []string{"platform_viewer"}}
	if d, _ := e.Authorize(context.Background(), viewer, "platform.organizations.create", Resource{}); d.Allow {
		t.Fatal("grant changed after construction")
	}
	emp := Principal{Realm: RealmOrg, ID: "u", OrgID: "o", AAL: 1, Roles: []string{"employee"}}
	if d, _ := e.Authorize(context.Background(), emp, "org.tasks.update", Resource{OrgID: "o"}); d.Allow {
		t.Fatal("condition changed after construction")
	}
}

func TestAllowedSkipsConditionalGrants(t *testing.T) {
	e := mustEvaluator(t, testPolicy())
	emp := Principal{Realm: RealmOrg, ID: "u", OrgID: "o", AAL: 2, Roles: []string{"employee"}, Attrs: map[string]string{"branch_id": "b"}}
	got := e.Allowed(emp)
	if len(got) != 1 || got[0] != "org.members.read" {
		t.Fatalf("got %v", got)
	}
}

// Randomized check of the invariants every allow must satisfy, whatever
// the principal claims: known action, matching realm, same tenant, enough
// assurance, and a role that really grants the action.
func TestAllowInvariants(t *testing.T) {
	pol := testPolicy()
	e := mustEvaluator(t, pol)
	r := rand.New(rand.NewPCG(1, 2))
	pick := func(xs []string) string { return xs[r.IntN(len(xs))] }
	realms := []string{"platform", "org", "", "root"}
	orgs := []string{"", "orgA", "orgB"}
	ids := []string{"", "u1", "u2"}
	roleNames := []string{"platform_admin", "platform_viewer", "org_admin", "employee", "root"}
	actions := []string{"platform.organizations.read", "platform.organizations.create", "org.members.read",
		"org.members.invite", "org.tasks.update", "org.branch_reports.read", "org.members.delete", ""}
	granted := map[string]map[Action]bool{}
	for _, role := range pol.Roles {
		granted[role.Name] = map[Action]bool{}
		for _, g := range role.Grants {
			granted[role.Name][g.Action] = true
		}
	}
	specs := map[Action]ActionSpec{}
	for _, a := range pol.Actions {
		specs[a.Name] = a
	}
	allows := 0
	for range 50000 {
		p := Principal{Realm: Realm(pick(realms)), ID: pick(ids), OrgID: pick(orgs), AAL: r.IntN(3),
			Attrs: map[string]string{"branch_id": pick([]string{"", "b1", "b2"})}}
		for range r.IntN(3) {
			p.Roles = append(p.Roles, pick(roleNames))
		}
		res := Resource{OrgID: pick(orgs), Attrs: map[string]string{
			"assignee_id": pick(ids), "branch_id": pick([]string{"", "b1", "b2"})}}
		a := Action(pick(actions))
		d, _ := e.Authorize(context.Background(), p, a, res)
		if !d.Allow {
			continue
		}
		allows++
		spec, known := specs[a]
		switch {
		case !known:
			t.Fatalf("allowed unknown action %q", a)
		case p.ID == "" || p.Realm != a.Realm():
			t.Fatalf("allowed %q for principal %+v", a, p)
		case p.Realm == RealmOrg && (p.OrgID == "" || res.OrgID != p.OrgID):
			t.Fatalf("cross-tenant allow: %+v on %+v", p, res)
		case p.AAL < spec.MinAAL:
			t.Fatalf("allowed below min aal: %+v %q", p, a)
		case !granted[d.Role][a]:
			t.Fatalf("allow by role %q that does not grant %q", d.Role, a)
		}
	}
	if allows == 0 {
		t.Fatal("generator produced no allows; the check is vacuous")
	}
}

func platformActions(e *Evaluator) int {
	n := 0
	for _, a := range e.Catalog() {
		if a.Name.Realm() == RealmPlatform {
			n++
		}
	}
	return n
}

// TestOrgPolicy is the allow/deny table of the organization roles: every
// role against every organization action, on resources inside and outside
// the principal's scope.
func TestOrgPolicy(t *testing.T) {
	e := mustEvaluator(t, DefaultPolicy())
	const org, branch, otherBranch, dept, otherDept, me, other = "o1", "b1", "b2", "d1", "d2", "u1", "u2"
	principal := func(role string) Principal {
		p := Principal{Realm: RealmOrg, Kind: "org_user", ID: me, OrgID: org, AAL: 2, Roles: []string{role}, Attrs: map[string]string{}}
		switch role {
		case RoleOrgBranchAdmin:
			p.Attrs["branch_id"] = branch
		case RoleOrgDepartmentManager, RoleOrgEmployee:
			p.Attrs["branch_id"], p.Attrs["department_id"] = branch, dept
		}
		return p
	}
	resources := map[string]Resource{
		"own branch":       {Type: "branch", ID: branch, OrgID: org},
		"other branch":     {Type: "branch", ID: otherBranch, OrgID: org},
		"own department":   {Type: "department", ID: dept, OrgID: org, Attrs: map[string]string{"branch_id": branch}},
		"branch dept":      {Type: "department", ID: otherDept, OrgID: org, Attrs: map[string]string{"branch_id": branch}},
		"other dept":       {Type: "department", ID: "d3", OrgID: org, Attrs: map[string]string{"branch_id": otherBranch}},
		"self":             {Type: "member", ID: me, OrgID: org, Attrs: map[string]string{"branch_id": branch, "department_id": dept}},
		"department peer":  {Type: "member", ID: other, OrgID: org, Attrs: map[string]string{"branch_id": branch, "department_id": dept}},
		"branch peer":      {Type: "member", ID: other, OrgID: org, Attrs: map[string]string{"branch_id": branch, "department_id": otherDept}},
		"unscoped member":  {Type: "member", ID: other, OrgID: org},
		"other org member": {Type: "member", ID: other, OrgID: "o2", Attrs: map[string]string{"branch_id": branch, "department_id": dept}},
		"catalog":          {OrgID: org},
	}
	type check struct {
		action   Action
		resource string
	}
	all := []check{
		{OrgCatalogRead, "catalog"},
		{OrgBranchesRead, "own branch"}, {OrgBranchesRead, "other branch"},
		{OrgDepartmentsRead, "own department"}, {OrgDepartmentsRead, "branch dept"}, {OrgDepartmentsRead, "other dept"},
		{OrgMembersRead, "self"}, {OrgMembersRead, "department peer"}, {OrgMembersRead, "branch peer"},
		{OrgMembersRead, "unscoped member"}, {OrgMembersRead, "other org member"},
	}
	full := map[check]bool{}
	for _, c := range all {
		full[c] = c.resource != "other org member"
	}
	allowed := map[string]map[check]bool{
		RoleOrgOwner: full,
		RoleOrgAdmin: full,
		RoleOrgBranchAdmin: {
			{OrgBranchesRead, "own branch"}: true, {OrgDepartmentsRead, "own department"}: true, {OrgDepartmentsRead, "branch dept"}: true,
			{OrgMembersRead, "self"}: true, {OrgMembersRead, "department peer"}: true, {OrgMembersRead, "branch peer"}: true,
		},
		RoleOrgDepartmentManager: {
			{OrgBranchesRead, "own branch"}: true, {OrgDepartmentsRead, "own department"}: true,
			{OrgMembersRead, "self"}: true, {OrgMembersRead, "department peer"}: true,
		},
		RoleOrgEmployee: {
			{OrgBranchesRead, "own branch"}: true, {OrgDepartmentsRead, "own department"}: true, {OrgMembersRead, "self"}: true,
		},
		RoleOrgCustomer: {{OrgMembersRead, "self"}: true},
	}
	for role, want := range allowed {
		p := principal(role)
		for _, c := range all {
			d := e.decide(p, c.action, resources[c.resource])
			if d.Allow != want[c] {
				t.Errorf("%s %s on %s: allow=%v (%s), want %v", role, c.action, c.resource, d.Allow, d.Reason, want[c])
			}
		}
		// Platform actions and password-only sessions are always refused.
		if d := e.decide(p, PlatformOrganizationsRead, Resource{}); d.Allow || d.Reason != RealmMismatch {
			t.Errorf("%s reached a platform action: %+v", role, d)
		}
		p.AAL = 1
		if d := e.decide(p, OrgMembersRead, resources["self"]); d.Allow || d.Reason != InsufficientAAL {
			t.Errorf("%s at aal 1: %+v", role, d)
		}
	}
	// A principal without a role, or a scoped role without its scope, gets
	// nothing.
	none := Principal{Realm: RealmOrg, ID: me, OrgID: org, AAL: 2}
	unscoped := principal(RoleOrgEmployee)
	unscoped.Attrs = nil
	for _, p := range []Principal{none, unscoped} {
		for _, c := range all {
			if c.action == OrgMembersRead && c.resource == "self" && len(p.Roles) > 0 {
				continue // self needs no scope
			}
			if d := e.decide(p, c.action, resources[c.resource]); d.Allow {
				t.Errorf("roles %v attrs %v: %s on %s allowed", p.Roles, p.Attrs, c.action, c.resource)
			}
		}
	}
	for _, r := range []string{"owner", "admin", "branch_admin", "department_manager", "employee", "customer"} {
		if OrgRole(r) != "org_"+r {
			t.Errorf("OrgRole(%q) = %q", r, OrgRole(r))
		}
	}
	if OrgRole("platform_admin") != "" || OrgRole("") != "" {
		t.Error("OrgRole maps an unknown role")
	}
}

// TestOrgInvitationPolicy: who may create, view and revoke invitations
// for which scope, and the role ceiling.
func TestOrgInvitationPolicy(t *testing.T) {
	e := mustEvaluator(t, DefaultPolicy())
	const org = "o1"
	scopes := map[string]map[string]string{
		RoleOrgBranchAdmin:       {"branch_id": "b1"},
		RoleOrgDepartmentManager: {"branch_id": "b1", "department_id": "d1"},
		RoleOrgEmployee:          {"branch_id": "b1", "department_id": "d1"},
	}
	invs := map[string]Resource{
		"own department":    {Type: "invitation", ID: "i1", OrgID: org, Attrs: map[string]string{"branch_id": "b1", "department_id": "d1"}},
		"branch department": {Type: "invitation", ID: "i2", OrgID: org, Attrs: map[string]string{"branch_id": "b1", "department_id": "d2"}},
		"branch only":       {Type: "invitation", ID: "i3", OrgID: org, Attrs: map[string]string{"branch_id": "b1"}},
		"other branch":      {Type: "invitation", ID: "i4", OrgID: org, Attrs: map[string]string{"branch_id": "b2", "department_id": "d3"}},
		"unscoped":          {Type: "invitation", ID: "i5", OrgID: org},
		"other org":         {Type: "invitation", ID: "i6", OrgID: "o2", Attrs: map[string]string{"branch_id": "b1", "department_id": "d1"}},
	}
	all := []string{"own department", "branch department", "branch only", "other branch", "unscoped"}
	want := map[string][]string{
		RoleOrgOwner:             all,
		RoleOrgAdmin:             all,
		RoleOrgBranchAdmin:       {"own department", "branch department", "branch only"},
		RoleOrgDepartmentManager: {"own department"},
		RoleOrgEmployee:          nil,
		RoleOrgCustomer:          nil,
	}
	for role, allowed := range want {
		p := Principal{Realm: RealmOrg, ID: "u1", OrgID: org, AAL: 2, AuthAt: time.Now(), Roles: []string{role}, Attrs: scopes[role]}
		for _, a := range []Action{OrgInvitationsCreate, OrgInvitationsRead, OrgInvitationsRevoke, OrgMembersManage} {
			for name, res := range invs {
				w := slices.Contains(allowed, name)
				if d := e.decide(p, a, res); d.Allow != w {
					t.Errorf("%s %s on %s: allow=%v (%s), want %v", role, a, name, d.Allow, d.Reason, w)
				}
			}
		}
	}
	ceiling := map[string][]string{
		RoleOrgOwner:             {"owner", "admin", "branch_admin", "department_manager", "employee", "customer"},
		RoleOrgAdmin:             {"branch_admin", "department_manager", "employee", "customer"},
		RoleOrgBranchAdmin:       {"department_manager", "employee", "customer"},
		RoleOrgDepartmentManager: {"employee", "customer"},
		RoleOrgEmployee:          {"customer"},
		RoleOrgCustomer:          nil,
		RolePlatformAdmin:        nil,
	}
	for holder, grantable := range ceiling {
		for _, r := range []string{"owner", "admin", "branch_admin", "department_manager", "employee", "customer", "superuser", ""} {
			if got := OrgRoleCeiling(holder, r); got != slices.Contains(grantable, r) {
				t.Errorf("OrgRoleCeiling(%s, %q) = %v", holder, r, got)
			}
		}
	}
}

func TestRecentAuth(t *testing.T) {
	e := mustEvaluator(t, DefaultPolicy())
	res := Resource{Type: "member", ID: "m1", OrgID: "o1"}
	at := func(age time.Duration) Principal {
		p := Principal{Realm: RealmOrg, ID: "u1", OrgID: "o1", AAL: 2, Roles: []string{RoleOrgAdmin}}
		if age >= 0 {
			p.AuthAt = time.Now().Add(-age)
		}
		return p
	}
	for _, c := range []struct {
		name   string
		p      Principal
		action Action
		want   Reason
	}{
		{"fresh", at(time.Minute), OrgMembersManage, Allowed},
		{"just inside the window", at(RecentAuthWindow - 5*time.Second), OrgMembersManage, Allowed},
		{"stale", at(RecentAuthWindow + 5*time.Second), OrgMembersManage, StaleAuthentication},
		{"unknown", at(-1), OrgMembersManage, StaleAuthentication},
		{"stale invitation", at(time.Hour), OrgInvitationsCreate, StaleAuthentication},
		{"stale but not privileged", at(time.Hour), OrgMembersRead, Allowed},
		{"unknown but not privileged", at(-1), OrgInvitationsRevoke, Allowed},
	} {
		if d := e.decide(c.p, c.action, res); d.Reason != c.want || d.Allow != (c.want == Allowed) {
			t.Errorf("%s: %+v, want %s", c.name, d, c.want)
		}
	}
	// Without a grant the refusal is the grant's, not freshness: nobody
	// is asked to verify for something they could not do anyway.
	p := at(-1)
	p.Roles = []string{RoleOrgEmployee}
	if d := e.decide(p, OrgMembersManage, res); d.Reason != NoGrant {
		t.Errorf("employee: %+v", d)
	}
	if _, err := NewEvaluator(Policy{Actions: []ActionSpec{{Name: "org.x.y", MinAAL: 1, RecentAuth: true, Description: "x"}}}); err == nil {
		t.Error("RecentAuth with MinAAL 1 accepted")
	}
	rec := httptest.NewRecorder()
	WriteDenied(rec, httptest.NewRequest(http.MethodGet, "/", nil), StaleAuthentication)
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), RecentAuthRequired) {
		t.Errorf("stale response: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	WriteDenied(rec, httptest.NewRequest(http.MethodGet, "/", nil), NoGrant)
	if rec.Code != 403 || strings.Contains(rec.Body.String(), RecentAuthRequired) {
		t.Errorf("other response: %d %s", rec.Code, rec.Body)
	}
}
