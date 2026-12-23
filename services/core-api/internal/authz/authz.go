// Package authz is the central, default-deny authorization core (ADR-014).
//
// Every protected operation names an Action from the permission catalog.
// An Authorizer decides whether a Principal (always derived server-side
// from an authenticated identity, never from client input) may perform an
// Action on a Resource. The first implementation, Evaluator, is in-process
// RBAC with attribute conditions (ABAC):
//
//  1. The action must be in the catalog.
//  2. The principal must be valid and in the action's realm (platform
//     identities never act in the org realm and vice versa).
//  3. In the org realm the resource must belong to the principal's
//     organization (tenant isolation).
//  4. The principal's authenticator assurance level must reach the
//     action's minimum.
//  5. One of the principal's roles must grant the action, with all of the
//     grant's attribute conditions satisfied.
//
// Anything else is denied. There are no wildcards and no explicit denies:
// every permission is an explicit, reviewable grant. Roles and grants are
// platform policy, defined in code and validated when the Evaluator is
// built, so organizations assign roles within it but never change it
// (ADR-007).
package authz

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
)

// Realm separates platform administration from organization (tenant) use.
type Realm string

const (
	RealmPlatform Realm = "platform"
	RealmOrg      Realm = "org"
)

func (r Realm) valid() bool { return r == RealmPlatform || r == RealmOrg }

// Action names a protected operation: "<realm>.<resource>.<verb>".
type Action string

var actionPattern = regexp.MustCompile(`^(platform|org)\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$`)

// Realm returns the realm encoded in the action name.
func (a Action) Realm() Realm {
	for i := 0; i < len(a); i++ {
		if a[i] == '.' {
			return Realm(a[:i])
		}
	}
	return ""
}

// ActionSpec is a catalog entry.
type ActionSpec struct {
	Name   Action `json:"name"`
	MinAAL int    `json:"min_aal"` // minimum authenticator assurance level (1 or 2)
	// RecentAuth requires a second factor proved within RecentAuthWindow
	// (step-up re-verification for privileged actions, unit 2.7a).
	RecentAuth  bool   `json:"recent_auth"`
	Description string `json:"description"`
}

// RecentAuthWindow is how long a second-factor verification counts as
// recent for actions with RecentAuth.
const RecentAuthWindow = 15 * time.Minute

// Principal is an authenticated actor. Build it only from server-side
// identity state (a session, an API token, a workload identity).
type Principal struct {
	Realm Realm
	Kind  string // e.g. "platform_admin"; informational for logs
	ID    string
	OrgID string // org realm only; from the membership, never the request
	AAL   int
	// AuthAt is when the principal last proved a second factor, on the
	// server's clock; zero when unknown, which never counts as recent.
	AuthAt time.Time
	Roles  []string
	Attrs  map[string]string
}

// Resource is the object acted on. OrgID and Attrs must come from the
// stored object, not from the request.
type Resource struct {
	Type  string
	ID    string
	OrgID string
	Attrs map[string]string
}

// Reason explains a decision. Reasons are for logs and tests; clients only
// see "forbidden".
type Reason string

const (
	Allowed          Reason = "allowed"
	UnknownAction    Reason = "unknown_action"
	InvalidPrincipal Reason = "invalid_principal"
	RealmMismatch    Reason = "realm_mismatch"
	TenantMismatch   Reason = "tenant_mismatch"
	InsufficientAAL  Reason = "insufficient_aal"
	// StaleAuthentication: a grant matched, but the action needs a recent
	// second factor (RecentAuth) and the principal's is older or unknown.
	StaleAuthentication Reason = "stale_authentication"
	NoGrant             Reason = "no_matching_grant"
)

// Decision is the outcome of an authorization check.
type Decision struct {
	Allow  bool
	Reason Reason
	Role   string // the role whose grant allowed the action
}

// Authorizer decides access. Implementations must deny by default; callers
// treat an error as a deny.
type Authorizer interface {
	Authorize(ctx context.Context, p Principal, a Action, res Resource) (Decision, error)
}

// Condition requires a resource attribute to equal a principal attribute,
// e.g. {Resource: "owner_id", Principal: "id"} for "own records only".
// "id" and "org_id" name the struct fields; other names are Attrs keys.
// A missing or empty attribute on either side fails the condition.
type Condition struct {
	Resource  string
	Principal string
}

// Grant allows one action, optionally under conditions (all must hold).
type Grant struct {
	Action Action
	When   []Condition
}

// Role is a named set of grants within one realm.
type Role struct {
	Name   string
	Realm  Realm
	Grants []Grant
}

// Policy is the complete platform policy: the catalog and the roles.
type Policy struct {
	Actions []ActionSpec
	Roles   []Role
}

// Evaluator is the in-process default-deny Authorizer. It is immutable
// after construction and safe for concurrent use.
type Evaluator struct {
	actions map[Action]ActionSpec
	roles   map[string]Role
}

var namePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// NewEvaluator validates the policy and returns an Evaluator. A policy
// error is a programming error: callers should fail startup.
func NewEvaluator(p Policy) (*Evaluator, error) {
	e := &Evaluator{actions: map[Action]ActionSpec{}, roles: map[string]Role{}}
	var errs []error
	for _, a := range p.Actions {
		switch {
		case !actionPattern.MatchString(string(a.Name)):
			errs = append(errs, fmt.Errorf("action %q: name must be <platform|org>.<resource>.<verb>", a.Name))
		case a.MinAAL < 1 || a.MinAAL > 2:
			errs = append(errs, fmt.Errorf("action %q: MinAAL must be 1 or 2", a.Name))
		case a.RecentAuth && a.MinAAL != 2:
			errs = append(errs, fmt.Errorf("action %q: RecentAuth requires MinAAL 2", a.Name))
		case a.Description == "":
			errs = append(errs, fmt.Errorf("action %q: description required", a.Name))
		}
		if _, dup := e.actions[a.Name]; dup {
			errs = append(errs, fmt.Errorf("action %q: duplicate", a.Name))
		}
		e.actions[a.Name] = a
	}
	for _, r := range p.Roles {
		if !namePattern.MatchString(r.Name) {
			errs = append(errs, fmt.Errorf("role %q: invalid name", r.Name))
		}
		if !r.Realm.valid() {
			errs = append(errs, fmt.Errorf("role %q: invalid realm %q", r.Name, r.Realm))
		}
		if _, dup := e.roles[r.Name]; dup {
			errs = append(errs, fmt.Errorf("role %q: duplicate", r.Name))
		}
		seen := map[Action]bool{}
		for _, g := range r.Grants {
			if _, ok := e.actions[g.Action]; !ok {
				errs = append(errs, fmt.Errorf("role %q: grant of unknown action %q", r.Name, g.Action))
			} else if g.Action.Realm() != r.Realm {
				errs = append(errs, fmt.Errorf("role %q: %s role cannot grant %q", r.Name, r.Realm, g.Action))
			}
			if seen[g.Action] {
				errs = append(errs, fmt.Errorf("role %q: duplicate grant of %q", r.Name, g.Action))
			}
			seen[g.Action] = true
			for _, c := range g.When {
				if !namePattern.MatchString(c.Resource) || !namePattern.MatchString(c.Principal) {
					errs = append(errs, fmt.Errorf("role %q: grant of %q: invalid condition %+v", r.Name, g.Action, c))
				}
			}
		}
		// Copy grants so later changes to the caller's slices cannot alter policy.
		r.Grants = slices.Clone(r.Grants)
		for i := range r.Grants {
			r.Grants[i].When = slices.Clone(r.Grants[i].When)
		}
		e.roles[r.Name] = r
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("authz: invalid policy: %w", err)
	}
	return e, nil
}

// Authorize implements Authorizer. It never returns an error.
func (e *Evaluator) Authorize(_ context.Context, p Principal, a Action, res Resource) (Decision, error) {
	return e.decide(p, a, res), nil
}

func (e *Evaluator) decide(p Principal, a Action, res Resource) Decision {
	spec, ok := e.actions[a]
	if !ok {
		return Decision{Reason: UnknownAction}
	}
	if p.ID == "" || !p.Realm.valid() || (p.Realm == RealmOrg && p.OrgID == "") {
		return Decision{Reason: InvalidPrincipal}
	}
	if p.Realm != a.Realm() {
		return Decision{Reason: RealmMismatch}
	}
	if p.Realm == RealmOrg && res.OrgID != p.OrgID {
		return Decision{Reason: TenantMismatch}
	}
	if p.AAL < spec.MinAAL {
		return Decision{Reason: InsufficientAAL}
	}
	for _, name := range p.Roles {
		role, ok := e.roles[name]
		if !ok || role.Realm != p.Realm {
			continue
		}
		for _, g := range role.Grants {
			if g.Action == a && conditionsHold(g.When, p, res) {
				// Freshness is checked only once a grant matched, so only
				// those who would be allowed are asked to verify again.
				if spec.RecentAuth && !recent(p.AuthAt) {
					return Decision{Reason: StaleAuthentication, Role: role.Name}
				}
				return Decision{Allow: true, Reason: Allowed, Role: role.Name}
			}
		}
	}
	return Decision{Reason: NoGrant}
}

func conditionsHold(cs []Condition, p Principal, res Resource) bool {
	for _, c := range cs {
		rv := attr(c.Resource, res.ID, res.OrgID, res.Attrs)
		pv := attr(c.Principal, p.ID, p.OrgID, p.Attrs)
		if rv == "" || pv == "" || rv != pv {
			return false
		}
	}
	return true
}

func attr(name, id, orgID string, attrs map[string]string) string {
	switch name {
	case "id":
		return id
	case "org_id":
		return orgID
	}
	return attrs[name]
}

// Allowed lists the catalog actions p holds unconditionally (grants with
// attribute conditions depend on the resource and are left out). An action
// that needs a more recent second factor is still listed: p holds it and
// verifies again before use (the catalog marks it recent_auth). It is for
// UI hints and never a substitute for a check.
func (e *Evaluator) Allowed(p Principal) []Action {
	var out []Action
	for a := range e.actions {
		if d := e.decide(p, a, Resource{OrgID: p.OrgID}); d.Allow || d.Reason == StaleAuthentication {
			out = append(out, a)
		}
	}
	slices.Sort(out)
	return out
}

// Catalog returns the catalog sorted by name.
func (e *Evaluator) Catalog() []ActionSpec {
	out := make([]ActionSpec, 0, len(e.actions))
	for _, a := range e.actions {
		out = append(out, a)
	}
	slices.SortFunc(out, func(x, y ActionSpec) int { return cmp.Compare(x.Name, y.Name) })
	return out
}

// recent reports whether a second factor proved at t still counts for
// RecentAuth actions. A zero t never does.
func recent(t time.Time) bool {
	return !t.IsZero() && time.Since(t) <= RecentAuthWindow
}
