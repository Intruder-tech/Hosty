// Package tenancy provisions organizations: one PostgreSQL database per
// organization with its own roles, credentials in the secret store and the
// tenant migration set applied (ADR-003, unit 1.8).
//
// Provisioning is a sequence of idempotent steps driven by state recorded in
// the control plane, so a failed or interrupted run can be repeated safely:
//
//  1. owner role (NOLOGIN; owns the database and every tenant object)
//  2. credentials for the runtime role, generated once and kept in the store
//  3. runtime role (LOGIN, no special attributes, password from step 2)
//  4. database (owner from step 1; CONNECT for the runtime role only)
//  5. schema privileges and the tenant migration set, run as the owner
//  6. verification that the database identifies as this organization
//
// The cluster connection uses a dedicated provisioner role with CREATEDB and
// CREATEROLE, never a superuser. Database names and role names derive from
// the organization id; the control plane enforces this with a constraint.
package tenancy

import (
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Organization statuses (organizations.status) used by provisioning.
const (
	StatusProvisioning = "provisioning"
	StatusActive       = "active"
	StatusFailed       = "failed"
)

// Migration statuses (tenant_databases.migration_status).
const (
	MigrationPending   = "pending"
	MigrationRunning   = "running"
	MigrationSucceeded = "succeeded"
	MigrationFailed    = "failed"
)

var (
	// ErrInProgress: another run holds the organization's provisioning lock.
	ErrInProgress = errors.New("tenancy: provisioning already in progress")
	// ErrNotFound: no such organization.
	ErrNotFound = errors.New("tenancy: organization not found")
	// ErrSlugTaken: the slug belongs to another organization.
	ErrSlugTaken = errors.New("tenancy: slug already in use")
	// ErrNotProvisionable: the organization is in a state provisioning
	// cannot act on (for example suspended).
	ErrNotProvisionable = errors.New("tenancy: organization cannot be provisioned in its current state")
	// ErrInvalid: input failed validation.
	ErrInvalid = errors.New("tenancy: invalid input")
)

var (
	uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// Same rule as the organizations.slug check constraint.
	slugPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{1,61}[a-z0-9])$`)
)

// Names are the per-tenant identifiers, all derived from the organization id.
type Names struct {
	Database   string // t_<32 hex>
	Owner      string // <database>_owner
	App        string // <database>_app
	SecretPath string // tenants/<id>/db
}

// NamesFor derives the names for an organization id (canonical lowercase
// UUID text).
func NamesFor(orgID string) (Names, error) {
	if !uuidPattern.MatchString(orgID) {
		return Names{}, errors.Join(ErrInvalid, errors.New("organization id must be a lowercase UUID"))
	}
	db := "t_" + strings.ReplaceAll(orgID, "-", "")
	return Names{Database: db, Owner: db + "_owner", App: db + "_app", SecretPath: "tenants/" + orgID + "/db"}, nil
}

// ValidSlug reports whether s is an acceptable organization slug: 3 to 63
// lowercase letters, digits and inner hyphens.
func ValidSlug(s string) bool { return slugPattern.MatchString(s) }

// CleanDisplayName trims s and checks it: 1 to 200 characters, valid UTF-8,
// no control characters.
func CleanDisplayName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if !utf8.ValidString(s) {
		return "", false
	}
	n := utf8.RuneCountInString(s)
	if n < 1 || n > 200 {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return s, true
}
