// Package invitation issues invitations to an organization (unit 2.4) and
// defines their tokens. Accepting an invitation creates the account; that
// happens in identity (OrgService.AcceptInvitation) through the tenant
// function accept_invitation (tenant migration 00006).
//
// This unit issues one kind: the first owner of a new organization, by a
// platform admin. A platform admin may do so only while the organization
// has no owner, so the platform keeps no standing way into an organization
// (SECURITY.md, "Platform admin access to tenant data").
package invitation

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/tenancy"
)

// Token format: "hinv_" + base64url(organization id (16 bytes) || 32
// random bytes). The organization id routes acceptance to the right
// database; the random part is the secret. Only SHA-256(token) is stored.
const (
	tokenPrefix = "hinv_"
	orgBytes    = 16
	secretBytes = 32
	tokenLen    = len(tokenPrefix) + (orgBytes+secretBytes)*4/3
)

var enc = base64.RawURLEncoding

// NewToken returns a new invitation token for orgID and its hash.
func NewToken(orgID string) (string, []byte, error) {
	if !uuidPattern.MatchString(orgID) {
		return "", nil, errors.New("invitation: invalid organization id")
	}
	org, err := hex.DecodeString(strings.ReplaceAll(orgID, "-", ""))
	if err != nil || len(org) != orgBytes {
		return "", nil, errors.New("invitation: invalid organization id")
	}
	b := make([]byte, orgBytes+secretBytes)
	copy(b, org)
	if _, err := rand.Read(b[orgBytes:]); err != nil {
		return "", nil, fmt.Errorf("invitation: token: %w", err)
	}
	tok := tokenPrefix + enc.EncodeToString(b)
	return tok, Hash(tok), nil
}

// ParseToken returns the organization a token names and the token's hash.
// ok is false for anything that cannot be a token. The organization id is
// a routing hint only: the token is valid only if its hash is pending in
// that organization's database.
func ParseToken(tok string) (orgID string, hash []byte, ok bool) {
	if len(tok) != tokenLen || !strings.HasPrefix(tok, tokenPrefix) {
		return "", nil, false
	}
	b, err := enc.DecodeString(tok[len(tokenPrefix):])
	if err != nil || len(b) != orgBytes+secretBytes {
		return "", nil, false
	}
	h := hex.EncodeToString(b[:orgBytes])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], Hash(tok), true
}

// Hash is the stored form of a token.
func Hash(tok string) []byte {
	sum := sha256.Sum256([]byte(tok))
	return sum[:]
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// NormalizeEmail matches identity.NormalizeEmail (accounts store lowercase
// emails).
func NormalizeEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

// ValidEmail reports whether a normalized email fits the accounts table.
func ValidEmail(email string) bool {
	at := strings.IndexByte(email, '@')
	return len(email) >= 3 && len(email) <= 254 && at > 0 && at < len(email)-1 &&
		!strings.ContainsFunc(email, func(r rune) bool { return r <= ' ' || r == 0x7f })
}

var (
	// ErrOwnerExists: the organization already has an owner.
	ErrOwnerExists = errors.New("invitation: the organization already has an owner")
	// ErrNotActive: the organization exists but is not active.
	ErrNotActive = errors.New("invitation: organization is not active")
	// ErrInvalidEmail: the email cannot name an account.
	ErrInvalidEmail = errors.New("invitation: invalid email")
	// ErrInvalidRole: not an organization role.
	ErrInvalidRole = errors.New("invitation: invalid role")
	// ErrInvalidScope: the branch or department does not exist or does not
	// fit the role.
	ErrInvalidScope = errors.New("invitation: invalid branch or department for this role")
	// ErrAccountExists: the email already has an account.
	ErrAccountExists = errors.New("invitation: an account with this email already exists")
)

// Roles lists the organization roles an invitation can grant.
var Roles = []string{"owner", "admin", "branch_admin", "department_manager", "employee", "customer"}

// Request is an invitation to issue inside an organization: who, which
// role, and the role's scope (empty when it has none).
type Request struct {
	Email        string `json:"email"`
	Role         string `json:"role"`
	BranchID     string `json:"branch_id"`
	DepartmentID string `json:"department_id"`
}

// Normalize checks the request's form (not whether the branch or
// department exists, which the database checks on insert).
func (r *Request) Normalize() error {
	r.Email = NormalizeEmail(r.Email)
	if !ValidEmail(r.Email) {
		return ErrInvalidEmail
	}
	if !slices.Contains(Roles, r.Role) {
		return ErrInvalidRole
	}
	for _, id := range []string{r.BranchID, r.DepartmentID} {
		if id != "" && !uuidPattern.MatchString(id) {
			return ErrInvalidScope
		}
	}
	return nil
}

// Insert issues req in tx (the organization's database, as the runtime
// role), by issuer (an org_user id), lasting ttl. The caller authorizes it
// and records it in the same transaction.
func Insert(ctx context.Context, tx pgx.Tx, orgID string, req Request, issuer string, ttl time.Duration) (Issued, error) {
	if err := req.Normalize(); err != nil {
		return Issued{}, err
	}
	tok, hash, err := NewToken(orgID)
	if err != nil {
		return Issued{}, err
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)`, req.Email).Scan(&exists); err != nil {
		return Issued{}, err
	}
	if exists {
		return Issued{}, ErrAccountExists
	}
	inv := Issued{Email: req.Email, Role: req.Role, Token: tok}
	// A savepoint keeps the caller's transaction usable after a refused row.
	err = pgx.BeginFunc(ctx, tx, func(sp pgx.Tx) error {
		return sp.QueryRow(ctx, `
			INSERT INTO invitations (email, role, branch_id, department_id, token_hash, issued_by_type, issued_by, expires_at)
			VALUES ($1, $2, NULLIF($3, '')::uuid, NULLIF($4, '')::uuid, $5, 'org_user', $6, now() + make_interval(secs => $7))
			RETURNING id::text, branch_id::text, department_id::text, expires_at`,
			req.Email, req.Role, req.BranchID, req.DepartmentID, hash, issuer, ttl.Seconds()).
			Scan(&inv.ID, &inv.BranchID, &inv.DepartmentID, &inv.ExpiresAt)
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "23503" || pgErr.Code == "23514") {
		return Issued{}, ErrInvalidScope // unknown branch or department, or a scope the role does not take
	}
	if err != nil {
		return Issued{}, err
	}
	inv.ExpiresAt = inv.ExpiresAt.UTC()
	return inv, nil
}

// DefaultTTL is how long an invitation can be accepted.
const DefaultTTL = 72 * time.Hour

// Onboarder connects to an organization's database for onboarding;
// *tenancy.Router implements it.
type Onboarder interface {
	AcquireForOnboarding(ctx context.Context, orgID string) (*pgxpool.Conn, error)
}

// Service issues invitations.
type Service struct {
	cp      *pgxpool.Pool
	tenants Onboarder
	ttl     time.Duration
	logger  *slog.Logger
}

// New returns a Service whose invitations last ttl (DefaultTTL when 0).
func New(cp *pgxpool.Pool, tenants Onboarder, ttl time.Duration, logger *slog.Logger) *Service {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return &Service{cp: cp, tenants: tenants, ttl: ttl, logger: logger}
}

// Issued is a new invitation. Token is shown once; never log it.
type Issued struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	Role         string    `json:"role"`
	BranchID     *string   `json:"branch_id"`
	DepartmentID *string   `json:"department_id"`
	ExpiresAt    time.Time `json:"expires_at"`
	Token        string    `json:"-"`
}

// ownerLock serializes owner invitations within an organization database.
const ownerLock int64 = 0x686f7374790001 // "hosty", 1

// IssueOwner invites email as the first owner of organization orgID. It
// fails with ErrOwnerExists once the organization has an owner, revokes any
// earlier pending owner invitation issued by the platform (one link at a
// time), and records the invitation in both the organization's chain and
// the platform chain. The platform record commits last, so an invitation
// whose platform record failed is never handed out.
func (s *Service) IssueOwner(ctx context.Context, orgID, email string, actor tenancy.Actor) (Issued, error) {
	email = NormalizeEmail(email)
	if !ValidEmail(email) {
		return Issued{}, ErrInvalidEmail
	}
	if !uuidPattern.MatchString(orgID) {
		return Issued{}, tenancy.ErrNotFound
	}
	tok, hash, err := NewToken(orgID)
	if err != nil {
		return Issued{}, err
	}
	var status string
	err = s.cp.QueryRow(ctx, `SELECT status FROM organizations WHERE id = $1`, orgID).Scan(&status)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return Issued{}, tenancy.ErrNotFound
	case err != nil:
		return Issued{}, fmt.Errorf("invitation: organization: %w", err)
	case status != tenancy.StatusActive:
		return Issued{}, ErrNotActive
	}
	// The tenant connection comes first: acquiring it may itself need a
	// control-plane connection (the router's status lookup), which a held
	// control-plane transaction must not starve.
	tenant, err := s.tenants.AcquireForOnboarding(ctx, orgID)
	if errors.Is(err, tenancy.ErrTenantUnavailable) {
		return Issued{}, ErrNotActive
	}
	if err != nil {
		return Issued{}, fmt.Errorf("invitation: organization database: %w", err)
	}
	defer tenant.Release()
	cpTx, err := s.cp.Begin(ctx)
	if err != nil {
		return Issued{}, fmt.Errorf("invitation: begin: %w", err)
	}
	defer func() { _ = cpTx.Rollback(context.WithoutCancel(ctx)) }()

	inv := Issued{Email: email, Role: "owner", Token: tok}
	err = pgx.BeginFunc(ctx, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, ownerLock); err != nil {
			return err
		}
		// Revoke first: this waits for an acceptance in progress, so the
		// owner check below sees its result.
		tag, err := tx.Exec(ctx, `
			UPDATE invitations SET revoked_at = now()
			 WHERE role = 'owner' AND issued_by_type = 'platform_admin'
			   AND accepted_at IS NULL AND revoked_at IS NULL`)
		if err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM memberships WHERE role = 'owner')`).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrOwnerExists
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO invitations (email, role, token_hash, issued_by_type, issued_by, expires_at)
			VALUES ($1, 'owner', $2, 'platform_admin', $3, now() + make_interval(secs => $4))
			RETURNING id::text, expires_at`, email, hash, actor.ID, s.ttl.Seconds()).Scan(&inv.ID, &inv.ExpiresAt); err != nil {
			return err
		}
		inv.ExpiresAt = inv.ExpiresAt.UTC()
		details := map[string]string{"role": "owner", "revoked_pending": fmt.Sprint(tag.RowsAffected())}
		pd := map[string]string{"invitation_id": inv.ID}
		if actor.SessionID != "" {
			details["session_id"] = actor.SessionID
			pd["session_id"] = actor.SessionID
		}
		if _, err := audit.TenantChain(orgID).Append(ctx, tx, audit.Entry{
			ActorType: actor.Type, ActorID: actor.ID, IP: actor.IP,
			Action: "identity.invitation.created", Outcome: audit.Success,
			TargetType: "invitation", TargetID: inv.ID, Details: details,
		}); err != nil {
			return err
		}
		_, err = audit.Append(ctx, cpTx, audit.Entry{
			ActorType: actor.Type, ActorID: actor.ID, IP: actor.IP,
			Action: "tenancy.organization.owner_invited", Outcome: audit.Success,
			TargetType: "organization", TargetID: orgID, Details: pd,
		})
		return err
	})
	if err != nil {
		return Issued{}, err
	}
	if err := cpTx.Commit(ctx); err != nil {
		return Issued{}, fmt.Errorf("invitation: record: %w", err)
	}
	s.logger.InfoContext(ctx, "owner invitation issued", "organization_id", orgID, "invitation_id", inv.ID, "actor_id", actor.ID)
	return inv, nil
}
