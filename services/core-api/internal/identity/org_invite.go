package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/invitation"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/ratelimit"
)

// orgInviteLockout counts invalid invitation tokens per client address.
var orgInviteLockout = ratelimit.Lockout{Name: "org-invite-ip", Max: 20, Window: 15 * time.Minute}

var (
	// ErrInvalidInvitation: no pending, unexpired invitation has this token.
	ErrInvalidInvitation = errors.New("identity: invalid or expired invitation")
	// ErrAccountExists: the invited email already has an account; the
	// invitation stays pending.
	ErrAccountExists = errors.New("identity: an account with this email already exists")
)

var errNoInvitation = errors.New("identity: no pending invitation")

// AcceptInvitation creates the invited account with password and opens a
// password-only session (aal 1), so the new account enrolls its second
// factor straight away. The account, its membership, the used invitation
// and the audit record commit together in the organization's database
// (accept_invitation); the session commits after them in the control
// plane. It returns the session token, which must never be logged.
func (s *OrgService) AcceptInvitation(ctx context.Context, token, password string, ip netip.Addr, userAgent string) (string, OrgSession, error) {
	ipKey := ip.String()
	if err := throttledBy(ctx, s.limits, lockCheck{orgInviteLockout, ipKey}); err != nil {
		return "", OrgSession{}, err
	}
	fail := func(reason, orgID string) (string, OrgSession, error) {
		counted := s.limits.Fail(ctx, orgInviteLockout, ipKey)
		s.logger.InfoContext(ctx, "invitation not accepted", "reason", reason, "organization_id", orgID)
		if counted != nil {
			return "", OrgSession{}, fmt.Errorf("identity: count failed invitation: %w", counted)
		}
		return "", OrgSession{}, ErrInvalidInvitation
	}
	orgID, tokenHash, ok := invitation.ParseToken(token)
	if !ok {
		return fail("malformed_token", "")
	}
	// The password policy is checked before any database work.
	if err := CheckPolicy(password); err != nil {
		return "", OrgSession{}, err
	}
	pwHash, err := s.hasher.Hash(ctx, password)
	if err != nil {
		return "", OrgSession{}, err
	}
	var slug string
	err = s.cp.QueryRow(ctx, `SELECT slug FROM organizations WHERE id = $1 AND status = 'active'`, orgID).Scan(&slug)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return fail("unknown_organization", "")
	case err != nil:
		return "", OrgSession{}, fmt.Errorf("identity: lookup organization: %w", err)
	}
	tenant, err := s.tenants.AcquireForSignIn(ctx, orgID)
	if err != nil {
		return "", OrgSession{}, fmt.Errorf("identity: organization database: %w", err)
	}
	defer tenant.Release()
	tok, sesHash, err := newToken()
	if err != nil {
		return "", OrgSession{}, err
	}
	cpTx, err := s.cp.Begin(ctx)
	if err != nil {
		return "", OrgSession{}, fmt.Errorf("identity: begin: %w", err)
	}
	defer func() { _ = cpTx.Rollback(context.WithoutCancel(ctx)) }()

	var ses OrgSession
	err = pgx.BeginFunc(ctx, tenant, func(tx pgx.Tx) error {
		var userID, invID, role string
		err := tx.QueryRow(ctx, `SELECT new_user_id::text, accepted_invitation_id::text, granted_role FROM accept_invitation($1, $2)`,
			tokenHash, pwHash).Scan(&userID, &invID, &role)
		var pgErr *pgconn.PgError
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return errNoInvitation
		case errors.As(err, &pgErr) && pgErr.Code == "23505":
			return ErrAccountExists
		case err != nil:
			return err
		}
		ses, err = s.createSession(ctx, cpTx, sessionTerms{
			aal: 1, idle: min(pendingIdle, s.opts.IdleTimeout), maxAge: min(pendingMaxAge, s.opts.MaxAge),
		}, orgID, slug, userID, sesHash, ip, userAgent)
		if err != nil {
			return fmt.Errorf("create session: %w", err)
		}
		_, err = audit.TenantChain(orgID).Append(ctx, tx, orgEvent(ses, "identity.invitation.accepted", audit.Success, ip,
			map[string]string{"invitation_id": invID, "role": role}))
		return err
	})
	switch {
	case errors.Is(err, errNoInvitation):
		return fail("invalid_invitation", orgID)
	case errors.Is(err, ErrAccountExists):
		return "", OrgSession{}, err
	case err != nil:
		return "", OrgSession{}, fmt.Errorf("identity: accept invitation: %w", err)
	}
	if err := cpTx.Commit(ctx); err != nil {
		// The account exists; it signs in with its password.
		return "", OrgSession{}, fmt.Errorf("identity: commit session: %w", err)
	}
	s.logger.InfoContext(ctx, "invitation accepted; MFA pending", "organization_id", orgID, "user_id", ses.UserID, "session_id", ses.ID)
	return tok, ses, nil
}

type acceptRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

func (s *OrgService) handleAcceptInvitation(w http.ResponseWriter, r *http.Request) {
	var req acceptRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxLoginBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() || req.Token == "" || req.Password == "" {
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "body must be {\"token\": string, \"password\": string}")
		return
	}
	tok, ses, err := s.AcceptInvitation(r.Context(), req.Token, req.Password, clientIP(r), r.UserAgent())
	switch {
	case writeUnavailable(w, r, err):
		return
	case errors.Is(err, ErrThrottled):
		w.Header().Set("Retry-After", "900")
		httpserver.WriteProblem(w, r, http.StatusTooManyRequests, "too many failed attempts; try again later")
		return
	case errors.Is(err, ErrPasswordPolicy):
		httpserver.WriteProblem(w, r, http.StatusBadRequest, ErrPasswordPolicy.Error())
		return
	case errors.Is(err, ErrInvalidInvitation):
		httpserver.WriteProblem(w, r, http.StatusUnauthorized, "invalid or expired invitation")
		return
	case errors.Is(err, ErrAccountExists):
		httpserver.WriteProblem(w, r, http.StatusConflict, "an account with this email already exists; sign in instead")
		return
	case err != nil:
		if r.Context().Err() == nil {
			s.logger.ErrorContext(r.Context(), "invitation acceptance failed", "error", err.Error())
		}
		httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	setOrgCookie(w, tok, ses)
	writeJSON(w, http.StatusOK, orgView(ses))
}
