package identity

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
)

// Passkey errors.
var (
	ErrPasskeysDisabled  = errors.New("identity: passkeys are not configured")
	ErrPasskeyRejected   = errors.New("identity: passkey verification failed")
	ErrNoCeremony        = errors.New("identity: no passkey ceremony in progress")
	ErrNoPasskeys        = errors.New("identity: no passkey registered")
	ErrPasskeyLimit      = errors.New("identity: passkey limit reached")
	ErrPasskeyNotFound   = errors.New("identity: passkey not found")
	ErrInvalidPasskeyArg = errors.New("identity: passkey name must be 1-64 printable characters")
)

const (
	maxPasskeys  = 10
	ceremonyTTL  = 5 * time.Minute
	rpName       = "Hosty"
	maxNameRunes = 64
)

// PasskeyInfo describes a registered passkey (no key material).
type PasskeyInfo struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

// newWebAuthn builds the relying party. Every ceremony requires user
// verification (PIN or biometric) and asks for no attestation, which is
// what passkey providers support.
func newWebAuthn(rpID string, origins []string) (*webauthn.WebAuthn, error) {
	if rpID == "" {
		return nil, nil
	}
	return webauthn.New(&webauthn.Config{
		RPID:                  rpID,
		RPDisplayName:         rpName,
		RPOrigins:             origins,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL},
		},
	})
}

// waUser adapts an admin to webauthn.User.
type waUser struct {
	handle []byte
	email  string
	creds  []webauthn.Credential
}

func (u waUser) WebAuthnID() []byte                         { return u.handle }
func (u waUser) WebAuthnName() string                       { return u.email }
func (u waUser) WebAuthnDisplayName() string                { return u.email }
func (u waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (s *Service) loadWAUser(ctx context.Context, ses Session) (waUser, []passkeyRow, error) {
	handle, err := s.store.webauthnHandle(ctx, s.rpID, ses.AdminID)
	if err != nil {
		return waUser{}, nil, fmt.Errorf("identity: webauthn handle: %w", err)
	}
	rows, err := s.store.activePasskeys(ctx, s.rpID, ses.AdminID)
	if err != nil {
		return waUser{}, nil, fmt.Errorf("identity: load passkeys: %w", err)
	}
	u := waUser{handle: handle, email: ses.Email}
	for _, r := range rows {
		u.creds = append(u.creds, r.Cred)
	}
	return u, rows, nil
}

// PasskeysEnabled reports whether a relying party is configured.
func (s *Service) PasskeysEnabled() bool { return s.wa != nil }

// PasskeyEnrolled reports whether the admin has an active passkey.
func (s *Service) PasskeyEnrolled(ctx context.Context, adminID string) (bool, error) {
	if s.wa == nil {
		return false, nil
	}
	rows, err := s.store.activePasskeys(ctx, s.rpID, adminID)
	return len(rows) > 0, err
}

func normalizePasskeyName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxNameRunes {
		return "", ErrInvalidPasskeyArg
	}
	for _, r := range name {
		if !unicode.IsPrint(r) {
			return "", ErrInvalidPasskeyArg
		}
	}
	return name, nil
}

// BeginPasskeyRegistration starts registering a passkey. It requires an
// aal 2 session and a current TOTP code, so a stolen session alone cannot
// plant a persistent factor.
func (s *Service) BeginPasskeyRegistration(ctx context.Context, ses Session, totpCode, name string) (*protocol.CredentialCreation, error) {
	if s.wa == nil {
		return nil, ErrPasskeysDisabled
	}
	if ses.AAL < 2 {
		return nil, ErrMFARequired
	}
	name, err := normalizePasskeyName(name)
	if err != nil {
		return nil, err
	}
	if err := s.mfaThrottled(ctx, ses); err != nil {
		return nil, err
	}
	if err := s.checkTOTP(ctx, ses, totpCode); err != nil {
		return nil, err
	}
	u, rows, err := s.loadWAUser(ctx, ses)
	if err != nil {
		return nil, err
	}
	if len(rows) >= maxPasskeys {
		return nil, ErrPasskeyLimit
	}
	creation, sd, err := s.wa.BeginRegistration(u,
		webauthn.WithExclusions(webauthn.Credentials(u.creds).CredentialDescriptors()))
	if err != nil {
		return nil, fmt.Errorf("identity: begin registration: %w", err)
	}
	if err := s.store.saveCeremony(ctx, ses.ID, "registration", sd, name, ceremonyTTL); err != nil {
		return nil, fmt.Errorf("identity: save ceremony: %w", err)
	}
	s.logger.InfoContext(ctx, "passkey registration started", "admin_id", ses.AdminID, "session_id", ses.ID)
	return creation, nil
}

// FinishPasskeyRegistration verifies the authenticator's response to the
// session's registration ceremony and stores the credential.
func (s *Service) FinishPasskeyRegistration(ctx context.Context, ses Session, body []byte) (PasskeyInfo, error) {
	if s.wa == nil {
		return PasskeyInfo{}, ErrPasskeysDisabled
	}
	if ses.AAL < 2 {
		return PasskeyInfo{}, ErrMFARequired
	}
	c, err := s.store.takeCeremony(ctx, ses.ID, "registration")
	if errors.Is(err, errNoRows) {
		return PasskeyInfo{}, ErrNoCeremony
	}
	if err != nil {
		return PasskeyInfo{}, fmt.Errorf("identity: take ceremony: %w", err)
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return PasskeyInfo{}, s.passkeyFail(ctx, ses, "registration_unparsable", err)
	}
	u, _, err := s.loadWAUser(ctx, ses)
	if err != nil {
		return PasskeyInfo{}, err
	}
	cred, err := s.wa.CreateCredential(u, c.Data, parsed)
	if err != nil {
		return PasskeyInfo{}, s.passkeyFail(ctx, ses, "registration_invalid", err)
	}
	id, ok, err := s.store.insertPasskey(ctx, s.rpID, ses.AdminID, c.Name, cred, func(tx pgx.Tx, id string) error {
		return appendTx(ctx, tx, adminEvent(ses, "identity.passkey.registered", audit.Success, netip.Addr{},
			map[string]string{"passkey_id": id, "name": c.Name}))
	})
	if err != nil {
		return PasskeyInfo{}, fmt.Errorf("identity: store passkey: %w", err)
	}
	if !ok {
		return PasskeyInfo{}, s.passkeyFail(ctx, ses, "credential_already_registered", nil)
	}
	s.logger.InfoContext(ctx, "passkey registered", "admin_id", ses.AdminID, "session_id", ses.ID, "passkey_id", id)
	return PasskeyInfo{ID: id, Name: c.Name, CreatedAt: time.Now().UTC()}, nil
}

// BeginPasskeyAssertion starts verifying a passkey as the second factor.
func (s *Service) BeginPasskeyAssertion(ctx context.Context, ses Session) (*protocol.CredentialAssertion, error) {
	if s.wa == nil {
		return nil, ErrPasskeysDisabled
	}
	if err := s.mfaThrottled(ctx, ses); err != nil {
		return nil, err
	}
	u, _, err := s.loadWAUser(ctx, ses)
	if err != nil {
		return nil, err
	}
	if len(u.creds) == 0 {
		return nil, ErrNoPasskeys
	}
	assertion, sd, err := s.wa.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, fmt.Errorf("identity: begin login: %w", err)
	}
	if err := s.store.saveCeremony(ctx, ses.ID, "assertion", sd, "", ceremonyTTL); err != nil {
		return nil, fmt.Errorf("identity: save ceremony: %w", err)
	}
	return assertion, nil
}

// FinishPasskeyAssertion verifies the assertion, writes back the credential
// record and steps the session up to aal 2. A credential whose signature
// counter went backwards (a possible clone) is refused.
func (s *Service) FinishPasskeyAssertion(ctx context.Context, ses Session, body []byte, ip netip.Addr, ua string) (MFAResult, error) {
	if s.wa == nil {
		return MFAResult{}, ErrPasskeysDisabled
	}
	if err := s.mfaThrottled(ctx, ses); err != nil {
		return MFAResult{}, err
	}
	c, err := s.store.takeCeremony(ctx, ses.ID, "assertion")
	if errors.Is(err, errNoRows) {
		return MFAResult{}, ErrNoCeremony
	}
	if err != nil {
		return MFAResult{}, fmt.Errorf("identity: take ceremony: %w", err)
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return MFAResult{}, s.passkeyFail(ctx, ses, "assertion_unparsable", err)
	}
	u, rows, err := s.loadWAUser(ctx, ses)
	if err != nil {
		return MFAResult{}, err
	}
	cred, err := s.wa.ValidateLogin(u, c.Data, parsed)
	if err != nil {
		return MFAResult{}, s.passkeyFail(ctx, ses, "assertion_invalid", err)
	}
	var row *passkeyRow
	for i := range rows {
		if bytes.Equal(rows[i].Cred.ID, cred.ID) {
			row = &rows[i]
		}
	}
	if row == nil {
		return MFAResult{}, s.passkeyFail(ctx, ses, "unknown_credential", nil)
	}
	if cred.Authenticator.CloneWarning {
		s.logger.WarnContext(ctx, "passkey signature counter did not increase; possible cloned authenticator",
			"admin_id", ses.AdminID, "passkey_id", row.ID)
		return MFAResult{}, s.passkeyFail(ctx, ses, "clone_warning", nil)
	}
	res, err := s.stepUp(ctx, ses, ip, ua, "passkey", func(tx pgx.Tx) error {
		ok, err := touchPasskey(ctx, tx, row.ID, cred)
		if err != nil {
			return err
		}
		if !ok {
			return ErrPasskeyRejected // revoked concurrently
		}
		return nil
	})
	if errors.Is(err, ErrPasskeyRejected) {
		return MFAResult{}, s.passkeyFail(ctx, ses, "passkey_revoked", nil)
	}
	if err != nil {
		return MFAResult{}, err
	}
	s.logger.InfoContext(ctx, "platform admin login succeeded", "admin_id", ses.AdminID,
		"session_id", res.Session.ID, "factor", "passkey", "passkey_id", row.ID)
	return res, nil
}

// ListPasskeys returns the admin's active passkeys.
func (s *Service) ListPasskeys(ctx context.Context, ses Session) ([]PasskeyInfo, error) {
	if s.wa == nil {
		return nil, ErrPasskeysDisabled
	}
	rows, err := s.store.activePasskeys(ctx, s.rpID, ses.AdminID)
	if err != nil {
		return nil, fmt.Errorf("identity: list passkeys: %w", err)
	}
	out := make([]PasskeyInfo, 0, len(rows))
	for _, r := range rows {
		out = append(out, PasskeyInfo{ID: r.ID, Name: r.Name, CreatedAt: r.CreatedAt.UTC(), LastUsedAt: r.LastUsedAt})
	}
	return out, nil
}

// RevokePasskey revokes one of the admin's passkeys.
func (s *Service) RevokePasskey(ctx context.Context, ses Session, id string) error {
	if s.wa == nil {
		return ErrPasskeysDisabled
	}
	if ses.AAL < 2 {
		return ErrMFARequired
	}
	if !validUUID(id) {
		return ErrPasskeyNotFound
	}
	ok, err := s.store.revokePasskey(ctx, ses.AdminID, id, func(tx pgx.Tx) error {
		return appendTx(ctx, tx, adminEvent(ses, "identity.passkey.revoked", audit.Success, netip.Addr{},
			map[string]string{"passkey_id": id}))
	})
	if err != nil {
		return fmt.Errorf("identity: revoke passkey: %w", err)
	}
	if !ok {
		return ErrPasskeyNotFound
	}
	s.logger.InfoContext(ctx, "passkey revoked", "admin_id", ses.AdminID, "session_id", ses.ID, "passkey_id", id)
	return nil
}

// passkeyFail counts a failure and logs the library's reason (it contains no
// key material) for diagnosis; the client only learns that it failed.
func (s *Service) passkeyFail(ctx context.Context, ses Session, reason string, cause error) error {
	counted := s.limits.Fail(ctx, mfaLockout, ses.AdminID)
	attrs := []any{"admin_id", ses.AdminID, "session_id", ses.ID, "reason", reason}
	var pe *protocol.Error
	if errors.As(cause, &pe) {
		// DevInfo can echo client-supplied values (e.g. the origin); cap it.
		attrs = append(attrs, "detail", truncate(pe.Details, 256), "debug", truncate(pe.DevInfo, 256))
	}
	s.logger.InfoContext(ctx, "passkey verification failed", attrs...)
	s.record(ctx, adminEvent(ses, "identity.mfa.failed", audit.Failure, netip.Addr{},
		map[string]string{"factor": "passkey", "reason": reason}))
	if counted != nil {
		return fmt.Errorf("identity: count failed passkey: %w", counted)
	}
	return ErrPasskeyRejected
}

// maxUserAgent bounds the stored User-Agent (sessions' CHECK, in
// characters).
const maxUserAgent = 512

// clipUserAgent makes a client's User-Agent storable: valid UTF-8 (a header
// may carry any bytes, which PostgreSQL would refuse) and at most
// maxUserAgent bytes, cut on a character boundary.
func clipUserAgent(ua string) string {
	ua = strings.ToValidUTF8(ua, "\uFFFD")
	if len(ua) <= maxUserAgent {
		return ua
	}
	n := maxUserAgent
	for n > 0 && !utf8.RuneStart(ua[n]) {
		n--
	}
	return ua[:n]
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'):
		default:
			return false
		}
	}
	return true
}
