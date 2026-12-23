package identity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
)

const maxCodeBody = 1 << 10

type codeRequest struct {
	Code string `json:"code"`
}

// decodeCode reads {"code": string}; it writes a 400 and returns false on
// anything else.
func decodeCode(w http.ResponseWriter, r *http.Request) (string, bool) {
	var req codeRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxCodeBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() || req.Code == "" {
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "body must be {\"code\": string}")
		return "", false
	}
	return req.Code, true
}

type enrollmentResponse struct {
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
}

type mfaResponse struct {
	sessionResponse
	RecoveryCodes          []string `json:"recovery_codes,omitempty"`
	RecoveryCodesRemaining *int     `json:"recovery_codes_remaining,omitempty"`
}

func (s *Service) handleTOTPEnroll(w http.ResponseWriter, r *http.Request) {
	ses, _ := SessionFromContext(r.Context())
	secret, uri, err := s.BeginTOTPEnrollment(r.Context(), ses)
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, enrollmentResponse{Secret: secret, OTPAuthURI: uri})
}

func (s *Service) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	s.handleStepUp(w, r, s.ConfirmTOTPEnrollment)
}

func (s *Service) handleTOTPVerify(w http.ResponseWriter, r *http.Request) {
	s.handleStepUp(w, r, s.VerifyTOTP)
}

func (s *Service) handleRecoveryVerify(w http.ResponseWriter, r *http.Request) {
	s.handleStepUp(w, r, s.VerifyRecoveryCode)
}

type stepUpFunc func(ctx context.Context, ses Session, code string, ip netip.Addr, ua string) (MFAResult, error)

func (s *Service) handleStepUp(w http.ResponseWriter, r *http.Request, verify stepUpFunc) {
	code, ok := decodeCode(w, r)
	if !ok {
		return
	}
	ses, _ := SessionFromContext(r.Context())
	res, err := verify(r.Context(), ses, code, clientIP(r), r.UserAgent())
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	s.writeStepUp(w, r, res)
}

func (s *Service) writeStepUp(w http.ResponseWriter, r *http.Request, res MFAResult) {
	setSessionCookie(w, res.Token, res.Session) // the old token is already revoked
	if !s.enrich(w, r, &res.Session) {
		return
	}
	writeJSON(w, http.StatusOK, mfaResponse{
		sessionResponse:        view(res.Session),
		RecoveryCodes:          res.RecoveryCodes,
		RecoveryCodesRemaining: res.RecoveryCodesRemaining,
	})
}

func (s *Service) handleRecoveryRegenerate(w http.ResponseWriter, r *http.Request) {
	code, ok := decodeCode(w, r)
	if !ok {
		return
	}
	ses, _ := SessionFromContext(r.Context())
	codes, err := s.RegenerateRecoveryCodes(r.Context(), ses, code)
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}{codes})
}

// writeMFAError maps service errors. A wrong code leaves the session valid,
// so it is reported as 401 without clearing the cookie.
func (s *Service) writeMFAError(w http.ResponseWriter, r *http.Request, err error) {
	if writeUnavailable(w, r, err) || writePasskeyError(w, r, err) {
		return
	}
	switch {
	case errors.Is(err, ErrThrottled):
		w.Header().Set("Retry-After", "900")
		httpserver.WriteProblem(w, r, http.StatusTooManyRequests, "too many failed attempts; try again later")
	case errors.Is(err, ErrInvalidCode):
		httpserver.WriteProblem(w, r, http.StatusUnauthorized, "invalid verification code")
	case errors.Is(err, ErrMFALocked):
		httpserver.WriteProblem(w, r, http.StatusForbidden,
			"authenticator locked after repeated failures; use a recovery code or ask a platform operator to reset it")
	case errors.Is(err, ErrMFARequired):
		httpserver.WriteProblem(w, r, http.StatusForbidden, "multi-factor authentication required")
	case errors.Is(err, ErrMFAEnrolled):
		httpserver.WriteProblem(w, r, http.StatusConflict, "an authenticator is already enrolled")
	case errors.Is(err, ErrMFANotEnrolled):
		httpserver.WriteProblem(w, r, http.StatusConflict, "no authenticator enrolled")
	case errors.Is(err, ErrUnauthenticated):
		clearCookie(w)
		httpserver.WriteProblem(w, r, http.StatusUnauthorized, "authentication required")
	default:
		if r.Context().Err() == nil {
			s.logger.ErrorContext(r.Context(), "mfa request failed", "error", err.Error())
		}
		httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
	}
}
