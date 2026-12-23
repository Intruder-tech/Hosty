package identity

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
)

// maxPasskeyBody bounds an authenticator response (attestation objects are
// at most a few KiB).
const maxPasskeyBody = 64 << 10

type passkeyRegistrationRequest struct {
	Code string `json:"code"`
	Name string `json:"name"`
}

func readPasskeyBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPasskeyBody+1))
	switch {
	case err != nil:
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "unreadable body")
		return nil, false
	case len(body) > maxPasskeyBody:
		httpserver.WriteProblem(w, r, http.StatusRequestEntityTooLarge, "authenticator response too large")
		return nil, false
	case len(body) == 0:
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "body must be the authenticator response (PublicKeyCredential JSON)")
		return nil, false
	}
	return body, true
}

func (s *Service) handlePasskeyRegistrationBegin(w http.ResponseWriter, r *http.Request) {
	var req passkeyRegistrationRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxCodeBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() || req.Code == "" || req.Name == "" {
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "body must be {\"code\": string, \"name\": string}")
		return
	}
	ses, _ := SessionFromContext(r.Context())
	creation, err := s.BeginPasskeyRegistration(r.Context(), ses, req.Code, req.Name)
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, creation)
}

func (s *Service) handlePasskeyRegistrationFinish(w http.ResponseWriter, r *http.Request) {
	body, ok := readPasskeyBody(w, r)
	if !ok {
		return
	}
	ses, _ := SessionFromContext(r.Context())
	info, err := s.FinishPasskeyRegistration(r.Context(), ses, body)
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, info)
}

func (s *Service) handlePasskeyAssertionBegin(w http.ResponseWriter, r *http.Request) {
	ses, _ := SessionFromContext(r.Context())
	assertion, err := s.BeginPasskeyAssertion(r.Context(), ses)
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

func (s *Service) handlePasskeyAssertionFinish(w http.ResponseWriter, r *http.Request) {
	body, ok := readPasskeyBody(w, r)
	if !ok {
		return
	}
	ses, _ := SessionFromContext(r.Context())
	res, err := s.FinishPasskeyAssertion(r.Context(), ses, body, clientIP(r), r.UserAgent())
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	s.writeStepUp(w, r, res)
}

func (s *Service) handlePasskeyList(w http.ResponseWriter, r *http.Request) {
	ses, _ := SessionFromContext(r.Context())
	list, err := s.ListPasskeys(r.Context(), ses)
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Passkeys []PasskeyInfo `json:"passkeys"`
	}{list})
}

func (s *Service) handlePasskeyRevoke(w http.ResponseWriter, r *http.Request) {
	ses, _ := SessionFromContext(r.Context())
	if err := s.RevokePasskey(r.Context(), ses, chi.URLParam(r, "id")); err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writePasskeyError maps passkey errors; it reports false for other errors.
func writePasskeyError(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case errors.Is(err, ErrPasskeysDisabled):
		httpserver.WriteProblem(w, r, http.StatusNotFound, "passkeys are not configured")
	case errors.Is(err, ErrPasskeyRejected):
		httpserver.WriteProblem(w, r, http.StatusUnauthorized, "passkey verification failed")
	case errors.Is(err, ErrNoCeremony):
		httpserver.WriteProblem(w, r, http.StatusConflict, "no passkey ceremony in progress; start again")
	case errors.Is(err, ErrNoPasskeys):
		httpserver.WriteProblem(w, r, http.StatusConflict, "no passkey registered")
	case errors.Is(err, ErrPasskeyLimit):
		httpserver.WriteProblem(w, r, http.StatusConflict, "passkey limit reached; revoke one first")
	case errors.Is(err, ErrPasskeyNotFound):
		httpserver.WriteProblem(w, r, http.StatusNotFound, "passkey not found")
	case errors.Is(err, ErrInvalidPasskeyArg):
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "name must be 1-64 printable characters")
	default:
		return false
	}
	return true
}
