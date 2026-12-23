package invitation

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/tenancy"
)

const maxBodyBytes = 4 << 10

type ownerResponse struct {
	Invitation Issued `json:"invitation"`
	// Token is shown once. Until invitations are delivered by email
	// (Phase 4), the issuing admin hands it to the invitee.
	Token string `json:"token"`
}

// Routes mounts, behind mw (platform authentication and
// platform.organizations.invite_owner):
//
//	POST /platform/v1/organizations/{id}/owner-invitation   {"email"}
func Routes(r chi.Router, mw func(http.Handler) http.Handler, svc *Service, actor tenancy.ActorFunc, logger *slog.Logger) {
	r.With(mw).Post("/platform/v1/organizations/{id}/owner-invitation", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var in struct {
			Email string `json:"email"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil || dec.Decode(&struct{}{}) != io.EOF {
			httpserver.WriteProblem(w, r, http.StatusBadRequest, "body must be one JSON object with email")
			return
		}
		inv, err := svc.IssueOwner(r.Context(), chi.URLParam(r, "id"), in.Email, actor(r))
		switch {
		case errors.Is(err, ErrInvalidEmail):
			httpserver.WriteProblem(w, r, http.StatusBadRequest, "email must be an address of 3-254 characters")
			return
		case errors.Is(err, tenancy.ErrNotFound):
			httpserver.WriteProblem(w, r, http.StatusNotFound, "organization not found")
			return
		case errors.Is(err, ErrNotActive):
			httpserver.WriteProblem(w, r, http.StatusConflict, "organization is not active")
			return
		case errors.Is(err, ErrOwnerExists):
			httpserver.WriteProblem(w, r, http.StatusConflict, "organization already has an owner")
			return
		case err != nil:
			logger.ErrorContext(r.Context(), "owner invitation failed", "error", err.Error())
			httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(ownerResponse{Invitation: inv, Token: inv.Token})
	})
}
