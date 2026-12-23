package identity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/authz"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
)

// OrgCookieName is the organization session cookie. Like the admin cookie
// it is __Host- prefixed: Secure, Path=/, no Domain, bound to its host.
const OrgCookieName = "__Host-hosty_org_session"

type orgSessionKey struct{}

// OrgSessionFromContext returns the session OrgService.RequireSession
// attached.
func OrgSessionFromContext(ctx context.Context) (OrgSession, bool) {
	s, ok := ctx.Value(orgSessionKey{}).(OrgSession)
	return s, ok
}

// OrgPrincipal is the authz.PrincipalFunc for organization accounts: it
// maps the session RequireSession attached (never client input) to a
// principal of that session's organization.
func OrgPrincipal(r *http.Request) (authz.Principal, bool) {
	ses, ok := OrgSessionFromContext(r.Context())
	if !ok || ses.UserID == "" || ses.OrganizationID == "" {
		return authz.Principal{}, false
	}
	return ses.Principal(), true
}

// Routes mounts organization sign-in under /org/v1/auth.
func (s *OrgService) Routes(r chi.Router) {
	r.Route("/org/v1/auth", func(r chi.Router) {
		r.Use(noStore, csrfGuard)
		r.Post("/login", s.handleLogin)
		r.Group(func(r chi.Router) {
			r.Use(s.RequireSession)
			r.Get("/session", s.handleSession)
			r.Post("/logout", s.handleLogout)
		})
	})
}

// RequireSession rejects requests without a live organization session.
func (s *OrgService) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(OrgCookieName)
		if err != nil {
			httpserver.WriteProblem(w, r, http.StatusUnauthorized, "authentication required")
			return
		}
		ses, err := s.Authenticate(r.Context(), c.Value)
		if errors.Is(err, ErrUnauthenticated) {
			clearOrgCookie(w)
			httpserver.WriteProblem(w, r, http.StatusUnauthorized, "authentication required")
			return
		}
		if err != nil {
			s.logger.ErrorContext(r.Context(), "organization session lookup failed", "error", err.Error())
			httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), orgSessionKey{}, ses)))
	})
}

type orgLoginRequest struct {
	Organization string `json:"organization"`
	Email        string `json:"email"`
	Password     string `json:"password"`
}

type orgSessionResponse struct {
	User struct {
		ID string `json:"id"`
	} `json:"user"`
	Organization struct {
		ID   string `json:"id"`
		Slug string `json:"slug"`
	} `json:"organization"`
	Session struct {
		ID        string    `json:"id"`
		AAL       int       `json:"aal"`
		ExpiresAt time.Time `json:"expires_at"`
	} `json:"session"`
}

func orgView(ses OrgSession) orgSessionResponse {
	var v orgSessionResponse
	v.User.ID = ses.UserID
	v.Organization.ID, v.Organization.Slug = ses.OrganizationID, ses.OrganizationSlug
	v.Session.ID, v.Session.AAL, v.Session.ExpiresAt = ses.ID, ses.AAL, ses.ExpiresAt.UTC()
	return v
}

func (s *OrgService) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req orgLoginRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxLoginBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() || req.Organization == "" || req.Email == "" || req.Password == "" {
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "body must be {\"organization\": string, \"email\": string, \"password\": string}")
		return
	}
	tok, ses, err := s.Login(r.Context(), req.Organization, req.Email, req.Password, clientIP(r), r.UserAgent())
	switch {
	case writeUnavailable(w, r, err):
		return
	case errors.Is(err, ErrThrottled):
		w.Header().Set("Retry-After", "900")
		httpserver.WriteProblem(w, r, http.StatusTooManyRequests, "too many failed attempts; try again later")
		return
	case errors.Is(err, ErrInvalidCredentials):
		httpserver.WriteProblem(w, r, http.StatusUnauthorized, "invalid organization, email or password")
		return
	case err != nil:
		if r.Context().Err() == nil {
			s.logger.ErrorContext(r.Context(), "organization login failed", "error", err.Error())
		}
		httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: OrgCookieName, Value: tok, Path: "/", MaxAge: int(time.Until(ses.ExpiresAt).Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, orgView(ses))
}

func (s *OrgService) handleSession(w http.ResponseWriter, r *http.Request) {
	ses, _ := OrgSessionFromContext(r.Context())
	writeJSON(w, http.StatusOK, orgView(ses))
}

func (s *OrgService) handleLogout(w http.ResponseWriter, r *http.Request) {
	ses, _ := OrgSessionFromContext(r.Context())
	if err := s.Logout(r.Context(), ses, clientIP(r)); err != nil {
		s.logger.ErrorContext(r.Context(), "organization logout failed", "error", err.Error())
		httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	clearOrgCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func clearOrgCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: OrgCookieName, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}
