package identity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
)

// CookieName is the platform-admin session cookie. The __Host- prefix makes
// browsers require Secure, Path=/ and no Domain, so the cookie is bound to
// the exact admin host and cannot be set by a sibling (tenant) subdomain.
const CookieName = "__Host-hosty_admin_session"

const maxLoginBody = 4 << 10

type sessionKey struct{}

// SessionFromContext returns the session RequireSession attached.
func SessionFromContext(ctx context.Context) (Session, bool) {
	s, ok := ctx.Value(sessionKey{}).(Session)
	return s, ok
}

// Routes mounts the platform-admin authentication API under /platform/v1/auth.
func (s *Service) Routes(r chi.Router) {
	r.Route("/platform/v1/auth", func(r chi.Router) {
		r.Use(noStore, s.csrfGuard)
		r.Post("/login", s.handleLogin)
		r.Group(func(r chi.Router) {
			r.Use(s.RequireSession)
			r.Get("/session", s.handleSession)
			r.Post("/logout", s.handleLogout)
			r.Post("/logout-all", s.handleLogoutAll)
		})
	})
}

// RequireSession rejects requests without a live platform-admin session.
func (s *Service) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(CookieName)
		if err != nil {
			httpserver.WriteProblem(w, r, http.StatusUnauthorized, "authentication required")
			return
		}
		ses, err := s.Authenticate(r.Context(), c.Value)
		if errors.Is(err, ErrUnauthenticated) {
			clearCookie(w)
			httpserver.WriteProblem(w, r, http.StatusUnauthorized, "authentication required")
			return
		}
		if err != nil {
			s.logger.ErrorContext(r.Context(), "session lookup failed", "error", err.Error())
			httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, ses)))
	})
}

// csrfGuard requires state-changing requests to be same-origin JSON. Together
// with SameSite=Strict this blocks cross-site form posts and, because JSON
// content types trigger a CORS preflight that core-api never approves,
// cross-origin scripts.
func (s *Service) csrfGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		switch r.Header.Get("Sec-Fetch-Site") {
		case "", "same-origin", "none":
		default:
			httpserver.WriteProblem(w, r, http.StatusForbidden, "cross-site request rejected")
			return
		}
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "application/json" {
			httpserver.WriteProblem(w, r, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
			return
		}
		next.ServeHTTP(w, r)
	})
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type adminView struct {
	ID    string `json:"id"`
	Email string `json:"email"`
}

type sessionView struct {
	ID        string    `json:"id"`
	AAL       int       `json:"aal"`
	ExpiresAt time.Time `json:"expires_at"`
}

type sessionResponse struct {
	Admin   adminView   `json:"admin"`
	Session sessionView `json:"session"`
}

func view(ses Session) sessionResponse {
	return sessionResponse{
		Admin:   adminView{ID: ses.AdminID, Email: ses.Email},
		Session: sessionView{ID: ses.ID, AAL: ses.AAL, ExpiresAt: ses.ExpiresAt.UTC()},
	}
}

func (s *Service) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxLoginBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() || req.Email == "" || req.Password == "" {
		httpserver.WriteProblem(w, r, http.StatusBadRequest, "body must be {\"email\": string, \"password\": string}")
		return
	}

	tok, ses, err := s.Login(r.Context(), req.Email, req.Password, clientIP(r), r.UserAgent())
	switch {
	case errors.Is(err, ErrThrottled):
		w.Header().Set("Retry-After", "900")
		httpserver.WriteProblem(w, r, http.StatusTooManyRequests, "too many failed attempts; try again later")
		return
	case errors.Is(err, ErrInvalidCredentials):
		httpserver.WriteProblem(w, r, http.StatusUnauthorized, "invalid email or password")
		return
	case err != nil:
		if r.Context().Err() == nil {
			s.logger.ErrorContext(r.Context(), "login failed", "error", err.Error())
		}
		httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    tok,
		Path:     "/",
		MaxAge:   int(time.Until(ses.ExpiresAt).Seconds()),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, view(ses))
}

func (s *Service) handleSession(w http.ResponseWriter, r *http.Request) {
	ses, _ := SessionFromContext(r.Context())
	writeJSON(w, http.StatusOK, view(ses))
}

func (s *Service) handleLogout(w http.ResponseWriter, r *http.Request) {
	ses, _ := SessionFromContext(r.Context())
	s.revokeAndRespond(w, r, s.Logout(r.Context(), ses))
}

func (s *Service) handleLogoutAll(w http.ResponseWriter, r *http.Request) {
	ses, _ := SessionFromContext(r.Context())
	s.revokeAndRespond(w, r, s.LogoutAll(r.Context(), ses))
}

func (s *Service) revokeAndRespond(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		s.logger.ErrorContext(r.Context(), "logout failed", "error", err.Error())
		httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	clearCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// clientIP is the TCP peer address. Forwarded headers are ignored until a
// trusted-proxy configuration exists (the edge proxy arrives with deployment).
func clientIP(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
