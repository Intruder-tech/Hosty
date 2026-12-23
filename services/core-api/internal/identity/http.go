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
	"github.com/Intruder-tech/Hosty/services/core-api/internal/ratelimit"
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
// Only the routes needed to finish signing in accept a password-only (aal 1)
// session; everything else requires multi-factor authentication.
func (s *Service) Routes(r chi.Router) {
	r.Route("/platform/v1/auth", func(r chi.Router) {
		r.Use(noStore, csrfGuard)
		r.Post("/login", s.handleLogin)
		r.Group(func(r chi.Router) {
			r.Use(s.RequireSession)
			r.Get("/session", s.handleSession)
			r.Post("/logout", s.handleLogout)
			r.Post("/mfa/totp/enrollment", s.handleTOTPEnroll)
			r.Post("/mfa/totp/enrollment/confirm", s.handleTOTPConfirm)
			r.Post("/mfa/totp/verify", s.handleTOTPVerify)
			r.Post("/mfa/recovery-codes/verify", s.handleRecoveryVerify)
			r.Post("/mfa/passkeys/assertion", s.handlePasskeyAssertionBegin)
			r.Post("/mfa/passkeys/assertion/finish", s.handlePasskeyAssertionFinish)
			r.Group(func(r chi.Router) {
				r.Use(requireAAL2)
				r.Post("/logout-all", s.handleLogoutAll)
				r.Post("/mfa/recovery-codes", s.handleRecoveryRegenerate)
				r.Get("/mfa/passkeys", s.handlePasskeyList)
				r.Post("/mfa/passkeys/registration", s.handlePasskeyRegistrationBegin)
				r.Post("/mfa/passkeys/registration/finish", s.handlePasskeyRegistrationFinish)
				r.Post("/mfa/passkeys/{id}/revoke", s.handlePasskeyRevoke)
			})
		})
	})
}

// RequireMFA admits only live sessions that completed multi-factor
// authentication (aal 2). It is the middleware for every privileged route.
func (s *Service) RequireMFA(next http.Handler) http.Handler {
	return s.RequireSession(requireAAL2(next))
}

// requireAAL2 must run after RequireSession.
func requireAAL2(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ses, ok := SessionFromContext(r.Context())
		if !ok {
			httpserver.WriteProblem(w, r, http.StatusUnauthorized, "authentication required")
			return
		}
		if ses.AAL < 2 {
			httpserver.WriteProblem(w, r, http.StatusForbidden, "multi-factor authentication required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireSession rejects requests without a live platform-admin session of
// any assurance level. Use RequireMFA for privileged routes.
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
// CSRFGuard applies the same cross-site rules as the auth routes to other
// modules' unsafe routes: JSON content type and no cross-site fetch.
func CSRFGuard(next http.Handler) http.Handler { return csrfGuard(next) }

func csrfGuard(next http.Handler) http.Handler {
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
	ID              string `json:"id"`
	Email           string `json:"email"`
	MFAEnrolled     bool   `json:"mfa_enrolled"`
	PasskeyEnrolled bool   `json:"passkey_enrolled"`
}

type sessionView struct {
	ID          string    `json:"id"`
	AAL         int       `json:"aal"`
	MFARequired bool      `json:"mfa_required"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type sessionResponse struct {
	Admin   adminView   `json:"admin"`
	Session sessionView `json:"session"`
}

func view(ses Session) sessionResponse {
	return sessionResponse{
		Admin:   adminView{ID: ses.AdminID, Email: ses.Email, MFAEnrolled: ses.MFAEnrolled, PasskeyEnrolled: ses.PasskeyEnrolled},
		Session: sessionView{ID: ses.ID, AAL: ses.AAL, MFARequired: ses.AAL < 2, ExpiresAt: ses.ExpiresAt.UTC()},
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
	case writeUnavailable(w, r, err):
		return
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

	setSessionCookie(w, tok, ses) // before enrich, so a lookup failure does not lose the token
	if !s.enrich(w, r, &ses) {
		return
	}
	writeJSON(w, http.StatusOK, view(ses))
}

// enrich fills the factor flags of a session view; it writes a 503 and
// returns false on a lookup failure.
func (s *Service) enrich(w http.ResponseWriter, r *http.Request, ses *Session) bool {
	var err error
	if ses.AAL >= 2 {
		ses.MFAEnrolled = true
	} else if ses.MFAEnrolled, err = s.MFAEnrolled(r.Context(), ses.AdminID); err != nil {
		s.logger.ErrorContext(r.Context(), "mfa status lookup failed", "error", err.Error())
		httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
		return false
	}
	if ses.PasskeyEnrolled, err = s.PasskeyEnrolled(r.Context(), ses.AdminID); err != nil {
		s.logger.ErrorContext(r.Context(), "passkey status lookup failed", "error", err.Error())
		httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "")
		return false
	}
	return true
}

func setSessionCookie(w http.ResponseWriter, tok string, ses Session) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    tok,
		Path:     "/",
		MaxAge:   int(time.Until(ses.ExpiresAt).Seconds()),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Service) handleSession(w http.ResponseWriter, r *http.Request) {
	ses, _ := SessionFromContext(r.Context())
	if !s.enrich(w, r, &ses) {
		return
	}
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

// ClientIP returns the request's client address as text ("" if unknown),
// derived the same way as for identity's own audit entries.
func ClientIP(r *http.Request) string { return ipString(clientIP(r)) }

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

// writeUnavailable answers 503 with Retry-After 1 when a failure lockout
// could not be checked or counted, and reports whether it did.
func writeUnavailable(w http.ResponseWriter, r *http.Request, err error) bool {
	if !errors.Is(err, ratelimit.ErrUnavailable) {
		return false
	}
	w.Header().Set("Retry-After", "1")
	httpserver.WriteProblem(w, r, http.StatusServiceUnavailable, "temporarily unavailable")
	return true
}
