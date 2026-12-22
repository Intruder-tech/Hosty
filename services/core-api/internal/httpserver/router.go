// Package httpserver builds the core-api HTTP handler: router, middleware chain,
// error responses and the configured *http.Server.
package httpserver

import (
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/health"
)

// Deps are the collaborators the router needs.
type Deps struct {
	Logger *slog.Logger
	Health *health.Handler
	// Mount registers additional routes (domain APIs, tests). Optional.
	Mount func(r chi.Router)
}

// NewRouter returns the root handler with the standard middleware chain.
// Order: request id → access log → panic recovery → security headers → body cap.
func NewRouter(cfg config.Config, d Deps) http.Handler {
	r := chi.NewRouter()
	r.Use(requestID, accessLog(d.Logger), recoverer(d.Logger), securityHeaders, maxBody(cfg.MaxBodyBytes))

	r.NotFound(func(w http.ResponseWriter, r *http.Request) { writeProblem(w, r, http.StatusNotFound, "") })
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, r, http.StatusMethodNotAllowed, "")
	})

	r.Get("/healthz", d.Health.Live)
	r.Get("/readyz", d.Health.Ready)

	if d.Mount != nil {
		d.Mount(r)
	}
	return r
}

// NewServer returns an *http.Server with timeouts from cfg.
func NewServer(cfg config.Config, h http.Handler, logger *slog.Logger) *http.Server {
	return &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           h,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
}
