// Package health implements liveness and readiness probes.
//
// Liveness (/healthz) reports only that the process can serve HTTP.
// Readiness (/readyz) runs every registered dependency check with a timeout and
// reports 503 while draining for shutdown or when any check fails. Check error
// details are logged, never returned to the caller.
package health

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Checker verifies one dependency.
type Checker interface {
	Name() string
	Check(ctx context.Context) error
}

// CheckFunc adapts a function to Checker.
type CheckFunc struct {
	CheckName string
	Fn        func(ctx context.Context) error
}

func (c CheckFunc) Name() string                    { return c.CheckName }
func (c CheckFunc) Check(ctx context.Context) error { return c.Fn(ctx) }

// Handler serves the probe endpoints.
type Handler struct {
	checkers []Checker
	timeout  time.Duration
	logger   *slog.Logger
	draining atomic.Bool
}

// New returns a Handler running checkers with the given per-request timeout.
func New(logger *slog.Logger, timeout time.Duration, checkers ...Checker) *Handler {
	return &Handler{checkers: checkers, timeout: timeout, logger: logger}
}

// SetDraining marks the service as shutting down; readiness then fails so load
// balancers stop routing new traffic.
func (h *Handler) SetDraining() { h.draining.Store(true) }

type response struct {
	Status string            `json:"status"`
	Checks map[string]string `json:"checks,omitempty"`
}

// Live handles GET /healthz.
func (h *Handler) Live(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, response{Status: "ok"})
}

// Ready handles GET /readyz.
func (h *Handler) Ready(w http.ResponseWriter, r *http.Request) {
	if h.draining.Load() {
		writeJSON(w, http.StatusServiceUnavailable, response{Status: "draining"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()

	results := make(map[string]string, len(h.checkers))
	var mu sync.Mutex
	var wg sync.WaitGroup
	healthy := true
	for _, c := range h.checkers {
		wg.Add(1)
		go func(c Checker) {
			defer wg.Done()
			err := c.Check(ctx)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				healthy = false
				results[c.Name()] = "fail"
				h.logger.WarnContext(ctx, "readiness check failed", "check", c.Name(), "error", err.Error())
				return
			}
			results[c.Name()] = "ok"
		}(c)
	}
	wg.Wait()

	if !healthy {
		writeJSON(w, http.StatusServiceUnavailable, response{Status: "fail", Checks: results})
		return
	}
	writeJSON(w, http.StatusOK, response{Status: "ok", Checks: results})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
