package httpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/health"
)

func testRouter(t *testing.T, logs *bytes.Buffer) http.Handler {
	t.Helper()
	cfg, err := config.Load(func(k string) (string, bool) {
		switch k {
		case "CORE_API_MAX_BODY_BYTES":
			return "1024", true
		case "CORE_API_CONTROL_PLANE_DATABASE_URL":
			return "postgres://u:p@localhost/db", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	return NewRouter(cfg, Deps{
		Logger: logger,
		Health: health.New(logger, time.Second),
		Mount: func(r chi.Router) {
			r.Get("/panic", func(http.ResponseWriter, *http.Request) { panic("boom") })
			r.Post("/echo", func(w http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				var mbe *http.MaxBytesError
				if errors.As(err, &mbe) {
					writeProblem(w, r, http.StatusRequestEntityTooLarge, "")
					return
				}
				_, _ = w.Write(b)
			})
			r.Get("/items/{id}", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
		},
	})
}

func do(h http.Handler, method, target string, body io.Reader) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, body))
	return rec
}

func TestHealthzAndHeaders(t *testing.T) {
	h := testRouter(t, &bytes.Buffer{})
	rec := do(h, http.MethodGet, "/healthz", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", rec.Code)
	}
	if id := rec.Header().Get(RequestIDHeader); len(id) != 32 {
		t.Fatalf("want 32-char request id, got %q", id)
	}
	for k, v := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Cache-Control":          "no-store",
	} {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s: want %q, got %q", k, v, got)
		}
	}
}

func TestReadyzNoChecks(t *testing.T) {
	rec := do(testRouter(t, &bytes.Buffer{}), http.MethodGet, "/readyz", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", rec.Code)
	}
}

func TestClientRequestIDIgnored(t *testing.T) {
	h := testRouter(t, &bytes.Buffer{})
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set(RequestIDHeader, "attacker-chosen\nfake-log-line")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if strings.Contains(rec.Header().Get(RequestIDHeader), "attacker") {
		t.Fatal("client-supplied request id was trusted")
	}
}

func TestNotFoundAndMethodNotAllowedAreProblems(t *testing.T) {
	h := testRouter(t, &bytes.Buffer{})
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/nope", http.StatusNotFound},
		{http.MethodPost, "/healthz", http.StatusMethodNotAllowed},
	} {
		rec := do(h, tc.method, tc.path, nil)
		if rec.Code != tc.want || rec.Header().Get("Content-Type") != "application/problem+json" {
			t.Fatalf("%s %s: got %d %q", tc.method, tc.path, rec.Code, rec.Header().Get("Content-Type"))
		}
		var p Problem
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil || p.Status != tc.want || p.RequestID == "" {
			t.Fatalf("bad problem body: %s", rec.Body.String())
		}
	}
}

func TestPanicRecovered(t *testing.T) {
	logs := &bytes.Buffer{}
	rec := do(testRouter(t, logs), http.MethodGet, "/panic", nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("want 500, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "boom") {
		t.Fatal("panic value leaked to client")
	}
	if !strings.Contains(logs.String(), "panic recovered") {
		t.Fatal("panic not logged")
	}
}

func TestBodyLimit(t *testing.T) {
	h := testRouter(t, &bytes.Buffer{})
	if rec := do(h, http.MethodPost, "/echo", strings.NewReader("small")); rec.Code != http.StatusOK {
		t.Fatalf("small body: want 200, got %d", rec.Code)
	}
	// Declared length over the cap: rejected before the handler runs.
	if rec := do(h, http.MethodPost, "/echo", bytes.NewReader(make([]byte, 2048))); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("declared oversize: want 413, got %d", rec.Code)
	}
	// Undeclared length (chunked): capped while reading.
	req := httptest.NewRequest(http.MethodPost, "/echo", io.NopCloser(bytes.NewReader(make([]byte, 2048))))
	req.ContentLength = -1
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("streamed oversize: want 413, got %d", rec.Code)
	}
}

func TestAccessLogUsesRoutePatternNotRawPath(t *testing.T) {
	logs := &bytes.Buffer{}
	do(testRouter(t, logs), http.MethodGet, "/items/patient-123?token=s3cret", nil)
	out := logs.String()
	if !strings.Contains(out, `"route":"/items/{id}"`) {
		t.Fatalf("route pattern missing from log: %s", out)
	}
	if strings.Contains(out, "patient-123") || strings.Contains(out, "s3cret") {
		t.Fatalf("raw path or query leaked to log: %s", out)
	}
}
