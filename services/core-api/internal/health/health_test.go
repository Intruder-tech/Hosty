package health

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

func ok(name string) Checker {
	return CheckFunc{name, func(context.Context) error { return nil }}
}

func failing(name string) Checker {
	return CheckFunc{name, func(context.Context) error { return errors.New("secret internal detail") }}
}

func call(t *testing.T, fn http.HandlerFunc) (*httptest.ResponseRecorder, response) {
	t.Helper()
	rec := httptest.NewRecorder()
	fn(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	var body response
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	return rec, body
}

func TestLiveAlwaysOK(t *testing.T) {
	h := New(discard, time.Second, failing("db"))
	rec, body := call(t, h.Live)
	if rec.Code != http.StatusOK || body.Status != "ok" {
		t.Fatalf("got %d %+v", rec.Code, body)
	}
}

func TestReadyAllHealthy(t *testing.T) {
	h := New(discard, time.Second, ok("a"), ok("b"))
	rec, body := call(t, h.Ready)
	if rec.Code != http.StatusOK || body.Checks["a"] != "ok" || body.Checks["b"] != "ok" {
		t.Fatalf("got %d %+v", rec.Code, body)
	}
}

func TestReadyFailingCheckHidesDetail(t *testing.T) {
	h := New(discard, time.Second, ok("a"), failing("db"))
	rec, body := call(t, h.Ready)
	if rec.Code != http.StatusServiceUnavailable || body.Checks["db"] != "fail" {
		t.Fatalf("got %d %+v", rec.Code, body)
	}
	if strings.Contains(rec.Body.String(), "secret internal detail") {
		t.Fatal("check error detail leaked to response")
	}
}

func TestReadyTimeout(t *testing.T) {
	slow := CheckFunc{"slow", func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }}
	h := New(discard, 20*time.Millisecond, slow)
	start := time.Now()
	rec, _ := call(t, h.Ready)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("want 503, got %d", rec.Code)
	}
	if time.Since(start) > time.Second {
		t.Fatal("readiness did not respect timeout")
	}
}

func TestReadyDraining(t *testing.T) {
	h := New(discard, time.Second, ok("a"))
	h.SetDraining()
	rec, body := call(t, h.Ready)
	if rec.Code != http.StatusServiceUnavailable || body.Status != "draining" {
		t.Fatalf("got %d %+v", rec.Code, body)
	}
}
