package ratelimit

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestLockoutValidation(t *testing.T) {
	l := New(nil, discard)
	ctx := context.Background()
	for _, lo := range []Lockout{
		{Name: "", Max: 1, Window: time.Second},
		{Name: "Bad Name", Max: 1, Window: time.Second},
		{Name: "ok", Max: 0, Window: time.Second},
		{Name: "ok", Max: 1_000_001, Window: time.Second},
		{Name: "ok", Max: 1, Window: 0},
		{Name: "ok", Max: 1, Window: 25 * time.Hour},
	} {
		if _, err := l.Blocked(ctx, lo, "k"); err == nil {
			t.Errorf("Blocked accepted %+v", lo)
		}
		if err := l.Fail(ctx, lo, "k"); err == nil {
			t.Errorf("Fail accepted %+v", lo)
		}
		if err := l.Reset(ctx, lo, "k"); err == nil {
			t.Errorf("Reset accepted %+v", lo)
		}
	}
}

func TestLocalLockout(t *testing.T) {
	l := New(nil, discard)
	now := time.Unix(1_000_000, 0)
	l.lockouts.now = func() time.Time { return now }
	ctx := context.Background()
	lo := Lockout{Name: "login", Max: 3, Window: time.Minute}
	blocked := func(key string) bool {
		t.Helper()
		b, err := l.Blocked(ctx, lo, key)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for i := range 3 {
		if blocked("k") {
			t.Fatalf("blocked after %d failures", i)
		}
		if err := l.Fail(ctx, lo, "k"); err != nil {
			t.Fatal(err)
		}
	}
	if !blocked("k") {
		t.Fatal("want blocked after 3 failures")
	}
	if blocked("other") {
		t.Fatal("keys must be independent")
	}
	if b, _ := l.Blocked(ctx, Lockout{Name: "other-lockout", Max: 3, Window: time.Minute}, "k"); b {
		t.Fatal("lockouts must be independent")
	}
	now = now.Add(time.Minute - time.Nanosecond)
	if !blocked("k") {
		t.Fatal("still inside the window; want blocked")
	}
	now = now.Add(time.Nanosecond)
	if blocked("k") {
		t.Fatal("window over; want unblocked")
	}
	_ = l.Fail(ctx, lo, "k")
	_ = l.Fail(ctx, lo, "k")
	if err := l.Reset(ctx, lo, "k"); err != nil {
		t.Fatal(err)
	}
	_ = l.Fail(ctx, lo, "k")
	_ = l.Fail(ctx, lo, "k")
	if blocked("k") {
		t.Fatal("reset must clear the count")
	}
}

// A window starts at the first failure and is not extended by later ones.
func TestLocalLockoutWindowIsFixed(t *testing.T) {
	l := New(nil, discard)
	now := time.Unix(1_000_000, 0)
	l.lockouts.now = func() time.Time { return now }
	ctx := context.Background()
	lo := Lockout{Name: "fixed", Max: 2, Window: time.Minute}
	_ = l.Fail(ctx, lo, "k")
	now = now.Add(50 * time.Second)
	_ = l.Fail(ctx, lo, "k")
	now = now.Add(10 * time.Second)
	if b, _ := l.Blocked(ctx, lo, "k"); b {
		t.Fatal("the window started at the first failure and is over")
	}
}

// Checking a key neither stores it nor starts its window.
func TestLocalLockoutCheckDoesNotStartTheWindow(t *testing.T) {
	l := New(nil, discard)
	now := time.Unix(1_000_000, 0)
	l.lockouts.now = func() time.Time { return now }
	ctx := context.Background()
	lo := Lockout{Name: "check", Max: 2, Window: time.Minute}
	for range 10 {
		if b, _ := l.Blocked(ctx, lo, "k"); b {
			t.Fatal("no failures yet")
		}
	}
	if n := len(l.lockouts.entries); n != 0 {
		t.Fatalf("checks stored %d entries", n)
	}
	now = now.Add(50 * time.Second)
	_ = l.Fail(ctx, lo, "k")
	_ = l.Fail(ctx, lo, "k")
	now = now.Add(15 * time.Second)
	if b, _ := l.Blocked(ctx, lo, "k"); !b {
		t.Fatal("the window started at the first failure, 15 s ago")
	}
}

func TestLocalLockoutFailsClosedWhenFull(t *testing.T) {
	l := New(nil, discard)
	l.lockouts = newLocalLockouts(2)
	now := time.Unix(1_000_000, 0)
	l.lockouts.now = func() time.Time { return now }
	ctx := context.Background()
	lo := Lockout{Name: "full", Max: 5, Window: time.Minute}
	_ = l.Fail(ctx, lo, "a")
	_ = l.Fail(ctx, lo, "b")
	if b, _ := l.Blocked(ctx, lo, "c"); !b {
		t.Fatal("table full: new keys must be blocked")
	}
	if b, _ := l.Blocked(ctx, lo, "a"); b {
		t.Fatal("tracked keys keep their own count")
	}
	_ = l.Fail(ctx, lo, "c")
	if n := len(l.lockouts.entries); n != 2 {
		t.Fatalf("table grew to %d entries", n)
	}
	now = now.Add(time.Minute)
	if b, _ := l.Blocked(ctx, lo, "c"); b {
		t.Fatal("expired entries must be evicted to make room")
	}
}

func TestLockoutFailsClosedWhenSharedStoreIsDown(t *testing.T) {
	fb := &failingBackend{}
	l := &Limiter{shared: fb, local: NewLocal(10), lockouts: newLocalLockouts(10), timeout: time.Second, logger: discard}
	ctx := context.Background()
	lo := Lockout{Name: "down", Max: 3, Window: time.Minute}
	if _, err := l.Blocked(ctx, lo, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Blocked: %v", err)
	}
	if err := l.Fail(ctx, lo, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Fail: %v", err)
	}
	if err := l.Reset(ctx, lo, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Reset: %v", err)
	}
	if fb.calls != 3 || len(l.lockouts.entries) != 0 {
		t.Fatalf("must not fall back to a local count: %d calls, %d local entries", fb.calls, len(l.lockouts.entries))
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := l.Blocked(cctx, lo, "k"); !errors.Is(err, context.Canceled) {
		t.Fatalf("caller cancellation must be returned as such: %v", err)
	}
}

func TestLockoutKeysAreHashed(t *testing.T) {
	k := lockoutKey("login", "alice@example.com")
	if !strings.HasPrefix(k, "lo:login:") || strings.Contains(k, "alice") || len(k) != len("lo:login:")+32 {
		t.Fatalf("key %q", k)
	}
	if k == bucketKey("login", "alice@example.com") {
		t.Fatal("lockout and bucket keys must not collide")
	}
}
