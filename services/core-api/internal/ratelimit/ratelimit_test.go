package ratelimit

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestRuleValidation(t *testing.T) {
	ok := Rule{Name: "auth", Burst: 5, Every: time.Second}
	if err := ok.validate(); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]Rule{
		"empty name":    {Burst: 1, Every: time.Second},
		"bad name":      {Name: "Auth:x", Burst: 1, Every: time.Second},
		"zero burst":    {Name: "a", Every: time.Second},
		"huge burst":    {Name: "a", Burst: 1_000_001, Every: time.Second},
		"tiny interval": {Name: "a", Burst: 1, Every: time.Microsecond},
		"long interval": {Name: "a", Burst: 1, Every: 25 * time.Hour},
		"bad policy":    {Name: "a", Burst: 1, Every: time.Second, OnUnavailable: 7},
	} {
		if err := r.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	l := New(nil, discard)
	if _, err := l.Allow(context.Background(), Rule{Name: "x"}, "k"); err == nil {
		t.Error("Allow accepted an invalid rule")
	}
	defer func() {
		if recover() == nil {
			t.Error("Middleware accepted an invalid rule")
		}
	}()
	l.Middleware(Rule{Name: "x"}, ClientNetwork)
}

func TestLocalBucket(t *testing.T) {
	l := NewLocal(10)
	now := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return now }
	r := Rule{Name: "t", Burst: 3, Every: time.Second}
	ctx := context.Background()
	for i := range 3 {
		d, _ := l.take(ctx, "k", r, 1)
		if !d.Allowed || d.Remaining != 2-i {
			t.Fatalf("take %d: %+v", i, d)
		}
	}
	d, _ := l.take(ctx, "k", r, 1)
	if d.Allowed || d.RetryAfter != time.Second {
		t.Fatalf("empty bucket: %+v", d)
	}
	if d, _ := l.take(ctx, "other", r, 1); !d.Allowed {
		t.Fatal("keys share a bucket")
	}
	now = now.Add(500 * time.Millisecond)
	if d, _ := l.take(ctx, "k", r, 1); d.Allowed || d.RetryAfter != 500*time.Millisecond {
		t.Fatalf("half refilled: %+v", d)
	}
	now = now.Add(500 * time.Millisecond)
	if d, _ := l.take(ctx, "k", r, 1); !d.Allowed {
		t.Fatal("not refilled after the interval")
	}
	now = now.Add(time.Hour)
	if d, _ := l.take(ctx, "k", r, 1); !d.Allowed || d.Remaining != 2 {
		t.Fatalf("refill above burst: %+v", d)
	}
	// A clock step backwards neither refills nor breaks the bucket.
	now = now.Add(-time.Minute)
	if d, _ := l.take(ctx, "k", r, 1); !d.Allowed || d.Remaining != 1 {
		t.Fatalf("after clock step back: %+v", d)
	}
}

func TestLocalBucketIsBounded(t *testing.T) {
	l := NewLocal(100)
	r := Rule{Name: "t", Burst: 1, Every: time.Hour}
	for i := range 1000 {
		_, _ = l.take(context.Background(), "key-"+strconv.Itoa(i), r, 1)
	}
	if n := len(l.buckets); n > 100 {
		t.Fatalf("%d buckets, bound 100", n)
	}
}

func TestBucketKeysAreHashed(t *testing.T) {
	k := bucketKey("auth", "admin@example.com")
	if strings.Contains(k, "admin") || strings.Contains(k, "example") || !strings.HasPrefix(k, "rl:auth:") || len(k) != len("rl:auth:")+32 {
		t.Fatalf("key %q", k)
	}
	if bucketKey("auth", "a") == bucketKey("auth", "b") || bucketKey("auth", "a") == bucketKey("org", "a") {
		t.Fatal("distinct keys collide")
	}
}

func TestClientNetwork(t *testing.T) {
	for remote, want := range map[string]string{
		"192.0.2.10:443":                 "192.0.2.10",
		"[::ffff:192.0.2.10]:443":        "192.0.2.10",
		"[2001:db8:1:2:aaaa::1]:443":     "2001:db8:1:2::/64",
		"[2001:db8:1:2:bbbb:cccc::]:443": "2001:db8:1:2::/64",
		"garbage":                        "unknown",
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = remote
		if got := ClientNetwork(r); got != want {
			t.Errorf("%s: %s, want %s", remote, got, want)
		}
	}
}

// failingBackend imitates an unreachable shared limiter.
type failingBackend struct{ calls int }

func (f *failingBackend) take(context.Context, string, Rule, int) (Decision, error) {
	f.calls++
	return Decision{}, errors.New("connection refused")
}

func (f *failingBackend) failures(context.Context, string, time.Duration, bool) (int, error) {
	f.calls++
	return 0, errors.New("connection refused")
}

func (f *failingBackend) clear(context.Context, string) error {
	f.calls++
	return errors.New("connection refused")
}

func TestPolicyWhenSharedLimiterIsDown(t *testing.T) {
	fb := &failingBackend{}
	l := &Limiter{shared: fb, local: NewLocal(10), timeout: time.Second, logger: discard}
	ctx := context.Background()
	closed := Rule{Name: "closed", Burst: 2, Every: time.Hour, OnUnavailable: FailClosed}
	if _, err := l.Allow(ctx, closed, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("fail-closed rule: %v", err)
	}
	local := Rule{Name: "local", Burst: 2, Every: time.Hour, OnUnavailable: FailLocal}
	for i := range 2 {
		if d, err := l.Allow(ctx, local, "k"); err != nil || !d.Allowed {
			t.Fatalf("fail-local take %d: %+v %v", i, d, err)
		}
	}
	if d, err := l.Allow(ctx, local, "k"); err != nil || d.Allowed {
		t.Fatalf("fail-local fallback does not limit: %+v %v", d, err)
	}
	if fb.calls != 4 {
		t.Fatalf("shared limiter asked %d times, want every time (4)", fb.calls)
	}
	// A caller that has gone away gets its own error, not a decision.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := l.Allow(cancelled, local, "k"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller: %v", err)
	}
}

func TestMiddleware(t *testing.T) {
	served := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { served++; w.WriteHeader(http.StatusNoContent) })
	do := func(h http.Handler, remote string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/x", nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	l := New(nil, discard)
	h := l.Middleware(Rule{Name: "mw", Burst: 2, Every: 90 * time.Second}, ClientNetwork)(next)
	for range 2 {
		if w := do(h, "192.0.2.1:1"); w.Code != http.StatusNoContent {
			t.Fatalf("within burst: %d", w.Code)
		}
	}
	w := do(h, "192.0.2.1:2")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "90" {
		t.Fatalf("over limit: %d Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
	if w := do(h, "192.0.2.2:1"); w.Code != http.StatusNoContent {
		t.Fatalf("other client limited: %d", w.Code)
	}
	if served != 3 {
		t.Fatalf("handler ran %d times, want 3", served)
	}

	down := &Limiter{shared: &failingBackend{}, local: NewLocal(10), timeout: time.Second, logger: discard}
	h = down.Middleware(Rule{Name: "mw-closed", Burst: 5, Every: time.Second}, ClientNetwork)(next)
	w = do(h, "192.0.2.1:1")
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("fail-closed with limiter down: %d Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
	if served != 3 {
		t.Fatal("handler ran without a limiter decision")
	}
}

func TestRetrySeconds(t *testing.T) {
	for d, want := range map[time.Duration]int{0: 1, time.Millisecond: 1, time.Second: 1, 1001 * time.Millisecond: 2, time.Hour: 3600} {
		if got := retrySeconds(d); got != want {
			t.Errorf("%v: %d, want %d", d, got, want)
		}
	}
}
