package ratelimit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/valkey-io/valkey-go"
)

// Integration tests against a real Valkey: CORE_API_TEST_VALKEY_ADDR
// (host:port) and, if it requires AUTH, CORE_API_TEST_VALKEY_PASSWORD.
func valkeyAddr(t *testing.T) (string, func(context.Context) (string, error)) {
	t.Helper()
	addr := os.Getenv("CORE_API_TEST_VALKEY_ADDR")
	if addr == "" {
		t.Skip("CORE_API_TEST_VALKEY_ADDR not set")
	}
	var pw func(context.Context) (string, error)
	if p := os.Getenv("CORE_API_TEST_VALKEY_PASSWORD"); p != "" {
		pw = func(context.Context) (string, error) { return p, nil }
	}
	return addr, pw
}

func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	return ctx
}

// uniqueRule keeps tests independent of each other and of earlier runs.
func uniqueRule(t *testing.T, burst int, every time.Duration, p Policy) Rule {
	t.Helper()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return Rule{Name: "test-" + hex.EncodeToString(b), Burst: burst, Every: every, OnUnavailable: p}
}

func uniqueLockout(t *testing.T, maxFailures int, window time.Duration) Lockout {
	t.Helper()
	return Lockout{Name: uniqueRule(t, 1, time.Second, FailClosed).Name, Max: maxFailures, Window: window}
}

func newValkey(t *testing.T, addr string, pw func(context.Context) (string, error)) *Valkey {
	t.Helper()
	v, err := NewValkey(testCtx(t), ValkeyOptions{Addr: addr, Password: pw}, discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return v
}

// raw is a direct client for inspection.
func raw(t *testing.T, addr string) valkey.Client {
	t.Helper()
	o := valkey.ClientOption{InitAddress: []string{addr}, ForceSingleClient: true, DisableCache: true}
	o.Password = os.Getenv("CORE_API_TEST_VALKEY_PASSWORD")
	c, err := valkey.NewClient(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func TestValkeyBucketIsAtomicAcrossInstances(t *testing.T) {
	addr, pw := valkeyAddr(t)
	ctx := testCtx(t)
	// Two backends with their own connections, as two core-api instances.
	a := New(newValkey(t, addr, pw), discard)
	b := New(newValkey(t, addr, pw), discard)
	r := uniqueRule(t, 25, time.Hour, FailClosed)
	var allowed, errs atomic.Int64
	var wg sync.WaitGroup
	for i := range 200 {
		l := a
		if i%2 == 1 {
			l = b
		}
		wg.Go(func() {
			d, err := l.Allow(ctx, r, "203.0.113.7")
			switch {
			case err != nil:
				errs.Add(1)
			case d.Allowed:
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	if errs.Load() != 0 || allowed.Load() != 25 {
		t.Fatalf("%d allowed (want exactly 25), %d errors", allowed.Load(), errs.Load())
	}
}

func TestValkeyRefillsOnTheServerClock(t *testing.T) {
	addr, pw := valkeyAddr(t)
	ctx := testCtx(t)
	l := New(newValkey(t, addr, pw), discard)
	r := uniqueRule(t, 2, 300*time.Millisecond, FailClosed)
	for i := range 2 {
		if d, err := l.Allow(ctx, r, "k"); err != nil || !d.Allowed || d.Remaining != 1-i {
			t.Fatalf("take %d: %+v %v", i, d, err)
		}
	}
	d, err := l.Allow(ctx, r, "k")
	if err != nil || d.Allowed || d.RetryAfter <= 0 || d.RetryAfter > 300*time.Millisecond {
		t.Fatalf("empty bucket: %+v %v", d, err)
	}
	time.Sleep(d.RetryAfter + 50*time.Millisecond)
	if d, err := l.Allow(ctx, r, "k"); err != nil || !d.Allowed {
		t.Fatalf("after retry-after: %+v %v", d, err)
	}
	if d, err := l.Allow(ctx, r, "other"); err != nil || !d.Allowed || d.Remaining != 1 {
		t.Fatalf("keys share a bucket: %+v %v", d, err)
	}
	// A long pause refills to the burst, never beyond it.
	time.Sleep(4 * 300 * time.Millisecond)
	if d, err := l.Allow(ctx, r, "k"); err != nil || !d.Allowed || d.Remaining != 1 {
		t.Fatalf("refill beyond the burst: %+v %v", d, err)
	}
}

func TestValkeyStoresOnlyHashedKeysWithExpiry(t *testing.T) {
	addr, pw := valkeyAddr(t)
	ctx := testCtx(t)
	l := New(newValkey(t, addr, pw), discard)
	r := uniqueRule(t, 10, time.Second, FailClosed)
	if _, err := l.Allow(ctx, r, "admin@example.com"); err != nil {
		t.Fatal(err)
	}
	c := raw(t, addr)
	keys, err := c.Do(ctx, c.B().Keys().Pattern("rl:"+r.Name+":*").Build()).AsStrSlice()
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys %v %v", keys, err)
	}
	if strings.Contains(keys[0], "admin") || keys[0] != bucketKey(r.Name, "admin@example.com") {
		t.Fatalf("stored key %q", keys[0])
	}
	ttl, err := c.Do(ctx, c.B().Pttl().Key(keys[0]).Build()).AsInt64()
	// Time to refill the whole bucket (10 s) plus one second, at most.
	if err != nil || ttl <= 0 || ttl > 11_000 {
		t.Fatalf("pttl %d %v", ttl, err)
	}
}

// proxy forwards TCP to Valkey and can be cut, imitating an outage.
type proxy struct {
	target  string
	ln      net.Listener
	mu      sync.Mutex
	conns   []net.Conn
	stalled atomic.Bool
}

func startProxy(t *testing.T, target, addr string) *proxy {
	t.Helper()
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{target: target, ln: ln}
	go p.serve()
	t.Cleanup(p.cut)
	return p
}

func (p *proxy) addr() string { return p.ln.Addr().String() }

func (p *proxy) serve() {
	for {
		in, err := p.ln.Accept()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp", p.target)
		if err != nil {
			_ = in.Close()
			continue
		}
		p.mu.Lock()
		p.conns = append(p.conns, in, out)
		p.mu.Unlock()
		go p.pipe(out, in)
		go p.pipe(in, out)
	}
}

// pipe copies src to dst, dropping data while stalled (connections stay
// open but nothing gets through: an unresponsive server).
func (p *proxy) pipe(dst, src net.Conn) {
	defer dst.Close()
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 && !p.stalled.Load() {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// cut closes the listener and every open connection.
func (p *proxy) cut() {
	_ = p.ln.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}

func TestValkeyOutageFailsClosedAndRecovers(t *testing.T) {
	addr, pw := valkeyAddr(t)
	ctx := testCtx(t)
	p := startProxy(t, addr, "")
	l := New(newValkey(t, p.addr(), pw), discard)
	closed := uniqueRule(t, 100, time.Second, FailClosed)
	local := uniqueRule(t, 100, time.Second, FailLocal)
	if d, err := l.Allow(ctx, closed, "k"); err != nil || !d.Allowed {
		t.Fatalf("before the outage: %+v %v", d, err)
	}

	p.cut()
	start := time.Now()
	if _, err := l.Allow(ctx, closed, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("fail-closed rule during the outage: %v", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("refusal took %v; the limiter timeout is 250ms", took)
	}
	if d, err := l.Allow(ctx, local, "k"); err != nil || !d.Allowed {
		t.Fatalf("fail-local rule during the outage: %+v %v", d, err)
	}

	startProxy(t, addr, p.addr()) // Valkey is back on the same address
	deadline := time.Now().Add(10 * time.Second)
	for {
		d, err := l.Allow(ctx, closed, "k")
		if err == nil && d.Allowed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not recovered after the outage: %+v %v", d, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestValkeyUnresponsiveFailsClosedWithinTheTimeout(t *testing.T) {
	addr, pw := valkeyAddr(t)
	ctx := testCtx(t)
	p := startProxy(t, addr, "")
	l := New(newValkey(t, p.addr(), pw), discard)
	r := uniqueRule(t, 100, time.Second, FailClosed)
	if d, err := l.Allow(ctx, r, "k"); err != nil || !d.Allowed {
		t.Fatalf("before the stall: %+v %v", d, err)
	}
	p.stalled.Store(true)
	start := time.Now()
	if _, err := l.Allow(ctx, r, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unresponsive Valkey: %v", err)
	}
	if took := time.Since(start); took < 200*time.Millisecond || took > time.Second {
		t.Fatalf("refusal took %v; the limiter timeout is 250ms", took)
	}
}

func TestValkeyUnreachableAtStartupFailsClosedThenConnects(t *testing.T) {
	addr, pw := valkeyAddr(t)
	ctx := testCtx(t)
	// Reserve a free port, then release it so nothing listens there yet.
	hold, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	free := hold.Addr().String()
	_ = hold.Close()

	l := New(newValkey(t, free, pw), discard)
	r := uniqueRule(t, 10, time.Second, FailClosed)
	if _, err := l.Allow(ctx, r, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("with Valkey unreachable: %v", err)
	}
	startProxy(t, addr, free)
	deadline := time.Now().Add(10 * time.Second)
	for {
		d, err := l.Allow(ctx, r, "k")
		if err == nil && d.Allowed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("never connected: %+v %v", d, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestValkeyWrongPasswordFailsClosed(t *testing.T) {
	addr, pw := valkeyAddr(t)
	if pw == nil {
		t.Skip("CORE_API_TEST_VALKEY_PASSWORD not set: this Valkey has no AUTH")
	}
	l := New(newValkey(t, addr, func(context.Context) (string, error) { return "wrong", nil }), discard)
	if _, err := l.Allow(testCtx(t), uniqueRule(t, 10, time.Second, FailClosed), "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("wrong password: %v", err)
	}
}

// With memory exhausted, Valkey (noeviction) refuses writes; fail-closed
// rules refuse rather than resetting buckets.
func TestValkeyOutOfMemoryFailsClosed(t *testing.T) {
	addr, pw := valkeyAddr(t)
	ctx := testCtx(t)
	c := raw(t, addr)
	prev, err := c.Do(ctx, c.B().ConfigGet().Parameter("maxmemory").Build()).AsStrMap()
	if err != nil {
		t.Fatalf("CONFIG GET (needs a Valkey that allows CONFIG): %v", err)
	}
	policy, err := c.Do(ctx, c.B().ConfigGet().Parameter("maxmemory-policy").Build()).AsStrMap()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_ = c.Do(ctx, c.B().ConfigSet().ParameterValue().ParameterValue("maxmemory", prev["maxmemory"]).Build()).Error()
		_ = c.Do(ctx, c.B().ConfigSet().ParameterValue().ParameterValue("maxmemory-policy", policy["maxmemory-policy"]).Build()).Error()
	})
	l := New(newValkey(t, addr, pw), discard)
	r := uniqueRule(t, 10, time.Second, FailClosed)
	if err := c.Do(ctx, c.B().ConfigSet().ParameterValue().ParameterValue("maxmemory-policy", "noeviction").ParameterValue("maxmemory", "1").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Allow(ctx, r, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("out of memory: %v", err)
	}
	lo := uniqueLockout(t, 3, time.Minute)
	if err := l.Fail(ctx, lo, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("lockout failure not recorded under out of memory must be reported: %v", err)
	}
}

func TestValkeyBurstOfOne(t *testing.T) {
	addr, pw := valkeyAddr(t)
	ctx := testCtx(t)
	l := New(newValkey(t, addr, pw), discard)
	r := uniqueRule(t, 1, time.Hour, FailClosed)
	if d, err := l.Allow(ctx, r, "k"); err != nil || !d.Allowed || d.Remaining != 0 {
		t.Fatalf("the single token: %+v %v", d, err)
	}
	if d, err := l.Allow(ctx, r, "k"); err != nil || d.Allowed || d.RetryAfter < 59*time.Minute {
		t.Fatalf("second request: %+v %v", d, err)
	}
}

func TestValkeyLockoutIsSharedAcrossInstances(t *testing.T) {
	addr, pw := valkeyAddr(t)
	ctx := testCtx(t)
	l1 := New(newValkey(t, addr, pw), discard)
	l2 := New(newValkey(t, addr, pw), discard)
	lo := uniqueLockout(t, 100, time.Minute)

	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() {
			l := l1
			if i%2 == 1 {
				l = l2
			}
			if err := l.Fail(ctx, lo, "alice@example.com"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	c := raw(t, addr)
	n, err := c.Do(ctx, c.B().Get().Key(lockoutKey(lo.Name, "alice@example.com")).Build()).AsInt64()
	if err != nil || n != 100 {
		t.Fatalf("count %d %v; want every failure counted once", n, err)
	}
	for _, l := range []*Limiter{l1, l2} {
		if b, err := l.Blocked(ctx, lo, "alice@example.com"); err != nil || !b {
			t.Fatalf("blocked %v %v; want blocked on every instance", b, err)
		}
	}
	if b, err := l1.Blocked(ctx, lo, "bob@example.com"); err != nil || b {
		t.Fatalf("other key: %v %v", b, err)
	}
	if err := l2.Reset(ctx, lo, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if b, err := l1.Blocked(ctx, lo, "alice@example.com"); err != nil || b {
		t.Fatalf("reset on one instance must clear it for all: %v %v", b, err)
	}
}

func TestValkeyLockoutWindowIsFixedAndExpires(t *testing.T) {
	addr, pw := valkeyAddr(t)
	ctx := testCtx(t)
	l := New(newValkey(t, addr, pw), discard)
	lo := uniqueLockout(t, 2, time.Second)
	c := raw(t, addr)
	key := lockoutKey(lo.Name, "k")

	if err := l.Fail(ctx, lo, "k"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	if err := l.Fail(ctx, lo, "k"); err != nil {
		t.Fatal(err)
	}
	ttl, err := c.Do(ctx, c.B().Pttl().Key(key).Build()).AsInt64()
	if err != nil || ttl <= 0 || ttl > 650 {
		t.Fatalf("pttl %d %v; the window must start at the first failure", ttl, err)
	}
	if b, err := l.Blocked(ctx, lo, "k"); err != nil || !b {
		t.Fatalf("want blocked: %v %v", b, err)
	}
	time.Sleep(time.Duration(ttl)*time.Millisecond + 100*time.Millisecond)
	if b, err := l.Blocked(ctx, lo, "k"); err != nil || b {
		t.Fatalf("window over; want unblocked: %v %v", b, err)
	}
	keys, err := c.Do(ctx, c.B().Keys().Pattern("lo:"+lo.Name+":*").Build()).AsStrSlice()
	if err != nil || len(keys) != 0 {
		t.Fatalf("expired count left behind: %v %v", keys, err)
	}
}

func TestValkeyLockoutOutageFailsClosed(t *testing.T) {
	addr, pw := valkeyAddr(t)
	ctx := testCtx(t)
	p := startProxy(t, addr, "")
	l := New(newValkey(t, p.addr(), pw), discard)
	lo := uniqueLockout(t, 3, time.Minute)
	if b, err := l.Blocked(ctx, lo, "k"); err != nil || b {
		t.Fatalf("before the outage: %v %v", b, err)
	}
	p.cut()
	if _, err := l.Blocked(ctx, lo, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Blocked during the outage: %v", err)
	}
	if err := l.Fail(ctx, lo, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Fail during the outage: %v", err)
	}
	if err := l.Reset(ctx, lo, "k"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Reset during the outage: %v", err)
	}
}
