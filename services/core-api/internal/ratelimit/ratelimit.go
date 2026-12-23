// Package ratelimit implements token-bucket rate limits shared by every
// core-api instance through Valkey, with a failure policy per rule: fail
// closed (auth, provisioning, spend) or degrade to an in-process bucket
// (low-risk reads) when Valkey is unavailable. It also keeps failure
// lockouts (failed sign-ins, failed codes), shared the same way and always
// failing closed.
package ratelimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"time"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
)

// ErrUnavailable is returned for a fail-closed rule when the shared limiter
// cannot be reached.
var ErrUnavailable = errors.New("ratelimit: limiter unavailable")

// Policy says what a rule does when the shared limiter is unavailable.
type Policy int

const (
	// FailClosed refuses the request (auth, provisioning, spend).
	FailClosed Policy = iota
	// FailLocal falls back to an in-process bucket on this instance
	// (low-risk reads); the effective limit is then per instance.
	FailLocal
)

// Rule is a token bucket: Burst tokens at most, one more every Every.
type Rule struct {
	Name          string // lowercase letters, digits and hyphens; part of the key
	Burst         int
	Every         time.Duration
	OnUnavailable Policy
}

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

func (r Rule) validate() error {
	switch {
	case !namePattern.MatchString(r.Name):
		return fmt.Errorf("ratelimit: invalid rule name %q", r.Name)
	case r.Burst < 1 || r.Burst > 1_000_000:
		return fmt.Errorf("ratelimit: rule %s: burst must be 1..1000000", r.Name)
	case r.Every < time.Millisecond || r.Every > 24*time.Hour:
		return fmt.Errorf("ratelimit: rule %s: interval must be 1ms..24h", r.Name)
	case r.OnUnavailable != FailClosed && r.OnUnavailable != FailLocal:
		return fmt.Errorf("ratelimit: rule %s: unknown policy", r.Name)
	}
	return nil
}

// Decision is the outcome of one request against a rule.
type Decision struct {
	Allowed    bool
	Remaining  int           // whole tokens left
	RetryAfter time.Duration // when refused: until a token is available
}

// backend is the shared store: token buckets and failure counters.
type backend interface {
	// take takes cost tokens from the bucket at key.
	take(ctx context.Context, key string, r Rule, cost int) (Decision, error)
	// failures returns the failure count at key, adding one first when add
	// (a new count expires after window).
	failures(ctx context.Context, key string, window time.Duration, add bool) (int, error)
	// clear deletes the failure count at key.
	clear(ctx context.Context, key string) error
}

// Limiter applies rules. With no shared backend (local and ci only) every
// rule uses the in-process bucket.
type Limiter struct {
	shared   backend
	local    *Local
	lockouts *localLockouts // used only without a shared backend
	timeout  time.Duration
	logger   *slog.Logger
}

// New returns a Limiter over the shared backend, or in-process only when
// shared is nil.
func New(shared *Valkey, logger *slog.Logger) *Limiter {
	l := &Limiter{local: NewLocal(100_000), lockouts: newLocalLockouts(100_000), timeout: 250 * time.Millisecond, logger: logger}
	if shared != nil {
		l.shared = shared
	}
	return l
}

// WithCallTimeout sets how long one call to the shared backend may take
// before it counts as unavailable (default 250 ms). Tests against a real
// store on a loaded machine raise it; servers keep the default.
func (l *Limiter) WithCallTimeout(d time.Duration) *Limiter {
	l.timeout = d
	return l
}

// Allow takes one token for key under rule. It returns ErrUnavailable for a
// fail-closed rule when the shared limiter cannot answer in time.
func (l *Limiter) Allow(ctx context.Context, r Rule, key string) (Decision, error) {
	if err := r.validate(); err != nil {
		return Decision{}, err
	}
	k := bucketKey(r.Name, key)
	if l.shared == nil {
		return l.local.take(ctx, k, r, 1)
	}
	sctx, cancel := context.WithTimeout(ctx, l.timeout)
	d, err := l.shared.take(sctx, k, r, 1)
	cancel()
	if err == nil {
		return d, nil
	}
	if ctx.Err() != nil {
		return Decision{}, ctx.Err()
	}
	l.logger.WarnContext(ctx, "rate limiter unavailable", "rule", r.Name, "policy", policyName(r.OnUnavailable), "error", err.Error())
	if r.OnUnavailable == FailLocal {
		return l.local.take(ctx, k, r, 1)
	}
	return Decision{}, ErrUnavailable
}

func policyName(p Policy) string {
	if p == FailLocal {
		return "fail-local"
	}
	return "fail-closed"
}

// bucketKey hashes the caller's key, so no address, email or id is stored
// in Valkey and keys have a fixed length.
func bucketKey(rule, key string) string {
	sum := sha256.Sum256([]byte(key))
	return "rl:" + rule + ":" + hex.EncodeToString(sum[:16])
}

// Middleware limits requests by key(r). Refused requests get 429 with
// Retry-After; a fail-closed rule with the limiter unavailable gets 503.
// An invalid rule is a programming error and panics at mount time.
func (l *Limiter) Middleware(r Rule, key func(*http.Request) string) func(http.Handler) http.Handler {
	if err := r.validate(); err != nil {
		panic(err)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			d, err := l.Allow(req.Context(), r, key(req))
			switch {
			case err != nil:
				// Limiter unavailable for a fail-closed rule, or the client
				// went away: never serve without a decision.
				w.Header().Set("Retry-After", "1")
				httpserver.WriteProblem(w, req, http.StatusServiceUnavailable, "temporarily unavailable")
			case !d.Allowed:
				w.Header().Set("Retry-After", strconv.Itoa(retrySeconds(d.RetryAfter)))
				l.logger.InfoContext(req.Context(), "rate limited", "rule", r.Name)
				httpserver.WriteProblem(w, req, http.StatusTooManyRequests, "too many requests")
			default:
				next.ServeHTTP(w, req)
			}
		})
	}
}

func retrySeconds(d time.Duration) int {
	return max(int(math.Ceil(d.Seconds())), 1)
}

// ClientNetwork keys a request by its client: the IPv4 address, or the /64
// of an IPv6 address (one subscriber usually holds a whole /64). Forwarded
// headers are not trusted until a trusted-proxy configuration exists.
func ClientNetwork(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return "unknown"
	}
	a := ap.Addr().Unmap()
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}
