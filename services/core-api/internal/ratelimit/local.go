package ratelimit

import (
	"context"
	"math"
	"sync"
	"time"
)

// Local is an in-process token bucket store, bounded to maxKeys buckets
// (an arbitrary one is dropped when full). It is the backend in local
// and ci without Valkey, and the fallback for FailLocal rules.
type Local struct {
	mu      sync.Mutex
	buckets map[string]*localBucket
	maxKeys int
	now     func() time.Time
}

type localBucket struct {
	tokens float64
	at     time.Time
}

// NewLocal returns an empty Local store holding at most maxKeys buckets.
func NewLocal(maxKeys int) *Local {
	return &Local{buckets: map[string]*localBucket{}, maxKeys: maxKeys, now: time.Now}
}

func (l *Local) take(_ context.Context, key string, r Rule, cost int) (Decision, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		l.makeRoom()
		b = &localBucket{tokens: float64(r.Burst), at: now}
		l.buckets[key] = b
	}
	if now.After(b.at) {
		b.tokens = math.Min(float64(r.Burst), b.tokens+float64(now.Sub(b.at))/float64(r.Every))
		b.at = now
	}
	if b.tokens >= float64(cost) {
		b.tokens -= float64(cost)
		return Decision{Allowed: true, Remaining: int(b.tokens)}, nil
	}
	missing := float64(cost) - b.tokens
	return Decision{Remaining: int(b.tokens), RetryAfter: time.Duration(math.Ceil(missing * float64(r.Every)))}, nil
}

// makeRoom keeps the store below maxKeys by dropping an arbitrary bucket
// (map iteration order), in constant time so a flood of distinct keys
// cannot make each request scan the store. A dropped bucket restarts full;
// the bound only matters under such a flood, where the shared limiter is
// the real defense.
func (l *Local) makeRoom() {
	for k := range l.buckets {
		if len(l.buckets) < l.maxKeys {
			return
		}
		delete(l.buckets, k)
	}
}
