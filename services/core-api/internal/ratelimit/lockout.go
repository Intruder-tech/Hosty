package ratelimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// Lockout counts failed attempts per key in a fixed window and blocks the
// key once Max failures are reached. With Valkey the count is shared by every
// instance, so the limit holds however many instances serve requests. A
// lockout never falls back to a per-instance count: when Valkey cannot
// answer, Blocked fails closed.
type Lockout struct {
	Name   string // lowercase letters, digits and hyphens; part of the key
	Max    int    // failures allowed per window
	Window time.Duration
}

func (lo Lockout) validate() error {
	switch {
	case !namePattern.MatchString(lo.Name):
		return fmt.Errorf("ratelimit: invalid lockout name %q", lo.Name)
	case lo.Max < 1 || lo.Max > 1_000_000:
		return fmt.Errorf("ratelimit: lockout %s: max must be 1..1000000", lo.Name)
	case lo.Window < time.Millisecond || lo.Window > 24*time.Hour:
		return fmt.Errorf("ratelimit: lockout %s: window must be 1ms..24h", lo.Name)
	}
	return nil
}

// lockoutKey hashes the caller's key like bucketKey, under its own prefix.
func lockoutKey(name, key string) string {
	sum := sha256.Sum256([]byte(key))
	return "lo:" + name + ":" + hex.EncodeToString(sum[:16])
}

// Blocked reports whether key has used up its failures in the current
// window. It returns ErrUnavailable when the shared store cannot answer.
func (l *Limiter) Blocked(ctx context.Context, lo Lockout, key string) (bool, error) {
	n, err := l.failures(ctx, lo, key, false)
	if err != nil {
		return false, err
	}
	return n >= lo.Max, nil
}

// Fail records one failure for key. It returns ErrUnavailable when the
// shared store cannot record it.
func (l *Limiter) Fail(ctx context.Context, lo Lockout, key string) error {
	_, err := l.failures(ctx, lo, key, true)
	return err
}

// Reset clears key's failures after a successful attempt.
func (l *Limiter) Reset(ctx context.Context, lo Lockout, key string) error {
	if err := lo.validate(); err != nil {
		return err
	}
	k := lockoutKey(lo.Name, key)
	if l.shared == nil {
		l.lockouts.clear(k)
		return nil
	}
	sctx, cancel := context.WithTimeout(ctx, l.timeout)
	err := l.shared.clear(sctx, k)
	cancel()
	return l.unavailable(ctx, lo, err)
}

func (l *Limiter) failures(ctx context.Context, lo Lockout, key string, add bool) (int, error) {
	if err := lo.validate(); err != nil {
		return 0, err
	}
	k := lockoutKey(lo.Name, key)
	if l.shared == nil {
		return l.lockouts.count(k, lo, add), nil
	}
	sctx, cancel := context.WithTimeout(ctx, l.timeout)
	n, err := l.shared.failures(sctx, k, lo.Window, add)
	cancel()
	if err != nil {
		return 0, l.unavailable(ctx, lo, err)
	}
	return n, nil
}

// unavailable maps a shared-store error: the caller's own cancellation is
// returned as is, anything else is logged and becomes ErrUnavailable.
func (l *Limiter) unavailable(ctx context.Context, lo Lockout, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	l.logger.WarnContext(ctx, "lockout store unavailable", "lockout", lo.Name, "error", err.Error())
	return ErrUnavailable
}

// localLockouts holds fixed-window failure counts in process (local and ci
// without Valkey). When maxKeys counts are held and none has expired, new
// keys count as blocked: failing closed, because dropping a count would
// let a flood of keys reset a victim's lockout.
type localLockouts struct {
	mu      sync.Mutex
	entries map[string]*failureWindow
	maxKeys int
	now     func() time.Time
}

type failureWindow struct {
	count int
	end   time.Time
}

func newLocalLockouts(maxKeys int) *localLockouts {
	return &localLockouts{entries: map[string]*failureWindow{}, maxKeys: maxKeys, now: time.Now}
}

// count returns key's failures in its window, adding one first when add.
func (l *localLockouts) count(key string, lo Lockout, add bool) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	w := l.entries[key]
	if w != nil && !now.Before(w.end) {
		delete(l.entries, key)
		w = nil
	}
	if w == nil {
		if len(l.entries) >= l.maxKeys {
			for k, e := range l.entries {
				if !now.Before(e.end) {
					delete(l.entries, k)
				}
			}
			if len(l.entries) >= l.maxKeys {
				return lo.Max
			}
		}
		if !add {
			return 0
		}
		w = &failureWindow{end: now.Add(lo.Window)}
		l.entries[key] = w
	}
	if add {
		w.count++
	}
	return w.count
}

func (l *localLockouts) clear(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}
