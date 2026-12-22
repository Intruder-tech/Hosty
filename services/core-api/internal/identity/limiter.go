package identity

import (
	"sync"
	"time"
)

// FailureLimiter counts failed attempts per key in a fixed window and blocks
// the key once max failures are reached. It is in-process only; unit 1.10
// replaces it with distributed limits. When the key table is full and no
// entry has expired, new keys are blocked (fail closed) rather than tracked
// without limit.
type FailureLimiter struct {
	mu      sync.Mutex
	entries map[string]*failureWindow
	max     int
	window  time.Duration
	maxKeys int
	now     func() time.Time
}

type failureWindow struct {
	count int
	start time.Time
}

// NewFailureLimiter returns a limiter allowing max failures per window.
func NewFailureLimiter(max int, window time.Duration, maxKeys int) *FailureLimiter {
	return &FailureLimiter{entries: map[string]*failureWindow{}, max: max, window: window, maxKeys: maxKeys, now: time.Now}
}

func (l *FailureLimiter) current(key string, now time.Time) *failureWindow {
	w := l.entries[key]
	if w != nil && now.Sub(w.start) >= l.window {
		delete(l.entries, key)
		return nil
	}
	return w
}

// Blocked reports whether key has exhausted its failures in the window.
func (l *FailureLimiter) Blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if w := l.current(key, now); w != nil {
		return w.count >= l.max
	}
	if len(l.entries) >= l.maxKeys {
		l.evictExpired(now)
		return len(l.entries) >= l.maxKeys
	}
	return false
}

// Fail records one failure for key.
func (l *FailureLimiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	w := l.current(key, now)
	if w == nil {
		if len(l.entries) >= l.maxKeys {
			l.evictExpired(now)
			if len(l.entries) >= l.maxKeys {
				return // Blocked() already fails closed for untracked keys
			}
		}
		w = &failureWindow{start: now}
		l.entries[key] = w
	}
	w.count++
}

// Reset clears key after a successful attempt.
func (l *FailureLimiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

func (l *FailureLimiter) evictExpired(now time.Time) {
	for k, w := range l.entries {
		if now.Sub(w.start) >= l.window {
			delete(l.entries, k)
		}
	}
}
