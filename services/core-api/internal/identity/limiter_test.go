package identity

import (
	"testing"
	"time"
)

func TestFailureLimiter(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := NewFailureLimiter(3, time.Minute, 100)
	l.now = func() time.Time { return now }

	for i := range 3 {
		if l.Blocked("k") {
			t.Fatalf("blocked after %d failures", i)
		}
		l.Fail("k")
	}
	if !l.Blocked("k") {
		t.Fatal("want blocked after 3 failures")
	}
	if l.Blocked("other") {
		t.Fatal("keys must be independent")
	}

	now = now.Add(time.Minute)
	if l.Blocked("k") {
		t.Fatal("window expired; want unblocked")
	}

	l.Fail("k")
	l.Fail("k")
	l.Reset("k")
	l.Fail("k")
	l.Fail("k")
	if l.Blocked("k") {
		t.Fatal("reset must clear the count")
	}
}

func TestFailureLimiterFailsClosedWhenFull(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := NewFailureLimiter(5, time.Minute, 2)
	l.now = func() time.Time { return now }
	l.Fail("a")
	l.Fail("b")
	if !l.Blocked("c") {
		t.Fatal("table full: new keys must be blocked")
	}
	now = now.Add(time.Minute)
	if l.Blocked("c") {
		t.Fatal("expired entries must be evicted to make room")
	}
}
