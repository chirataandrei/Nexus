package identity_test

import (
	"testing"
	"time"

	"nexus-gateway/internal/identity"
)

func TestFailureLimiter_BlocksAfterMaxAndRecovers(t *testing.T) {
	const window = time.Second
	l := identity.NewFailureLimiter(3, window)

	l.Fail("k")
	l.Fail("k")
	if b, _ := l.Blocked("k"); b {
		t.Fatal("must not block below the threshold")
	}
	l.Fail("k")
	b, wait := l.Blocked("k")
	if !b || wait <= 0 || wait > window {
		t.Fatalf("must block at threshold, got blocked=%v wait=%v", b, wait)
	}
	if b, _ := l.Blocked("other"); b {
		t.Error("other keys must be unaffected")
	}

	time.Sleep(wait + 10*time.Millisecond)
	if b, _ := l.Blocked("k"); b {
		t.Error("must recover after the window")
	}
}

func TestFailureLimiter_ResetForgetsTheKey(t *testing.T) {
	l := identity.NewFailureLimiter(1, time.Minute)
	l.Fail("k")
	l.Reset("k")
	if b, _ := l.Blocked("k"); b {
		t.Error("a reset key must not be blocked")
	}
}
