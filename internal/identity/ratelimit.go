package identity

import (
	"sync"
	"time"
)

// FailureLimiter blocks a key (client IP, agent+IP) after max failures
// within a sliding window. Successful logins are never counted.
type FailureLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	maxKeys int
	fails   map[string][]time.Time
	now     func() time.Time
}

// max <= 0 disables the limiter.
func NewFailureLimiter(max int, window time.Duration) *FailureLimiter {
	return &FailureLimiter{max: max, window: window, maxKeys: 10000, fails: make(map[string][]time.Time), now: time.Now}
}

func (l *FailureLimiter) recentLocked(key string, now time.Time) []time.Time {
	ts := l.fails[key]
	cut := 0
	for cut < len(ts) && now.Sub(ts[cut]) >= l.window {
		cut++
	}
	ts = ts[cut:]
	if len(ts) == 0 {
		delete(l.fails, key)
		return nil
	}
	l.fails[key] = ts
	return ts
}

// Blocked also returns how long until the key is unblocked.
func (l *FailureLimiter) Blocked(key string) (bool, time.Duration) {
	if l == nil || l.max <= 0 {
		return false, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	ts := l.recentLocked(key, now)
	if len(ts) < l.max {
		return false, 0
	}
	return true, l.window - now.Sub(ts[len(ts)-l.max])
}

func (l *FailureLimiter) Fail(key string) {
	if l == nil || l.max <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if _, ok := l.fails[key]; !ok && len(l.fails) >= l.maxKeys {
		// Bound memory: drop expired keys, then arbitrary ones.
		for k := range l.fails {
			l.recentLocked(k, now)
		}
		for k := range l.fails {
			if len(l.fails) < l.maxKeys {
				break
			}
			delete(l.fails, k)
		}
	}
	l.fails[key] = append(l.fails[key], now)
}

func (l *FailureLimiter) Reset(key string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	delete(l.fails, key)
	l.mu.Unlock()
}
