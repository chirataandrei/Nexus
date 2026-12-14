package identity

import (
	"net"
	"net/http"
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

// NewFailureLimiter with max <= 0 never blocks.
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

// TokenLimits keys failures by client IP (RemoteAddr; X-Forwarded-For is
// not trusted) and by agent+IP, so nobody can lock an agent out from
// another address.
type TokenLimits struct {
	PerIP    *FailureLimiter
	PerAgent *FailureLimiter
}

// NewTokenLimits allows perIP failures per client IP and perAgent per
// agent+IP within window. Zero values mean 20, 5 and one minute.
func NewTokenLimits(perIP, perAgent int, window time.Duration) TokenLimits {
	if perIP <= 0 {
		perIP = 20
	}
	if perAgent <= 0 {
		perAgent = 5
	}
	if window <= 0 {
		window = time.Minute
	}
	return TokenLimits{
		PerIP:    NewFailureLimiter(perIP, window),
		PerAgent: NewFailureLimiter(perAgent, window),
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
