package identity

import (
	"sync"
	"time"
)

// RevocationList holds revoked token IDs for MaxTokenTTLCeiling, after
// which the token has expired anyway. It is rebuilt from the ledger at
// startup.
type RevocationList struct {
	mu      sync.RWMutex
	revoked map[string]time.Time // jti -> forget-after
	now     func() time.Time
}

func NewRevocationList() *RevocationList {
	return &RevocationList{revoked: make(map[string]time.Time), now: time.Now}
}

func (l *RevocationList) Revoke(jti string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for k, until := range l.revoked {
		if now.After(until) {
			delete(l.revoked, k)
		}
	}
	l.revoked[jti] = now.Add(time.Duration(MaxTokenTTLCeiling) * time.Second)
}

// RestoreRevoked skips revocations old enough that the token has expired.
func (l *RevocationList) RestoreRevoked(jti string, revokedAt time.Time) {
	until := revokedAt.Add(time.Duration(MaxTokenTTLCeiling) * time.Second)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.now().After(until) {
		return
	}
	l.revoked[jti] = until
}

func (l *RevocationList) IsRevoked(jti string) bool {
	if jti == "" {
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	until, ok := l.revoked[jti]
	return ok && !l.now().After(until)
}
