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

func (l *RevocationList) Revoke(jti string) { l.add(jti, l.now()) }

// RestoreRevoked re-adds a revocation read back from the ledger.
func (l *RevocationList) RestoreRevoked(jti string, revokedAt time.Time) { l.add(jti, revokedAt) }

// add keeps jti until its token must have expired, and forgets entries
// that are past that point.
func (l *RevocationList) add(jti string, revokedAt time.Time) {
	until := revokedAt.Add(MaxTokenTTLCeiling * time.Second)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for k, u := range l.revoked {
		if now.After(u) {
			delete(l.revoked, k)
		}
	}
	if !now.After(until) {
		l.revoked[jti] = until
	}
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
