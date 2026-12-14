// Package control is the operators' kill switch: suspend and resume an
// agent, revoke a single token. Every action is written to the compliance
// ledger and replayed from it at startup.
package control

import (
	"sync"
	"time"
)

type SuspensionRecord struct {
	AgentID     string    `json:"agent_id"`
	Reason      string    `json:"reason"`
	Operator    string    `json:"operator,omitempty"`
	SuspendedAt time.Time `json:"suspended_at"`
}

// SuspensionRegistry is the kill switch (EU AI Act, Article 14). The
// validator checks it on every request and the token endpoint on every
// issuance, so a suspension applies to tokens already handed out.
// It satisfies identity.SuspensionChecker.
type SuspensionRegistry struct {
	mu        sync.RWMutex
	suspended map[string]SuspensionRecord
}

func NewSuspensionRegistry() *SuspensionRegistry {
	return &SuspensionRegistry{suspended: make(map[string]SuspensionRecord)}
}

func (r *SuspensionRegistry) Suspend(agentID, reason, operator string) SuspensionRecord {
	rec := SuspensionRecord{
		AgentID:     agentID,
		Reason:      reason,
		Operator:    operator,
		SuspendedAt: time.Now().UTC(),
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.suspended[agentID] = rec
	return rec
}

// restore re-adds a suspension from the ledger with its original time.
func (r *SuspensionRegistry) restore(rec SuspensionRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.suspended[rec.AgentID] = rec
}

// Resume reports whether the agent was suspended.
func (r *SuspensionRegistry) Resume(agentID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.suspended[agentID]; !ok {
		return false
	}
	delete(r.suspended, agentID)
	return true
}

func (r *SuspensionRegistry) IsSuspended(agentID string) (bool, string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.suspended[agentID]
	if !ok {
		return false, ""
	}
	return true, rec.Reason
}

func (r *SuspensionRegistry) List() []SuspensionRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]SuspensionRecord, 0, len(r.suspended))
	for _, rec := range r.suspended {
		out = append(out, rec)
	}
	return out
}
