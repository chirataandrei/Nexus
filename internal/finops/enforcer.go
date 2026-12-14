package finops

import (
	"context"

	"nexus-gateway/internal/parser"
)

// Enforcer is the proxy.BudgetEnforcer used by the gateway.
type Enforcer struct {
	policies *PolicyRegistry
	tracker  *Tracker
}

func NewEnforcer(policies *PolicyRegistry, tracker *Tracker) *Enforcer {
	return &Enforcer{policies: policies, tracker: tracker}
}

// Authorize uses the verified agent ID, never the client header. Requests
// without a verified identity are not limited.
func (e *Enforcer) Authorize(_ context.Context, meta *parser.RequestMeta) error {
	agentID := meta.VerifiedAgentID
	if agentID == "" {
		return nil
	}
	reserved, err := e.tracker.Authorize(agentID, meta.VerifiedTaskID, e.policies.For(agentID))
	if err != nil {
		return err
	}
	meta.BudgetReservedUSD = reserved
	return nil
}

// Release gives back what Authorize reserved. Safe to call twice.
func (e *Enforcer) Release(meta *parser.RequestMeta) {
	if meta.BudgetReservedUSD > 0 {
		e.tracker.Release(meta.VerifiedAgentID, meta.BudgetReservedUSD)
		meta.BudgetReservedUSD = 0
	}
}
