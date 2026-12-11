package finops

import (
	"context"
	"log/slog"

	"nexus-gateway/internal/parser"
)

// Enforcer is the proxy.BudgetEnforcer used by the gateway.
type Enforcer struct {
	policies *PolicyRegistry
	ledger   *Ledger
}

func NewEnforcer(policies *PolicyRegistry, ledger *Ledger) *Enforcer {
	return &Enforcer{policies: policies, ledger: ledger}
}

// Authorize uses the verified agent ID, never the client header. Requests
// without a verified identity are not limited.
func (e *Enforcer) Authorize(_ context.Context, meta *parser.RequestMeta) error {
	agentID := meta.VerifiedAgentID
	if agentID == "" {
		return nil
	}
	reserved, err := e.ledger.Authorize(agentID, meta.VerifiedTaskID, e.policies.For(agentID))
	if err != nil {
		return err
	}
	meta.BudgetReservedUSD = reserved
	return nil
}

// Release gives back what Authorize reserved. Safe to call twice.
func (e *Enforcer) Release(meta *parser.RequestMeta) {
	if meta.BudgetReservedUSD > 0 {
		e.ledger.Release(meta.VerifiedAgentID, meta.BudgetReservedUSD)
		meta.BudgetReservedUSD = 0
	}
}

// Recorder is the proxy.SpendRecorder used by the gateway.
type Recorder struct {
	ledger *Ledger
}

func NewRecorder(ledger *Ledger) *Recorder {
	return &Recorder{ledger: ledger}
}

func (r *Recorder) RecordSpend(_ context.Context, meta *parser.RequestMeta, upstreamName string, pricePerThousandTokensUSD float64, responseBody []byte) {
	agentID := meta.VerifiedAgentID
	if agentID == "" {
		return
	}
	tokens, ok := ExtractTokens(responseBody)
	if !ok || tokens <= 0 {
		return
	}
	costUSD := float64(tokens) / 1000 * pricePerThousandTokensUSD

	r.ledger.RecordSpend(agentID, meta.VerifiedTaskID, tokens, costUSD)
	slog.Info("nexus.finops.spend_recorded",
		"event", "spend_recorded",
		"agent_id", agentID,
		"task_id", meta.VerifiedTaskID,
		"upstream", upstreamName,
		"tokens", tokens,
		"cost_usd", costUSD,
	)
}
