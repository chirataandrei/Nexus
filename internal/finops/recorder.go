package finops

import (
	"context"
	"log/slog"

	"nexus-gateway/internal/parser"
	"nexus-gateway/internal/usage"
)

// Recorder is the proxy.SpendRecorder used by the gateway.
type Recorder struct {
	tracker *Tracker
}

func NewRecorder(tracker *Tracker) *Recorder {
	return &Recorder{tracker: tracker}
}

func (r *Recorder) RecordSpend(_ context.Context, meta *parser.RequestMeta, upstreamName string, pricePerThousandTokensUSD float64, responseBody []byte) {
	agentID := meta.VerifiedAgentID
	if agentID == "" {
		return
	}
	tokens, ok := usage.Tokens(responseBody)
	if !ok || tokens <= 0 {
		return
	}
	costUSD := float64(tokens) / 1000 * pricePerThousandTokensUSD

	r.tracker.RecordSpend(agentID, meta.VerifiedTaskID, tokens, costUSD)
	slog.Info("nexus.finops.spend_recorded",
		"event", "spend_recorded",
		"agent_id", agentID,
		"task_id", meta.VerifiedTaskID,
		"upstream", upstreamName,
		"tokens", tokens,
		"cost_usd", costUSD,
	)
}
