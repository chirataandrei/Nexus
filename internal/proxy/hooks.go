package proxy

import (
	"context"
	"net/http"

	"nexus-gateway/internal/parser"
)

// Validator checks the caller's identity (identity.SPIFFEValidator).
type Validator interface {
	Validate(ctx context.Context, meta *parser.RequestMeta, r *http.Request) error
}

// BudgetEnforcer (finops.Enforcer) may reserve budget in Authorize;
// Release runs once the request is done, whatever the outcome.
type BudgetEnforcer interface {
	Authorize(ctx context.Context, meta *parser.RequestMeta) error
	Release(meta *parser.RequestMeta)
}

// SpendRecorder gets the upstream's response body to read token usage
// from (finops.Recorder).
type SpendRecorder interface {
	RecordSpend(ctx context.Context, meta *parser.RequestMeta, upstreamName string, pricePerThousandTokensUSD float64, responseBody []byte)
}

type NoopValidator struct{}

func (NoopValidator) Validate(context.Context, *parser.RequestMeta, *http.Request) error { return nil }

type NoopBudgetEnforcer struct{}

func (NoopBudgetEnforcer) Authorize(context.Context, *parser.RequestMeta) error { return nil }
func (NoopBudgetEnforcer) Release(*parser.RequestMeta)                          {}

type NoopSpendRecorder struct{}

func (NoopSpendRecorder) RecordSpend(context.Context, *parser.RequestMeta, string, float64, []byte) {}
