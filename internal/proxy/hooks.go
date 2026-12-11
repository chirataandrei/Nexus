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

// BudgetEnforcer runs before the request is forwarded (finops.Enforcer).
type BudgetEnforcer interface {
	Authorize(ctx context.Context, meta *parser.RequestMeta) error
}

// BudgetReleaser is implemented by enforcers that reserve budget in
// Authorize. Release runs once the request is done, whatever the outcome.
type BudgetReleaser interface {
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

type NoopSpendRecorder struct{}

func (NoopSpendRecorder) RecordSpend(context.Context, *parser.RequestMeta, string, float64, []byte) {}
