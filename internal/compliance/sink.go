package compliance

import (
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"unicode/utf8"

	"nexus-gateway/internal/parser"
)

// CostLookup returns an agent's spend for today. It's a func so this
// package doesn't depend on finops.
type CostLookup func(agentID, taskID string) (spentUSDToday float64, ok bool)

// Sink is a logging.AuditSink that writes to the chain.
type Sink struct {
	chain           *Chain
	costLookup      CostLookup
	maxExcerptBytes int
	failClosed      bool
}

// SetFailClosed makes RecordRequestStrict return write errors, so the
// proxy answers 503 instead of forwarding an unaudited request.
func (s *Sink) SetFailClosed(v bool) { s.failClosed = v }

// NewSink builds a Sink. costLookup may be nil.
func NewSink(chain *Chain, costLookup CostLookup, maxExcerptBytes int) *Sink {
	if maxExcerptBytes <= 0 {
		maxExcerptBytes = 4096
	}
	return &Sink{chain: chain, costLookup: costLookup, maxExcerptBytes: maxExcerptBytes}
}

func (s *Sink) RecordRequest(meta *parser.RequestMeta, upstream string) {
	_ = s.RecordRequestStrict(meta, upstream)
}

// RecordRequestStrict only returns an error when the sink is fail-closed.
func (s *Sink) RecordRequestStrict(meta *parser.RequestMeta, upstream string) error {
	rec := s.baseRecord("request_received", meta, upstream)
	if err := s.append(rec); err != nil && s.failClosed {
		return err
	}
	return nil
}

func (s *Sink) RecordResponse(meta *parser.RequestMeta, upstream string, statusCode int, durationMS int64) {
	rec := s.baseRecord("response_returned", meta, upstream)
	rec.Decision = decisionForStatus(statusCode)
	rec.StatusCode = statusCode
	rec.DurationMS = durationMS
	if s.costLookup != nil {
		if spent, ok := s.costLookup(meta.VerifiedAgentID, meta.VerifiedTaskID); ok {
			rec.CumulativeSpendUSDToday = spent
		}
	}
	_ = s.append(rec)
}

func (s *Sink) RecordRejection(meta *parser.RequestMeta, reason string) {
	rec := s.baseRecord("request_rejected", meta, meta.UpstreamName)
	rec.Decision = "rejected"
	rec.Reason = reason
	_ = s.append(rec)
}

func (s *Sink) baseRecord(event string, meta *parser.RequestMeta, upstream string) Record {
	tool := meta.JSONRPCMethod
	if meta.MCPTool != "" {
		tool = meta.MCPTool
	}

	rec := Record{
		Event:           event,
		ClaimedAgentID:  meta.AgentID,
		VerifiedAgentID: meta.VerifiedAgentID,
		TaskID:          meta.VerifiedTaskID,
		SPIFFEID:        meta.SPIFFEID,
		JTI:             meta.VerifiedJTI,
		UpstreamName:    upstream,
		Tool:            tool,
		HTTPMethod:      meta.Method,
		Path:            meta.Path,
	}

	if len(meta.RequestBody) > 0 {
		sum := sha256.Sum256(meta.RequestBody)
		rec.PromptSHA256 = hex.EncodeToString(sum[:])
		rec.PromptBytesTotal = len(meta.RequestBody)

		excerpt := meta.RequestBody
		truncated := false
		if len(excerpt) > s.maxExcerptBytes {
			excerpt = excerpt[:s.maxExcerptBytes]
			truncated = true
			// Don't let the cut split a multi-byte character.
			for i := 0; i < utf8.UTFMax && len(excerpt) > 0 && !utf8.Valid(excerpt); i++ {
				excerpt = excerpt[:len(excerpt)-1]
			}
		}
		if utf8.Valid(excerpt) {
			rec.PromptExcerpt = string(excerpt)
		} else {
			rec.PromptExcerpt = "[binary content, see prompt_sha256]"
		}
		rec.PromptTruncated = truncated
	}

	return rec
}

func (s *Sink) append(rec Record) error {
	if _, err := s.chain.Append(rec); err != nil {
		slog.Error("nexus.compliance.chain_write_failed",
			"event", "chain_write_failed",
			"chain_event", rec.Event,
			"error", err.Error(),
		)
		return err
	}
	return nil
}

func decisionForStatus(statusCode int) string {
	if statusCode >= 200 && statusCode < 400 {
		return "allowed"
	}
	return "rejected"
}
