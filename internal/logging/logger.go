// Package logging defines the audit sink interface and a JSON stdout
// implementation.
package logging

import (
	"log/slog"

	"nexus-gateway/internal/parser"
)

type AuditSink interface {
	// RecordRequest runs before the request is forwarded. An error stops
	// it from being forwarded (fail-closed auditing).
	RecordRequest(meta *parser.RequestMeta, upstream string) error
	RecordResponse(meta *parser.RequestMeta, upstream string, statusCode int, durationMS int64)
	RecordRejection(meta *parser.RequestMeta, reason string)
}

// StdoutLogger logs through slog.Default, which main sets to JSON on
// stdout.
type StdoutLogger struct {
	logger *slog.Logger
}

func NewStdoutLogger() *StdoutLogger {
	return &StdoutLogger{logger: slog.Default()}
}

func (l *StdoutLogger) RecordRequest(meta *parser.RequestMeta, upstream string) error {
	l.logger.Info("nexus.request",
		"event", "request_received",
		"upstream", upstream,
		"protocol", string(meta.Protocol),
		"http_method", meta.Method,
		"path", meta.Path,
		"jsonrpc_method", meta.JSONRPCMethod,
		"mcp_tool", meta.MCPTool,
		"agent_id", meta.AgentID,
		"remote_addr", meta.RemoteAddr,
		"content_length", meta.ContentLength,
		"required_scope", meta.RequiredScope,
		"spiffe_id", meta.SPIFFEID,
		"verified_agent_id", meta.VerifiedAgentID,
		"verified_task_id", meta.VerifiedTaskID,
		"verified_scopes", meta.VerifiedScopes,
	)
	return nil
}

func (l *StdoutLogger) RecordResponse(meta *parser.RequestMeta, upstream string, statusCode int, durationMS int64) {
	l.logger.Info("nexus.response",
		"event", "response_returned",
		"upstream", upstream,
		"path", meta.Path,
		"agent_id", meta.AgentID,
		"verified_agent_id", meta.VerifiedAgentID,
		"status_code", statusCode,
		"duration_ms", durationMS,
	)
}

func (l *StdoutLogger) RecordRejection(meta *parser.RequestMeta, reason string) {
	l.logger.Warn("nexus.rejected",
		"event", "request_rejected",
		"path", meta.Path,
		"agent_id", meta.AgentID,
		"required_scope", meta.RequiredScope,
		"reason", reason,
	)
}

type multiSink struct {
	sinks []AuditSink
}

// Fanout sends every event to each non-nil sink, in order.
func Fanout(sinks ...AuditSink) AuditSink {
	nonNil := make([]AuditSink, 0, len(sinks))
	for _, s := range sinks {
		if s != nil {
			nonNil = append(nonNil, s)
		}
	}
	return &multiSink{sinks: nonNil}
}

// RecordRequest calls every sink even after one fails, so the others
// still see the attempt, and returns the first error.
func (m *multiSink) RecordRequest(meta *parser.RequestMeta, upstream string) error {
	var first error
	for _, s := range m.sinks {
		if err := s.RecordRequest(meta, upstream); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (m *multiSink) RecordResponse(meta *parser.RequestMeta, upstream string, statusCode int, durationMS int64) {
	for _, s := range m.sinks {
		s.RecordResponse(meta, upstream, statusCode, durationMS)
	}
}

func (m *multiSink) RecordRejection(meta *parser.RequestMeta, reason string) {
	for _, s := range m.sinks {
		s.RecordRejection(meta, reason)
	}
}
