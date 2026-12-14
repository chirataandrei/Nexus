package audit

import (
	"log/slog"

	"nexus-gateway/internal/parser"
)

// Stdout logs through slog.Default, which main sets to JSON on
// stdout.
type Stdout struct {
	logger *slog.Logger
}

func NewStdout() *Stdout {
	return &Stdout{logger: slog.Default()}
}

func (l *Stdout) RecordRequest(meta *parser.RequestMeta, upstream string) error {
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

func (l *Stdout) RecordResponse(meta *parser.RequestMeta, upstream string, statusCode int, durationMS int64) {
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

func (l *Stdout) RecordRejection(meta *parser.RequestMeta, reason string) {
	l.logger.Warn("nexus.rejected",
		"event", "request_rejected",
		"path", meta.Path,
		"agent_id", meta.AgentID,
		"required_scope", meta.RequiredScope,
		"reason", reason,
	)
}
