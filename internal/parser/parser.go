// Package parser extracts request metadata (protocol, JSON-RPC method,
// MCP tool, safe headers) used for routing, auth, budgets and auditing.
package parser

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"nexus-gateway/internal/mcp"
)

type Protocol string

const (
	ProtocolREST    Protocol = "REST"
	ProtocolJSONRPC Protocol = "JSON-RPC"
	ProtocolMCP     Protocol = "MCP" // JSON-RPC using MCP method names
)

type RequestMeta struct {
	Timestamp     time.Time         `json:"timestamp"`
	Method        string            `json:"http_method"`
	Path          string            `json:"path"`
	RemoteAddr    string            `json:"remote_addr"`
	Protocol      Protocol          `json:"protocol"`
	JSONRPCMethod string            `json:"jsonrpc_method,omitempty"`
	JSONRPCID     string            `json:"jsonrpc_id,omitempty"`
	ContentLength int64             `json:"content_length"`
	Headers       map[string]string `json:"headers"`
	// AgentID is the X-Nexus-Agent-Id header. It is not authenticated and
	// is only kept for debugging; use VerifiedAgentID for decisions.
	AgentID string `json:"agent_id,omitempty"`

	// Set by the proxy once the route is known.
	UpstreamName  string `json:"upstream_name,omitempty"`
	RequiredScope string `json:"required_scope,omitempty"`

	// MCPTool is params.name of a tools/call message.
	MCPTool string `json:"mcp_tool,omitempty"`
	// IsBatch marks a JSON-RPC batch. The proxy rejects these, because
	// per-tool scopes are checked one call at a time.
	IsBatch bool `json:"is_batch,omitempty"`

	// ToolCheckProblem says why the body can't be trusted to name its tool
	// (not a single JSON object, duplicate or miscased fields, ...). The
	// server might read such a body differently than we do, so the proxy
	// refuses it on upstreams with tool_scopes. Empty when there's no body.
	ToolCheckProblem string `json:"-"`

	// Set by the validator after the token checks out.
	SPIFFEID        string   `json:"spiffe_id,omitempty"`
	VerifiedAgentID string   `json:"verified_agent_id,omitempty"`
	VerifiedTaskID  string   `json:"verified_task_id,omitempty"`
	VerifiedScopes  []string `json:"verified_scopes,omitempty"`
	VerifiedJTI     string   `json:"verified_jti,omitempty"`

	// BudgetReservedUSD is the cost held by the budget enforcer while the
	// request is in flight.
	BudgetReservedUSD float64 `json:"-"`

	// RequestBody is kept for the compliance sink and left out of JSON so
	// prompts don't end up in the stdout log.
	RequestBody []byte `json:"-"`
}

// Headers copied as-is into RequestMeta.
var relevantHeaders = []string{
	"Content-Type",
	"User-Agent",
	"X-Nexus-Agent-Id",
	"X-Nexus-Task-Id",
	"X-Request-Id",
}

// Headers recorded only as "[REDACTED]".
var sensitiveHeaders = []string{
	"Authorization",
	"X-Api-Key",
	"Cookie",
}

// Parse reads the whole body into meta.RequestBody and puts it back on
// r.Body so it can still be forwarded.
func Parse(r *http.Request) (*RequestMeta, error) {
	var body []byte
	if r.Body != nil {
		var err error
		if body, err = io.ReadAll(r.Body); err != nil {
			return nil, err
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(body))

	meta := &RequestMeta{
		Timestamp:     time.Now().UTC(),
		Method:        r.Method,
		Path:          r.URL.Path,
		RemoteAddr:    r.RemoteAddr,
		ContentLength: r.ContentLength,
		Headers:       map[string]string{},
		Protocol:      ProtocolREST,
		RequestBody:   body,
	}

	for _, h := range relevantHeaders {
		if v := r.Header.Get(h); v != "" {
			meta.Headers[h] = v
		}
	}
	for _, h := range sensitiveHeaders {
		if r.Header.Get(h) != "" {
			meta.Headers[h] = "[REDACTED]"
		}
	}
	meta.AgentID = r.Header.Get("X-Nexus-Agent-Id")

	if isJSONRPCBatch(body) {
		meta.Protocol = ProtocolJSONRPC
		meta.IsBatch = true
	} else if len(body) > 0 {
		parseJSONRPC(meta, body)
	}

	return meta, nil
}

// parseJSONRPC fills in the JSON-RPC and MCP fields of meta, and
// ToolCheckProblem if the message could be read in more than one way.
func parseJSONRPC(meta *RequestMeta, body []byte) {
	fields, err := mcp.ExactFields(body, "jsonrpc", "method", "id", "params")
	if err != nil {
		meta.ToolCheckProblem = err.Error()
	}

	var version, method string
	_ = json.Unmarshal(fields["jsonrpc"], &version)
	if raw, ok := fields["method"]; ok && json.Unmarshal(raw, &method) != nil {
		meta.ToolCheckProblem = "method is not a string"
	}
	// A server may not insist on the "jsonrpc" field, so a tools/call
	// without it still counts.
	if method == "" || (version == "" && method != mcp.MethodToolsCall) {
		return
	}

	meta.Protocol = ProtocolJSONRPC
	meta.JSONRPCMethod = method
	meta.JSONRPCID = string(fields["id"])
	if !mcp.IsMCPMethod(method) {
		return
	}
	meta.Protocol = ProtocolMCP
	if method == mcp.MethodToolsCall {
		var ok bool
		if meta.MCPTool, ok = mcp.ExtractToolName(method, fields["params"]); !ok {
			meta.ToolCheckProblem = "tools/call without a clear tool name"
		}
	}
}

// isJSONRPCBatch reports whether body is an array with at least one
// object that has a "jsonrpc" field.
func isJSONRPCBatch(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return false
	}
	var items []json.RawMessage
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return false
	}
	for _, it := range items {
		var probe struct {
			JSONRPC *json.RawMessage `json:"jsonrpc"`
		}
		if json.Unmarshal(it, &probe) == nil && probe.JSONRPC != nil {
			return true
		}
	}
	return false
}
