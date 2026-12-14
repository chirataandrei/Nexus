// Package proxy is the reverse proxy itself. Each request goes through:
//
//	parse -> route -> validate identity -> authorize budget
//	-> audit request -> forward -> audit response
//
// server.go has that sequence; route.go picks the upstream, forward.go
// rewrites the request for it, spend.go passes the response on and meters
// it.
package proxy

import (
	"fmt"
	"net/http"
	"time"

	"nexus-gateway/internal/audit"
	"nexus-gateway/internal/config"
	"nexus-gateway/internal/parser"
)

// Server is the http.Handler for everything that isn't a /nexus/ endpoint.
type Server struct {
	maxBodyBytes int64
	routes       []route // longest prefix first
	validator    Validator
	budget       BudgetEnforcer
	audit        audit.Sink
}

// NewServer builds the gateway. Any nil hook gets a no-op default (and
// sink defaults to stdout).
func NewServer(cfg *config.Config, validator Validator, budget BudgetEnforcer, spend SpendRecorder, sink audit.Sink) (*Server, error) {
	if cfg == nil {
		return nil, fmt.Errorf("proxy: config must not be nil")
	}
	if validator == nil {
		validator = NoopValidator{}
	}
	if budget == nil {
		budget = NoopBudgetEnforcer{}
	}
	if spend == nil {
		spend = NoopSpendRecorder{}
	}
	if sink == nil {
		sink = audit.NewStdout()
	}
	routes, err := newRoutes(cfg.Upstreams, spend)
	if err != nil {
		return nil, err
	}
	return &Server{maxBodyBytes: cfg.MaxBodyBytes, routes: routes, validator: validator, budget: budget, audit: sink}, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	if s.maxBodyBytes > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, s.maxBodyBytes)
	}
	meta, err := parser.Parse(r)
	if err != nil {
		http.Error(w, "invalid or oversized request body", http.StatusBadRequest)
		return
	}

	// Scopes are checked per call, so a batch can't be authorized.
	if meta.IsBatch {
		s.reject(w, meta, http.StatusBadRequest, "jsonrpc_batch_not_supported",
			"JSON-RPC batch requests are not supported; send each call separately")
		return
	}

	rt := matchRoute(s.routes, r.URL.Path)
	if rt == nil {
		s.reject(w, meta, http.StatusNotFound, "no_matching_upstream", "no upstream configured for this path")
		return
	}
	meta.UpstreamName = rt.name
	var toolListed bool
	meta.RequiredScope, toolListed = rt.scopeFor(meta.MCPTool)

	// With per-tool scopes the gateway must be sure which tool is called.
	if len(rt.toolScopes) > 0 && meta.ToolCheckProblem != "" {
		s.reject(w, meta, http.StatusBadRequest, "ambiguous_tool_call: "+meta.ToolCheckProblem,
			"this upstream only accepts a single, unambiguous JSON object: "+meta.ToolCheckProblem)
		return
	}

	if err := s.validator.Validate(r.Context(), meta, r); err != nil {
		s.reject(w, meta, http.StatusUnauthorized, "identity_validation_failed: "+err.Error(), "invalid or expired identity")
		return
	}
	// After Validate, so the ledger names the agent and strangers can't
	// probe for tool names.
	if !toolListed {
		s.reject(w, meta, http.StatusForbidden, fmt.Sprintf("tool_not_listed: %q has no entry in tool_scopes", meta.MCPTool),
			"this tool is not available through the gateway")
		return
	}

	if err := s.budget.Authorize(r.Context(), meta); err != nil {
		s.reject(w, meta, http.StatusTooManyRequests, "budget_exceeded: "+err.Error(), "budget limit reached for this agent")
		return
	}
	defer s.budget.Release(meta)

	// Written before forwarding, so a fail-closed sink can veto the call.
	if err := s.audit.RecordRequest(meta, rt.name); err != nil {
		http.Error(w, "audit log unavailable; request refused", http.StatusServiceUnavailable)
		return
	}
	status := rt.forward(w, r, meta)
	s.audit.RecordResponse(meta, rt.name, status, time.Since(start).Milliseconds())
}

// reject refuses a request. reason goes to the audit trail, message to the
// agent.
func (s *Server) reject(w http.ResponseWriter, meta *parser.RequestMeta, status int, reason, message string) {
	s.audit.RecordRejection(meta, reason)
	http.Error(w, message, status)
}
