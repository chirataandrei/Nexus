// Package proxy is the reverse proxy itself. Each request goes through:
//
//	parse -> route -> validate identity -> authorize budget
//	-> audit request -> forward -> audit response
package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"nexus-gateway/internal/config"
	"nexus-gateway/internal/logging"
	"nexus-gateway/internal/parser"
)

// upstreamTransport is shared by every route. The default transport keeps
// only 2 idle connections per host, which under load means a new TCP
// connection for almost every request.
var upstreamTransport = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConns = 1024
	t.MaxIdleConnsPerHost = 256
	return t
}()

type route struct {
	prefix        string
	stripPrefix   bool
	name          string
	requiredScope string
	toolScopes    map[string]string
	proxy         *httputil.ReverseProxy
}

type Server struct {
	cfg       *config.Config
	routes    []route // longest prefix first
	validator Validator
	budget    BudgetEnforcer
	audit     logging.AuditSink
}

// NewServer builds the gateway. Any nil hook gets a no-op default (and
// audit defaults to the stdout logger).
func NewServer(cfg *config.Config, validator Validator, budget BudgetEnforcer, spend SpendRecorder, audit logging.AuditSink) (*Server, error) {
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
	if audit == nil {
		audit = logging.NewStdoutLogger()
	}

	routes := make([]route, 0, len(cfg.Upstreams))
	for _, u := range cfg.Upstreams {
		target, err := url.Parse(u.TargetURL)
		if err != nil {
			return nil, fmt.Errorf("proxy: invalid target_url for upstream %q: %w", u.Name, err)
		}
		keyHeader, keyValue, err := u.Credential()
		if err != nil {
			return nil, err
		}
		rp := &httputil.ReverseProxy{
			Rewrite:        rewriteRequest(target, keyHeader, keyValue),
			Transport:      upstreamTransport,
			ErrorHandler:   upstreamErrorHandler(u.Name),
			ModifyResponse: makeSpendCapture(u.Name, u.PricePerThousandTokensUSD, spend),
		}

		routes = append(routes, route{
			prefix:        normalizePrefix(u.PathPrefix),
			stripPrefix:   u.StripPrefix,
			name:          u.Name,
			requiredScope: u.RequiredScope,
			toolScopes:    u.ToolScopes,
			proxy:         rp,
		})
	}
	// Longest prefix first, so "/v1" doesn't shadow "/v1/openai".
	sort.Slice(routes, func(i, j int) bool {
		return len(routes[i].prefix) > len(routes[j].prefix)
	})

	return &Server{cfg: cfg, routes: routes, validator: validator, budget: budget, audit: audit}, nil
}

func (s *Server) Handler() http.Handler { return s }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	if s.cfg.MaxBodyBytes > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)
	}

	meta, err := parser.Parse(r)
	if err != nil {
		http.Error(w, "invalid or oversized request body", http.StatusBadRequest)
		return
	}

	// Scopes are checked per call, so a batch can't be authorized.
	if meta.IsBatch {
		s.audit.RecordRejection(meta, "jsonrpc_batch_not_supported")
		http.Error(w, "JSON-RPC batch requests are not supported; send each call separately", http.StatusBadRequest)
		return
	}

	rt := matchRoute(s.routes, r.URL.Path)
	if rt == nil {
		s.audit.RecordRejection(meta, "no_matching_upstream")
		http.Error(w, "no upstream configured for this path", http.StatusNotFound)
		return
	}

	meta.UpstreamName = rt.name
	meta.RequiredScope = rt.requiredScope
	if scope, ok := rt.toolScopes[meta.MCPTool]; ok && meta.MCPTool != "" {
		meta.RequiredScope = scope
	}

	// With per-tool scopes the gateway must be sure which tool is called.
	if len(rt.toolScopes) > 0 && meta.ToolCheckProblem != "" {
		s.audit.RecordRejection(meta, "ambiguous_tool_call: "+meta.ToolCheckProblem)
		http.Error(w, "this upstream only accepts a single, unambiguous JSON object: "+meta.ToolCheckProblem, http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	if err := s.validator.Validate(ctx, meta, r); err != nil {
		s.audit.RecordRejection(meta, "identity_validation_failed: "+err.Error())
		http.Error(w, "invalid or expired identity", http.StatusUnauthorized)
		return
	}

	if err := s.budget.Authorize(ctx, meta); err != nil {
		s.audit.RecordRejection(meta, "budget_exceeded: "+err.Error())
		http.Error(w, "budget limit reached for this agent", http.StatusTooManyRequests)
		return
	}

	defer s.budget.Release(meta)

	// Written before forwarding, so a fail-closed sink can veto the call.
	if err := s.audit.RecordRequest(meta, rt.name); err != nil {
		http.Error(w, "audit log unavailable; request refused", http.StatusServiceUnavailable)
		return
	}

	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

	// ModifyResponse only sees the response, so meta rides on the context.
	req := r.Clone(context.WithValue(ctx, metaKey{}, meta))
	if rt.stripPrefix {
		req.URL.Path = strings.TrimPrefix(r.URL.Path, rt.prefix)
		if req.URL.Path == "" {
			req.URL.Path = "/"
		}
	}

	rt.proxy.ServeHTTP(rec, req)

	s.audit.RecordResponse(meta, rt.name, rec.status, time.Since(start).Milliseconds())
}

// Credentials sent by the agent stop at the gateway: the Nexus token would
// be reusable by whoever runs the upstream.
var agentCredentialHeaders = []string{"Authorization", "X-Api-Key", "Cookie"}

// rewriteRequest points the request at target and swaps the agent's
// credentials for the upstream's own (none if keyHeader is empty).
func rewriteRequest(target *url.URL, keyHeader, keyValue string) func(*httputil.ProxyRequest) {
	return func(pr *httputil.ProxyRequest) {
		pr.SetURL(target) // also makes Host the upstream's
		// Keep what a TLS proxy in front of the gateway reported.
		pr.Out.Header["X-Forwarded-For"] = pr.In.Header["X-Forwarded-For"]
		pr.SetXForwarded()
		for _, h := range []string{"X-Forwarded-Host", "X-Forwarded-Proto"} {
			if v := pr.In.Header.Get(h); v != "" {
				pr.Out.Header.Set(h, v)
			}
		}
		for _, h := range agentCredentialHeaders {
			pr.Out.Header.Del(h)
		}
		if keyHeader != "" {
			pr.Out.Header.Set(keyHeader, keyValue)
		}
		// Without this header the transport negotiates gzip and unpacks it
		// itself. With the agent's own, the body would stay compressed and
		// its usage couldn't be read.
		pr.Out.Header.Del("Accept-Encoding")
	}
}

type metaKey struct{}

func requestMetaFromContext(ctx context.Context) (*parser.RequestMeta, bool) {
	meta, ok := ctx.Value(metaKey{}).(*parser.RequestMeta)
	return meta, ok
}

func matchRoute(routes []route, path string) *route {
	for i := range routes {
		if path == routes[i].prefix || strings.HasPrefix(path, routes[i].prefix+"/") {
			return &routes[i]
		}
	}
	return nil
}

func normalizePrefix(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimSuffix(p, "/")
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

// Unwrap lets ReverseProxy flush through to the real writer; without it
// an SSE stream would be held back until it ended.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func upstreamErrorHandler(name string) func(http.ResponseWriter, *http.Request, error) {
	return func(w http.ResponseWriter, _ *http.Request, err error) {
		http.Error(w, fmt.Sprintf("nexus: upstream %q is unavailable: %v", name, err), http.StatusBadGateway)
	}
}

// makeSpendCapture hands the upstream's response body to the spend
// recorder and puts it back unchanged.
func makeSpendCapture(upstreamName string, pricePerKTokens float64, spend SpendRecorder) func(*http.Response) error {
	return func(resp *http.Response) error {
		meta, ok := requestMetaFromContext(resp.Request.Context())
		if !ok || resp.Body == nil {
			return nil
		}

		// Don't buffer SSE streams (MCP Streamable HTTP, LLM streaming):
		// pass them through and meter the usage when they end.
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
			resp.Body = &spendTeeBody{
				ReadCloser: resp.Body,
				done: func(usage *sseUsage) {
					if payload, ok := usage.payload(); ok {
						spend.RecordSpend(resp.Request.Context(), meta, upstreamName, pricePerKTokens, payload)
					}
				},
			}
			return nil
		}

		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return fmt.Errorf("proxy: cannot read upstream %q's response for cost calculation: %w", upstreamName, err)
		}
		resp.Body = io.NopCloser(bytes.NewReader(body))

		spend.RecordSpend(resp.Request.Context(), meta, upstreamName, pricePerKTokens, body)
		return nil
	}
}

// spendTeeBody passes a stream through, collects the usage it reports, and
// calls done once when the stream ends or the client goes away.
type spendTeeBody struct {
	io.ReadCloser
	usage sseUsage
	once  sync.Once
	done  func(*sseUsage)
}

func (b *spendTeeBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.usage.write(p[:n])
	if err != nil {
		b.finish()
	}
	return n, err
}

func (b *spendTeeBody) Close() error {
	b.finish()
	return b.ReadCloser.Close()
}

func (b *spendTeeBody) finish() { b.once.Do(func() { b.done(&b.usage) }) }
