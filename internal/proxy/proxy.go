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
	validator Validator
	budget    BudgetEnforcer
	audit     logging.AuditSink
	handler   http.Handler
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
		rp := httputil.NewSingleHostReverseProxy(target)
		rp.Transport = upstreamTransport
		rp.ErrorHandler = upstreamErrorHandler(u.Name)
		rp.ModifyResponse = makeSpendCapture(u.Name, u.PricePerThousandTokensUSD, spend)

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

	s := &Server{cfg: cfg, validator: validator, budget: budget, audit: audit}
	s.handler = s.buildHandler(routes)
	return s, nil
}

func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) buildHandler(routes []route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		if s.cfg.MaxBodyBytes > 0 {
			r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)
		}

		meta, _, err := parser.Parse(r)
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

		rt := matchRoute(routes, r.URL.Path)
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

		if rel, ok := s.budget.(BudgetReleaser); ok {
			defer rel.Release(meta)
		}

		// Written before forwarding, so a fail-closed sink can veto the call.
		if strict, ok := s.audit.(logging.StrictRequestRecorder); ok {
			if err := strict.RecordRequestStrict(meta, rt.name); err != nil {
				http.Error(w, "audit log unavailable; request refused", http.StatusServiceUnavailable)
				return
			}
		} else {
			s.audit.RecordRequest(meta, rt.name)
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
	})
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
		// pass them through and meter the tail when they end.
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
			resp.Body = &spendTeeBody{
				ReadCloser: resp.Body,
				done: func(tail []byte) {
					if payload, ok := lastSSEUsagePayload(tail); ok {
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

// sseTailBytes of the end of a stream are kept to find the usage report,
// which providers send in the last data event.
const sseTailBytes = 64 * 1024

// spendTeeBody passes a stream through, keeps its tail, and calls done
// once when the stream ends or the client goes away.
type spendTeeBody struct {
	io.ReadCloser
	tail []byte
	once sync.Once
	done func(tail []byte)
}

func (b *spendTeeBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.tail = append(b.tail, p[:n]...)
		if len(b.tail) > 2*sseTailBytes {
			b.tail = append([]byte(nil), b.tail[len(b.tail)-sseTailBytes:]...)
		}
	}
	if err != nil {
		b.finish()
	}
	return n, err
}

func (b *spendTeeBody) Close() error {
	b.finish()
	return b.ReadCloser.Close()
}

func (b *spendTeeBody) finish() { b.once.Do(func() { b.done(b.tail) }) }

// lastSSEUsagePayload returns the last "data:" JSON that mentions usage.
func lastSSEUsagePayload(tail []byte) ([]byte, bool) {
	lines := bytes.Split(tail, []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
		if len(payload) > 0 && payload[0] == '{' && bytes.Contains(payload, []byte("usage")) {
			return payload, true
		}
	}
	return nil, false
}
