package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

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

// forward sends an approved request to the upstream, streams the answer
// back to w and returns its status code.
func (rt *route) forward(w http.ResponseWriter, r *http.Request, meta *parser.RequestMeta) int {
	// captureSpend only sees the response, so meta rides on the context.
	req := r.Clone(context.WithValue(r.Context(), metaKey{}, meta))
	if rt.stripPrefix {
		req.URL.Path = strings.TrimPrefix(r.URL.Path, rt.prefix)
		if req.URL.Path == "" {
			req.URL.Path = "/"
		}
	}
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	rt.proxy.ServeHTTP(rec, req)
	return rec.status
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

func upstreamErrorHandler(name string) func(http.ResponseWriter, *http.Request, error) {
	return func(w http.ResponseWriter, _ *http.Request, err error) {
		http.Error(w, fmt.Sprintf("nexus: upstream %q is unavailable: %v", name, err), http.StatusBadGateway)
	}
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
