package proxy_test

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"nexus-gateway/internal/audit"
	"nexus-gateway/internal/config"
	"nexus-gateway/internal/parser"
	"nexus-gateway/internal/proxy"
	"nexus-gateway/internal/usage"
)

// forwarded sends req through a gateway with one upstream and returns the
// request the upstream received.
func forwarded(t *testing.T, u config.Upstream, req *http.Request) *http.Request {
	t.Helper()
	var got *http.Request
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r }))
	defer upstream.Close()
	u.Name, u.PathPrefix, u.TargetURL = "u", "/v1/u", upstream.URL

	srv, err := proxy.NewServer(&config.Config{Upstreams: []config.Upstream{u}}, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if got == nil {
		t.Fatalf("the request never reached the upstream: %d %s", rec.Code, rec.Body)
	}
	if want := strings.TrimPrefix(upstream.URL, "http://"); got.Host != want {
		t.Errorf("Host = %q, want the upstream's %q", got.Host, want)
	}
	return got
}

func agentRequest() *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/v1/u/x", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer nexus-token")
	req.Header.Set("X-Api-Key", "agent-supplied")
	req.Header.Set("Cookie", "a=b")
	req.Header.Set("Anthropic-Version", "2023-06-01")
	return req
}

func TestUpstreamCredentials(t *testing.T) {
	t.Setenv("TEST_UPSTREAM_KEY", "real-key\n")
	for _, tc := range []struct {
		name          string
		upstream      config.Upstream
		authorization string
		apiKey        string
	}{
		{"no key configured", config.Upstream{}, "", ""},
		{"bearer", config.Upstream{APIKeyEnv: "TEST_UPSTREAM_KEY"}, "Bearer real-key", ""},
		{"custom header", config.Upstream{APIKeyEnv: "TEST_UPSTREAM_KEY", APIKeyHeader: "x-api-key"}, "", "real-key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := forwarded(t, tc.upstream, agentRequest())
			if v := got.Header.Get("Authorization"); v != tc.authorization {
				t.Errorf("Authorization = %q, want %q", v, tc.authorization)
			}
			if v := got.Header.Get("X-Api-Key"); v != tc.apiKey {
				t.Errorf("X-Api-Key = %q, want %q", v, tc.apiKey)
			}
			if v := got.Header.Get("Cookie"); v != "" {
				t.Errorf("the agent's cookie was forwarded: %q", v)
			}
			if got.Header.Get("Anthropic-Version") == "" {
				t.Error("unrelated headers must be kept")
			}
		})
	}
}

// "Connection: <header>" asks a proxy to drop that header; it must not
// drop the key.
func TestUpstreamCredentials_ConnectionHeaderCannotRemoveKey(t *testing.T) {
	t.Setenv("TEST_UPSTREAM_KEY", "real-key")
	req := agentRequest()
	req.Header.Set("Connection", "Authorization")
	got := forwarded(t, config.Upstream{APIKeyEnv: "TEST_UPSTREAM_KEY"}, req)
	if v := got.Header.Get("Authorization"); v != "Bearer real-key" {
		t.Errorf("Authorization = %q", v)
	}
}

func TestNewServer_FailsWithoutUpstreamKey(t *testing.T) {
	t.Setenv("TEST_UPSTREAM_KEY", "")
	_, err := proxy.NewServer(&config.Config{Upstreams: []config.Upstream{
		{Name: "llm", PathPrefix: "/v1", TargetURL: "http://127.0.0.1:1", APIKeyEnv: "TEST_UPSTREAM_KEY"},
	}}, nil, nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "TEST_UPSTREAM_KEY") {
		t.Errorf("err = %v, want one naming the missing variable", err)
	}
}

func TestForwardedHeadersAreKept(t *testing.T) {
	req := agentRequest()
	req.RemoteAddr = "10.0.0.2:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	req.Header.Set("X-Forwarded-Proto", "https")
	got := forwarded(t, config.Upstream{}, req)
	if v := got.Header.Get("X-Forwarded-For"); v != "203.0.113.7, 10.0.0.2" {
		t.Errorf("X-Forwarded-For = %q", v)
	}
	if v := got.Header.Get("X-Forwarded-Proto"); v != "https" {
		t.Errorf("X-Forwarded-Proto = %q", v)
	}
}

// An agent that accepts gzip used to get compressed, unmetered responses.
func TestCompressedResponsesAreMetered(t *testing.T) {
	const body = `{"usage":{"total_tokens":1000}}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			_, _ = io.WriteString(w, body)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		_, _ = io.WriteString(z, body)
		_ = z.Close()
	}))
	defer upstream.Close()

	for _, encoding := range []string{"", "identity", "gzip", "br, gzip"} {
		spend := &fakeSpendRecorder{}
		srv, err := proxy.NewServer(&config.Config{Upstreams: []config.Upstream{{Name: "u", PathPrefix: "/v1", TargetURL: upstream.URL}}}, nil, nil, spend, nil)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/x", strings.NewReader("{}"))
		req.Header.Set("Accept-Encoding", encoding)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if tokens, _ := usage.Tokens(spend.first().body); tokens != 1000 {
			t.Errorf("Accept-Encoding %q: metered %d tokens, want 1000", encoding, tokens)
		}
		if rec.Body.String() != body || rec.Header().Get("Content-Encoding") != "" {
			t.Errorf("Accept-Encoding %q: client got %q (%s)", encoding, rec.Body, rec.Header().Get("Content-Encoding"))
		}
	}
}

// Every body here calls delete_email on at least one plausible server, so
// none may pass under the upstream's general scope or read_email's.
func TestToolScopes_AmbiguousBodiesAreRefused(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer upstream.Close()
	mail := config.Upstream{
		Name: "mail", PathPrefix: "/v1/mail", TargetURL: upstream.URL, RequiredScope: "mail",
		ToolScopes: map[string]string{"read_email": "read", "delete_email": "delete"},
	}
	plain := config.Upstream{Name: "plain", PathPrefix: "/v1/plain", TargetURL: upstream.URL}
	validator := &capturingValidator{}
	srv, err := proxy.NewServer(&config.Config{Upstreams: []config.Upstream{mail, plain}}, validator, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	post := func(path, body string) int {
		validator.lastRequiredScope = ""
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		return rec.Code
	}

	del := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_email"}}`
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_email","Name":"read_email"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_email","name":"read_email"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_email"},"Params":{"name":"read_email"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"ping","params":{"name":"delete_email"}}`,
		`{"jsonrpc":"2.0","id":1,"Method":"tools/call","params":{"name":"delete_email"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","param` + "\u017f" + `":{"name":"delete_email"}}`,
		`{"jsonrpc":"2.0","id":1,"method":["tools/call"],"params":{"name":"delete_email"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":["delete_email"]}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_email` + "\xff" + `"}}`,
		del + ` trailing`,
		del + del,
		"\xef\xbb\xbf" + del,
		`[{"id":1,"method":"tools/call","params":{"name":"delete_email"}}]`,
	} {
		if code := post("/v1/mail/mcp", body); code != http.StatusBadRequest {
			t.Errorf("status %d, want 400 for %s", code, body)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d refused bodies reached the upstream", n)
	}

	for body, scope := range map[string]string{
		del: "delete",
		`{"id":1,"method":"tools/call","params":{"name":"delete_email"}}`:                 "delete", // no "jsonrpc"
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_email"}}`: "delete",
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`:                                  "mail",
		`{"jsonrpc":"2.0","id":1,"result":{}}`:                                            "mail",
		``:                                                                                "mail",
	} {
		if code := post("/v1/mail/mcp", body); code != http.StatusOK || validator.lastRequiredScope != scope {
			t.Errorf("status %d, scope %q, want 200 and %q for %s", code, validator.lastRequiredScope, scope, body)
		}
	}

	// Without tool_scopes there's nothing to bypass: any body goes through.
	for _, body := range []string{`{"id":1,"ID":2}`, `not json`} {
		if code := post("/v1/plain/x", body); code != http.StatusOK {
			t.Errorf("status %d for %s on an upstream without tool_scopes", code, body)
		}
	}
}

// rejections is an audit.Sink that keeps why requests were refused.
type rejections struct {
	audit.Sink
	reasons []string
}

func (r *rejections) RecordRejection(_ *parser.RequestMeta, reason string) {
	r.reasons = append(r.reasons, reason)
}

// Once an upstream lists its tools, the general scope must not open the
// others: a new tool, or a listed one spelled differently.
func TestToolScopes_UnlistedToolIsRefused(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer upstream.Close()
	mail := config.Upstream{
		Name: "mail", PathPrefix: "/v1/mail", TargetURL: upstream.URL, RequiredScope: "mail",
		ToolScopes: map[string]string{"read_email": "read", "delete_email": "delete", "help": "mail"},
	}
	plain := config.Upstream{Name: "plain", PathPrefix: "/v1/plain", TargetURL: upstream.URL, RequiredScope: "plain"}
	validator, sink := &capturingValidator{}, &rejections{Sink: audit.NewStdout()}
	srv, err := proxy.NewServer(&config.Config{Upstreams: []config.Upstream{mail, plain}}, validator, nil, nil, sink)
	if err != nil {
		t.Fatal(err)
	}
	call := func(path, tool string) int {
		rec := httptest.NewRecorder()
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `"}}`
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		return rec.Code
	}

	for _, tool := range []string{"export_mailbox", "Delete_Email", "delete_email "} {
		sink.reasons = nil
		if code := call("/v1/mail/mcp", tool); code != http.StatusForbidden {
			t.Errorf("%q: status %d, want 403", tool, code)
		}
		if len(sink.reasons) != 1 || !strings.Contains(sink.reasons[0], "tool_not_listed") {
			t.Errorf("%q: audited as %q", tool, sink.reasons)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d unlisted calls reached the upstream", n)
	}

	for _, tc := range []struct{ path, tool, scope string }{
		{"/v1/mail/mcp", "help", "mail"},       // listed under the general scope
		{"/v1/plain/mcp", "anything", "plain"}, // no tool_scopes, so no list
	} {
		if code := call(tc.path, tc.tool); code != http.StatusOK || validator.lastRequiredScope != tc.scope {
			t.Errorf("%s: status %d, scope %q, want 200 and %q", tc.tool, code, validator.lastRequiredScope, tc.scope)
		}
	}
}
