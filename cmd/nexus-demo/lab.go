package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"nexus-gateway/internal/admin"
	"nexus-gateway/internal/config"
	"nexus-gateway/internal/identity"
)

const (
	mainAgent = "agent-demo"
	loopAgent = "looping-agent" // has a $0.05 budget
	secret    = "secret-demo"
	realKey   = "sk-REAL-KEY-demo"
)

// lab is a running gateway, the fake services behind it, and what the demo
// needs to play the agent and the operator.
type lab struct {
	dir        string
	gateway    *exec.Cmd
	url        string
	adminToken string
	upstream   *httptest.Server

	token string // the main agent's current token

	without, with *services // the two worlds of the story
	storyToken    string
	storyStarted  bool

	mu       sync.Mutex
	received *message // last request the upstream got
}

type message struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

// exchange is one request to the gateway, seen from every side.
type exchange struct {
	Who      string            `json:"who"` // agent | operator | intruder
	Title    string            `json:"title"`
	Request  *message          `json:"request,omitempty"`
	Status   int               `json:"status,omitempty"`
	Response string            `json:"response,omitempty"`
	Upstream *message          `json:"upstream,omitempty"`
	Ledger   []json.RawMessage `json:"ledger,omitempty"`
	// Before and After show an edit made directly in the ledger file.
	Before json.RawMessage `json:"before,omitempty"`
	After  json.RawMessage `json:"after,omitempty"`
}

func startLab() (_ *lab, err error) {
	dir, err := os.MkdirTemp("", "nexus-demo-")
	if err != nil {
		return nil, err
	}
	l := &lab{dir: dir, without: newServices(), with: newServices()}
	defer func() {
		if err != nil {
			l.close()
		}
	}()

	bin := filepath.Join(dir, "nexus-gateway")
	if out, err := exec.Command("go", "build", "-o", bin, "./cmd/nexus-gateway").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("cannot build the gateway (run this from the repository root): %w\n%s", err, out)
	}
	l.upstream = httptest.NewServer(http.HandlerFunc(l.serveUpstream))
	if l.adminToken, err = admin.GenerateToken(); err != nil {
		return nil, err
	}
	addr, err := freeAddr()
	if err != nil {
		return nil, err
	}
	l.url = "http://" + addr

	agent := func(id string, scopes ...string) identity.AgentRecord {
		return identity.AgentRecord{AgentID: id, SecretHash: identity.HashSecret(id, secret), AllowedScopes: scopes}
	}
	files := map[string]any{
		"agents.json": map[string]any{"agents": []identity.AgentRecord{
			agent(mainAgent, "llm:invoke", "email:read"),
			agent(loopAgent, "llm:invoke"),
			agent(storyAgent, "llm:invoke", "email:read"),
		}},
		"finops.json": map[string]any{
			"default_daily_budget_usd": 100, "default_max_cost_per_request_usd": 0.01,
			"agents": []map[string]any{
				{"agent_id": loopAgent, "daily_budget_usd": 0.05, "max_cost_per_request_usd": 0.01},
				{"agent_id": storyAgent, "daily_budget_usd": storyBudgetUSD, "max_cost_per_request_usd": callCostUSD},
			},
		},
		"config.json": config.Config{
			ListenAddr: addr, MaxBodyBytes: 1 << 20, TrustDomain: "demo.trust",
			AgentsFile: l.path("agents.json"), IdentityKeyFile: l.path("identity.key.json"),
			AdminTokenSHA256: admin.HashToken(l.adminToken), FinOpsPoliciesFile: l.path("finops.json"),
			ComplianceLedgerFile: l.ledgerPath(), ComplianceRetentionMonths: 6,
			ComplianceAnchorFile: l.path("anchors.jsonl"), ComplianceAnchorKeyFile: l.path("anchor.key.json"),
			ComplianceAnchorEveryRecords: 1, // so there's always something to check
			Upstreams: []config.Upstream{
				{Name: "llm", PathPrefix: "/v1/llm", TargetURL: l.upstream.URL, StripPrefix: true,
					RequiredScope: "llm:invoke", PricePerThousandTokensUSD: 0.01, APIKeyEnv: "DEMO_LLM_KEY"},
				{Name: "email", PathPrefix: "/v1/email", TargetURL: l.upstream.URL, StripPrefix: true,
					RequiredScope: "email:read", APIKeyEnv: "DEMO_LLM_KEY",
					ToolScopes: map[string]string{"read_email": "email:read", "delete_email": "email:delete"}},
				{Name: "openai", PathPrefix: "/v1/openai", TargetURL: l.with.server.URL, StripPrefix: true,
					RequiredScope: "llm:invoke", PricePerThousandTokensUSD: callCostUSD * 1000 / tokensPerCall, APIKeyEnv: "DEMO_LLM_KEY"},
				{Name: "inbox", PathPrefix: "/v1/inbox", TargetURL: l.with.server.URL, StripPrefix: true,
					RequiredScope: "email:read", APIKeyEnv: "DEMO_LLM_KEY",
					ToolScopes: map[string]string{"read_email": "email:read", "delete_email": "email:delete"}},
			},
		},
	}
	for name, v := range files {
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(l.path(name), raw, 0o600); err != nil {
			return nil, err
		}
	}

	logFile, err := os.Create(l.path("gateway.log"))
	if err != nil {
		return nil, err
	}
	defer logFile.Close() // the child keeps its own copy
	cmd := exec.Command(bin, "-config", l.path("config.json"))
	cmd.Env = append(os.Environ(), "DEMO_LLM_KEY="+realKey)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	l.gateway = cmd

	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if resp, err := http.Get(l.url + "/nexus/compliance/verify"); err == nil {
			resp.Body.Close()
			return l, nil
		}
	}
	out, _ := os.ReadFile(l.path("gateway.log"))
	return nil, fmt.Errorf("the gateway did not start:\n%s", out)
}

func (l *lab) close() {
	if l.gateway != nil {
		_ = l.gateway.Process.Kill()
		_ = l.gateway.Wait()
	}
	if l.upstream != nil {
		l.upstream.Close()
	}
	l.without.server.Close()
	l.with.server.Close()
	_ = os.RemoveAll(l.dir)
}

func (l *lab) path(name string) string { return filepath.Join(l.dir, name) }
func (l *lab) ledgerPath() string      { return l.path("ledger.jsonl") }

func freeAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer ln.Close()
	return ln.Addr().String(), nil
}

// serveUpstream plays both the LLM API and the email tool server.
func (l *lab) serveUpstream(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	headers := map[string]string{}
	if v := r.Header.Get("Authorization"); v != "" {
		headers["Authorization"] = v
	}
	l.mu.Lock()
	l.received = &message{Method: r.Method, Path: r.URL.Path, Headers: headers, Body: string(body)}
	l.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	if strings.HasPrefix(r.URL.Path, "/mcp") {
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"You have 2 new emails."}]}}`)
		return
	}
	_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"Hello! How can I help?"}}],"usage":{"total_tokens":1000}}`)
}

// send makes one request to the gateway and gathers what the upstream got
// and what was added to the ledger.
func (l *lab) send(who, title, method, path, bearer, body string) (exchange, error) {
	ex := exchange{Who: who, Title: title, Request: &message{Method: method, Path: path, Headers: map[string]string{}, Body: body}}
	before, err := l.ledgerLines()
	if err != nil {
		return ex, err
	}
	l.mu.Lock()
	l.received = nil
	l.mu.Unlock()

	if bearer != "" {
		ex.Request.Headers["Authorization"] = "Bearer " + bearer
	}
	if ex.Status, ex.Response, err = do(l.url, ex.Request); err != nil {
		return ex, err
	}

	l.mu.Lock()
	ex.Upstream = l.received
	l.mu.Unlock()

	// A forwarded request leaves two records, and the second may land just
	// after the response does.
	for deadline := time.Now().Add(time.Second); ; time.Sleep(10 * time.Millisecond) {
		after, err := l.ledgerLines()
		if err != nil {
			return ex, err
		}
		ex.Ledger = after[len(before):]
		if ex.Upstream == nil || len(ex.Ledger) >= 2 || time.Now().After(deadline) {
			return ex, nil
		}
	}
}

// do sends m to the server at baseURL.
func do(baseURL string, m *message) (status int, response string, err error) {
	req, err := http.NewRequest(m.Method, baseURL+m.Path, strings.NewReader(m.Body))
	if err != nil {
		return 0, "", err
	}
	for k, v := range m.Headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(raw)), err
}

func (l *lab) ledgerLines() ([]json.RawMessage, error) {
	raw, err := os.ReadFile(l.ledgerPath())
	if err != nil {
		return nil, err
	}
	var out []json.RawMessage
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if json.Valid(line) { // skips the empty tail and half-written lines
			out = append(out, line)
		}
	}
	return out, nil
}
