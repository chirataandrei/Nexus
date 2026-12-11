// Package nexussdk is a Go client for the Nexus gateway. It trades the
// agent's secret for a token, caches it, refreshes it before it expires
// and adds it to every request, either through Client.Do or through the
// *http.Client from Client.HTTPClient, which can be handed to another
// SDK (OpenAI, Anthropic, ...).
package nexussdk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Tokens are refreshed this long before they expire.
const defaultRefreshSkew = 30 * time.Second

// Client is bound to one agent and one task. Safe for concurrent use.
type Client struct {
	baseURL    string
	agentID    string
	secret     string
	taskID     string
	httpClient *http.Client
	scopes     []string
	ttl        time.Duration

	mu        sync.Mutex
	token     string
	expiresAt time.Time
}

type Option func(*Client)

// WithHTTPClient replaces http.DefaultClient.
func WithHTTPClient(c *http.Client) Option {
	return func(cl *Client) {
		if c != nil {
			cl.httpClient = c
		}
	}
}

// WithScopes asks for fewer scopes than the agent is allowed. By default
// the token gets all of them.
func WithScopes(scopes ...string) Option {
	return func(cl *Client) { cl.scopes = scopes }
}

// WithTTL asks for a token lifetime; the gateway may cap it.
func WithTTL(d time.Duration) Option {
	return func(cl *Client) { cl.ttl = d }
}

// New returns a client for the gateway at baseURL. agentID and secret
// come from the gateway's agent registry.
func New(baseURL, agentID, secret, taskID string, opts ...Option) *Client {
	c := &Client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		agentID:    agentID,
		secret:     secret,
		taskID:     taskID,
		httpClient: http.DefaultClient,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Wire format of POST /nexus/identity/token. The SDK deliberately doesn't
// import the server's packages.
type tokenRequest struct {
	AgentID    string   `json:"agent_id"`
	Secret     string   `json:"secret"`
	TaskID     string   `json:"task_id"`
	Scopes     []string `json:"scopes,omitempty"`
	TTLSeconds int      `json:"ttl_seconds,omitempty"`
}

type tokenResponse struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
}

// Token returns a valid token, fetching a new one when needed. Do and
// HTTPClient call it for you.
func (c *Client) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.token != "" && time.Now().Add(defaultRefreshSkew).Before(c.expiresAt) {
		return c.token, nil
	}
	return c.refreshLocked(ctx)
}

func (c *Client) refreshLocked(ctx context.Context) (string, error) {
	reqBody := tokenRequest{
		AgentID:    c.agentID,
		Secret:     c.secret,
		TaskID:     c.taskID,
		Scopes:     c.scopes,
		TTLSeconds: int(c.ttl.Seconds()),
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return "", fmt.Errorf("nexussdk: cannot serialize token request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/nexus/identity/token", bytes.NewReader(raw))
	if err != nil {
		return "", fmt.Errorf("nexussdk: cannot build token request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("nexussdk: token request to %s failed: %w", c.baseURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("nexussdk: the gateway rejected the token request (status %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var tr tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return "", fmt.Errorf("nexussdk: invalid response from /nexus/identity/token: %w", err)
	}
	if tr.Token == "" {
		return "", fmt.Errorf("nexussdk: the gateway responded without a token")
	}

	c.token = tr.Token
	c.expiresAt = time.Unix(tr.ExpiresAt, 0)
	return c.token, nil
}

// Do sends req with the token attached. req.URL should point at the
// gateway, e.g. baseURL + "/v1/openai/...".
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	token, err := c.Token(req.Context())
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return c.httpClient.Do(req)
}

// HTTPClient returns an *http.Client that adds the token to every
// request, e.g. openai.NewClient(option.WithHTTPClient(c.HTTPClient())).
func (c *Client) HTTPClient() *http.Client {
	base := c.httpClient.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	return &http.Client{
		Transport: &authTransport{client: c, base: base},
		Timeout:   c.httpClient.Timeout,
	}
}

type authTransport struct {
	client *Client
	base   http.RoundTripper
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	token, err := t.client.Token(req.Context())
	if err != nil {
		return nil, err
	}
	// A RoundTripper must not modify the caller's request.
	cloned := req.Clone(req.Context())
	cloned.Header.Set("Authorization", "Bearer "+token)
	return t.base.RoundTrip(cloned)
}
