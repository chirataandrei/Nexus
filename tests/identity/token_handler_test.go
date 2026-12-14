package identity_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nexus-gateway/internal/identity"
)

// correctSecretHash is agent-1's "correct-secret". It comes from Python's
// hashlib.pbkdf2_hmac, so it also checks our PBKDF2 against another one.
// 1000 iterations instead of 600k keep the suite fast.
const correctSecretHash = "pbkdf2-sha256$1000$MDEyMzQ1Njc4OWFiY2RlZg$m6HFrx8l50FXFLXDvIdpS5sAYnFaNMPNJcYqWaydJfA"

func newTestRegistry(t *testing.T) *identity.Registry {
	t.Helper()
	content := `{
		"default_max_ttl_seconds": 300,
		"agents": [
			{"agent_id": "agent-1", "secret_hash": "` + correctSecretHash + `", "allowed_scopes": ["llm:openai:invoke", "tools:internal:invoke"]}
		]
	}`
	dir := t.TempDir()
	path := filepath.Join(dir, "agents.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("cannot write temp file: %v", err)
	}
	reg, err := identity.LoadRegistry(path, 5*time.Minute)
	if err != nil {
		t.Fatalf("LoadRegistry failed: %v", err)
	}
	return reg
}

func doTokenRequest(t *testing.T, handler http.HandlerFunc, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("cannot serialize request: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/nexus/identity/token", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func TestTokenHandler_IssuesTokenForValidCredentials(t *testing.T) {
	reg := newTestRegistry(t)
	iss := newTestIssuer(t, "nexus.trust")
	handler := identity.TokenHandler(reg, iss, nil, identity.NewTokenLimits(0, 0, 0))

	rec := doTokenRequest(t, handler, map[string]any{
		"agent_id": "agent-1",
		"secret":   "correct-secret",
		"task_id":  "task-1",
	})

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", rec.Code, rec.Body.String())
	}
	var resp identity.TokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON response: %v", err)
	}
	if resp.Token == "" {
		t.Error("the issued token should be non-empty")
	}

	// The issued token must be verifiable with the same issuer's public key.
	if _, err := identity.Verify(iss.PublicKey(), resp.Token); err != nil {
		t.Errorf("the token issued by the handler doesn't pass verification: %v", err)
	}
}

func TestTokenHandler_RejectsWrongSecret(t *testing.T) {
	reg := newTestRegistry(t)
	iss := newTestIssuer(t, "nexus.trust")
	handler := identity.TokenHandler(reg, iss, nil, identity.NewTokenLimits(0, 0, 0))

	rec := doTokenRequest(t, handler, map[string]any{
		"agent_id": "agent-1",
		"secret":   "wrong-secret",
		"task_id":  "task-1",
	})

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestTokenHandler_RejectsScopeEscalation(t *testing.T) {
	reg := newTestRegistry(t)
	iss := newTestIssuer(t, "nexus.trust")
	handler := identity.TokenHandler(reg, iss, nil, identity.NewTokenLimits(0, 0, 0))

	rec := doTokenRequest(t, handler, map[string]any{
		"agent_id": "agent-1",
		"secret":   "correct-secret",
		"task_id":  "task-1",
		"scopes":   []string{"llm:openai:invoke", "admin:delete-everything"},
	})

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403 (privilege escalation rejected), body=%s", rec.Code, rec.Body.String())
	}
}

func TestTokenHandler_RejectsMissingFields(t *testing.T) {
	reg := newTestRegistry(t)
	iss := newTestIssuer(t, "nexus.trust")
	handler := identity.TokenHandler(reg, iss, nil, identity.NewTokenLimits(0, 0, 0))

	rec := doTokenRequest(t, handler, map[string]any{"agent_id": "agent-1"})

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestTokenHandler_RejectsNonPOST(t *testing.T) {
	reg := newTestRegistry(t)
	iss := newTestIssuer(t, "nexus.trust")
	handler := identity.TokenHandler(reg, iss, nil, identity.NewTokenLimits(0, 0, 0))

	req := httptest.NewRequest(http.MethodGet, "/nexus/identity/token", nil)
	rec := httptest.NewRecorder()
	handler(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
}

func TestTokenHandler_RejectsSuspendedAgent(t *testing.T) {
	reg := newTestRegistry(t)
	iss := newTestIssuer(t, "nexus.trust")
	suspension := fakeSuspensionChecker{suspendedAgents: map[string]string{"agent-1": "abnormal behavior"}}
	handler := identity.TokenHandler(reg, iss, suspension, identity.NewTokenLimits(0, 0, 0))

	rec := doTokenRequest(t, handler, map[string]any{
		"agent_id": "agent-1",
		"secret":   "correct-secret",
		"task_id":  "task-1",
	})

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403 for a suspended agent", rec.Code)
	}
}

func TestTokenHandler_BruteForceIsRateLimitedEvenWithCorrectSecretLater(t *testing.T) {
	reg := newTestRegistry(t)
	iss := newTestIssuer(t, "nexus.trust")
	handler := identity.TokenHandler(reg, iss, nil, identity.TokenLimits{
		PerIP:    identity.NewFailureLimiter(100, time.Minute),
		PerAgent: identity.NewFailureLimiter(3, time.Minute),
	})

	bad := map[string]any{"agent_id": "agent-1", "secret": "guess", "task_id": "t"}
	for i := 0; i < 3; i++ {
		if rec := doTokenRequest(t, handler, bad); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status = %d, want 401", i, rec.Code)
		}
	}
	good := map[string]any{"agent_id": "agent-1", "secret": "correct-secret", "task_id": "t"}
	rec := doTokenRequest(t, handler, good)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("after 3 failures even the right secret must get 429 + Retry-After, got %d", rec.Code)
	}
}

func TestTokenHandler_PerIPLimitCoversAgentEnumeration(t *testing.T) {
	reg := newTestRegistry(t)
	iss := newTestIssuer(t, "nexus.trust")
	handler := identity.TokenHandler(reg, iss, nil, identity.TokenLimits{
		PerIP:    identity.NewFailureLimiter(5, time.Minute),
		PerAgent: identity.NewFailureLimiter(5, time.Minute),
	})
	for i := 0; i < 5; i++ {
		doTokenRequest(t, handler, map[string]any{"agent_id": "ghost-" + string(rune('a'+i)), "secret": "x", "task_id": "t"})
	}
	rec := doTokenRequest(t, handler, map[string]any{"agent_id": "agent-1", "secret": "correct-secret", "task_id": "t"})
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("status = %d, want 429 once the IP exhausted its failures", rec.Code)
	}
}

func TestTokenHandler_SuccessResetsAgentCounter(t *testing.T) {
	reg := newTestRegistry(t)
	iss := newTestIssuer(t, "nexus.trust")
	handler := identity.TokenHandler(reg, iss, nil, identity.TokenLimits{
		PerIP:    identity.NewFailureLimiter(100, time.Minute),
		PerAgent: identity.NewFailureLimiter(3, time.Minute),
	})
	bad := map[string]any{"agent_id": "agent-1", "secret": "no", "task_id": "t"}
	good := map[string]any{"agent_id": "agent-1", "secret": "correct-secret", "task_id": "t"}
	for round := 0; round < 3; round++ {
		doTokenRequest(t, handler, bad)
		doTokenRequest(t, handler, bad)
		if rec := doTokenRequest(t, handler, good); rec.Code != http.StatusOK {
			t.Fatalf("round %d: legit agent locked out by occasional typos (%d)", round, rec.Code)
		}
	}
}
