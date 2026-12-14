package identity_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"nexus-gateway/internal/identity"
	"nexus-gateway/internal/keystore"
	"nexus-gateway/internal/parser"
)

func newTestIssuer(t *testing.T, trustDomain string) *identity.Issuer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	iss, err := identity.NewIssuer(trustDomain, 5*time.Minute, priv)
	if err != nil {
		t.Fatalf("NewIssuer failed: %v", err)
	}
	return iss
}

func metaFor(req *http.Request, requiredScope string) *parser.RequestMeta {
	meta, _ := parser.Parse(req)
	meta.RequiredScope = requiredScope
	return meta
}

func bearerReq(token string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/v1/openai/models", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}

func TestSPIFFEValidator_AcceptsValidToken(t *testing.T) {
	iss := newTestIssuer(t, "nexus.trust")
	v := identity.NewSPIFFEValidator(iss.PublicKey(), "nexus.trust", nil)

	token, _, err := iss.IssueToken("agent-1", "task-1", []string{"llm:openai:invoke"}, time.Minute)
	if err != nil {
		t.Fatalf("IssueToken failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/openai/models", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	meta := metaFor(req, "llm:openai:invoke")

	if err := v.Validate(context.Background(), meta, req); err != nil {
		t.Fatalf("Validate should accept a valid token with the correct scope: %v", err)
	}
	if meta.VerifiedAgentID != "agent-1" {
		t.Errorf("VerifiedAgentID should be populated, got %q", meta.VerifiedAgentID)
	}
	if meta.SPIFFEID == "" {
		t.Error("SPIFFEID should be populated after successful validation")
	}
}

func TestSPIFFEValidator_RejectsMissingAuthorizationHeader(t *testing.T) {
	iss := newTestIssuer(t, "nexus.trust")
	v := identity.NewSPIFFEValidator(iss.PublicKey(), "nexus.trust", nil)

	req := httptest.NewRequest(http.MethodGet, "/v1/openai/models", nil)
	meta := metaFor(req, "")

	if err := v.Validate(context.Background(), meta, req); err == nil {
		t.Error("Validate should reject a request without an Authorization header")
	}
}

func TestSPIFFEValidator_RejectsInsufficientScope(t *testing.T) {
	iss := newTestIssuer(t, "nexus.trust")
	v := identity.NewSPIFFEValidator(iss.PublicKey(), "nexus.trust", nil)

	token, _, err := iss.IssueToken("agent-1", "task-1", []string{"tools:internal:invoke"}, time.Minute)
	if err != nil {
		t.Fatalf("IssueToken failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/openai/models", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	meta := metaFor(req, "llm:openai:invoke") // the route requires a different scope than the token has

	if err := v.Validate(context.Background(), meta, req); err == nil {
		t.Error("Validate should reject a token without the scope the route requires")
	}
}

func TestSPIFFEValidator_RejectsWrongTrustDomain(t *testing.T) {
	iss := newTestIssuer(t, "other-domain.trust")
	// The gateway's validator only accepts "nexus.trust".
	v := identity.NewSPIFFEValidator(iss.PublicKey(), "nexus.trust", nil)

	token, _, err := iss.IssueToken("agent-1", "task-1", []string{"llm:openai:invoke"}, time.Minute)
	if err != nil {
		t.Fatalf("IssueToken failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/openai/models", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	meta := metaFor(req, "")

	if err := v.Validate(context.Background(), meta, req); err == nil {
		t.Error("Validate should reject a token issued for a different trust domain")
	}
}

type fakeSuspensionChecker struct {
	suspendedAgents map[string]string
}

func (f fakeSuspensionChecker) IsSuspended(agentID string) (bool, string) {
	reason, ok := f.suspendedAgents[agentID]
	return ok, reason
}

func TestSPIFFEValidator_RejectsSuspendedAgent(t *testing.T) {
	iss := newTestIssuer(t, "nexus.trust")
	suspension := fakeSuspensionChecker{suspendedAgents: map[string]string{"agent-1": "abnormal behavior"}}
	v := identity.NewSPIFFEValidator(iss.PublicKey(), "nexus.trust", suspension)

	token, _, err := iss.IssueToken("agent-1", "task-1", []string{"llm:openai:invoke"}, time.Minute)
	if err != nil {
		t.Fatalf("IssueToken failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/openai/models", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	meta := metaFor(req, "")

	if err := v.Validate(context.Background(), meta, req); err == nil {
		t.Error("Validate should reject a suspended agent, even with an otherwise valid token")
	}
}

func TestSPIFFEValidator_AllowsNonSuspendedAgentWithSuspensionCheckerConfigured(t *testing.T) {
	iss := newTestIssuer(t, "nexus.trust")
	suspension := fakeSuspensionChecker{suspendedAgents: map[string]string{"other-agent": "reason"}}
	v := identity.NewSPIFFEValidator(iss.PublicKey(), "nexus.trust", suspension)

	token, _, err := iss.IssueToken("agent-1", "task-1", []string{"llm:openai:invoke"}, time.Minute)
	if err != nil {
		t.Fatalf("IssueToken failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/openai/models", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	meta := metaFor(req, "llm:openai:invoke")

	if err := v.Validate(context.Background(), meta, req); err != nil {
		t.Errorf("a non-suspended agent shouldn't be affected by another agent's suspension: %v", err)
	}
}

func TestSPIFFEValidator_RejectsExpiredToken(t *testing.T) {
	iss := newTestIssuer(t, "nexus.trust")
	v := identity.NewSPIFFEValidator(iss.PublicKey(), "nexus.trust", nil)

	token, _, err := iss.IssueToken("agent-1", "task-1", nil, time.Nanosecond)
	if err != nil {
		t.Fatalf("IssueToken failed: %v", err)
	}
	time.Sleep(10 * time.Millisecond)

	req := httptest.NewRequest(http.MethodGet, "/v1/openai/models", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	meta := metaFor(req, "")

	if err := v.Validate(context.Background(), meta, req); err == nil {
		t.Error("Validate should reject an expired token (extremely short TTL, already passed)")
	}
}

func TestValidatorPopulatesJTI(t *testing.T) {
	iss := newTestIssuer(t, "nexus.trust")
	v := identity.NewSPIFFEValidator(iss.PublicKey(), "nexus.trust", nil)
	tok, claims, _ := iss.IssueToken("a", "t", nil, time.Minute)
	req := bearerReq(tok)
	meta := metaFor(req, "")
	if err := v.Validate(context.Background(), meta, req); err != nil || meta.VerifiedJTI != claims.JTI {
		t.Errorf("VerifiedJTI = %q (err %v), want %q", meta.VerifiedJTI, err, claims.JTI)
	}
}

func TestKeyRotation_PersistedKeySurvivesRestartAndRetiredKeyStillVerifies(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "k.json")

	// "Process 1" issues a token with the persisted key.
	priv1, _, _ := keystore.LoadOrCreate(keyPath)
	iss1, _ := identity.NewIssuer("nexus.trust", time.Minute, priv1)
	tok, _, _ := iss1.IssueToken("agent-1", "task-1", nil, time.Minute)
	if identity.TokenKeyID(tok) != iss1.KeyID() || iss1.KeyID() == "" {
		t.Fatalf("token kid = %q, want %q", identity.TokenKeyID(tok), iss1.KeyID())
	}

	// "Process 2" (restart): same key file, token still verifies.
	priv2, created, _ := keystore.LoadOrCreate(keyPath)
	iss2, _ := identity.NewIssuer("nexus.trust", time.Minute, priv2)
	v := identity.NewSPIFFEValidator(iss2.PublicKey(), "nexus.trust", nil)
	req := bearerReq(tok)
	if created {
		t.Fatal("key must not be regenerated on restart")
	}
	if err := v.Validate(context.Background(), metaFor(req, ""), req); err != nil {
		t.Fatalf("token must survive a restart: %v", err)
	}

	// Rotation: a brand-new key is current; the old one is retired.
	newPub, newPriv, _ := ed25519.GenerateKey(nil)
	issNew, _ := identity.NewIssuer("nexus.trust", time.Minute, newPriv)
	vNew := identity.NewSPIFFEValidator(newPub, "nexus.trust", nil)
	req = bearerReq(tok)
	if err := vNew.Validate(context.Background(), metaFor(req, ""), req); err == nil {
		t.Fatal("after rotation without retired keys, old tokens must be rejected (unknown kid)")
	}
	retired := keystore.PublicKeySet{}
	retired.Add(iss1.PublicKey())
	vNew.WithRetiredKeys(retired)
	req = bearerReq(tok)
	if err := vNew.Validate(context.Background(), metaFor(req, ""), req); err != nil {
		t.Fatalf("old token must verify via the retired key: %v", err)
	}
	tokNew, _, _ := issNew.IssueToken("agent-1", "task-1", nil, time.Minute)
	req = bearerReq(tokNew)
	if err := vNew.Validate(context.Background(), metaFor(req, ""), req); err != nil {
		t.Errorf("new key's tokens must verify: %v", err)
	}
}

func TestKidCannotSelectAForgedKey(t *testing.T) {
	iss := newTestIssuer(t, "nexus.trust")
	v := identity.NewSPIFFEValidator(iss.PublicKey(), "nexus.trust", nil)
	// Attacker signs with their own key but stamps the real kid... Sign
	// derives kid from the signing key, so forge by signing with another
	// issuer: kid is unknown -> rejected; signature wouldn't match anyway.
	other := newTestIssuer(t, "nexus.trust")
	tok, _, _ := other.IssueToken("agent-1", "task-1", nil, time.Minute)
	req := bearerReq(tok)
	if err := v.Validate(context.Background(), metaFor(req, ""), req); err == nil {
		t.Fatal("a token from a foreign key must be rejected")
	}
}

// The audit trail must name an agent that is refused, but only if the token
// really is theirs.
func TestValidator_RefusalsNameTheAgent(t *testing.T) {
	iss := newTestIssuer(t, "nexus.trust")
	revoked := identity.NewRevocationList()
	v := identity.NewSPIFFEValidator(iss.PublicKey(), "nexus.trust", nil).WithRevocations(revoked)

	refused := func(token, scope string) string {
		t.Helper()
		req := bearerReq(token)
		meta := metaFor(req, scope)
		if err := v.Validate(context.Background(), meta, req); err == nil {
			t.Fatal("the request must be refused")
		}
		return meta.VerifiedAgentID
	}

	token, claims, _ := iss.IssueToken("agent-1", "task-1", []string{"read"}, time.Minute)
	if got := refused(token, "delete"); got != "agent-1" {
		t.Errorf("missing scope: audited as %q, want agent-1", got)
	}
	revoked.Revoke(claims.JTI)
	if got := refused(token, "read"); got != "agent-1" {
		t.Errorf("revoked token: audited as %q, want agent-1", got)
	}
	forged, _, _ := newTestIssuer(t, "nexus.trust").IssueToken("agent-1", "task-1", []string{"read"}, time.Minute)
	if got := refused(forged, "read"); got != "" {
		t.Errorf("a forged token must not be pinned on %q", got)
	}
}
