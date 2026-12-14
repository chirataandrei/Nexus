package identity_test

import (
	"context"
	"testing"
	"time"

	"nexus-gateway/internal/identity"
)

func TestRevokedTokenIsRejectedImmediately(t *testing.T) {
	iss := newTestIssuer(t, "nexus.trust")
	rl := identity.NewRevocationList()
	v := identity.NewSPIFFEValidator(iss.PublicKey(), "nexus.trust", nil).WithRevocations(rl)

	tok, claims, _ := iss.IssueToken("agent-1", "task-1", []string{"s"}, time.Minute)
	req := bearerReq(tok)
	if err := v.Validate(context.Background(), metaFor(req, ""), req); err != nil {
		t.Fatalf("token should be valid before revocation: %v", err)
	}

	rl.Revoke(claims.JTI)
	req = bearerReq(tok)
	if err := v.Validate(context.Background(), metaFor(req, ""), req); err == nil {
		t.Fatal("a revoked token must be rejected")
	}

	// A different token for the same agent is unaffected.
	tok2, _, _ := iss.IssueToken("agent-1", "task-1", []string{"s"}, time.Minute)
	req = bearerReq(tok2)
	if err := v.Validate(context.Background(), metaFor(req, ""), req); err != nil {
		t.Errorf("revocation must be per-jti, got: %v", err)
	}
}

func TestRevocationList_RestoreRevoked(t *testing.T) {
	l := identity.NewRevocationList()
	l.RestoreRevoked("recent", time.Now().Add(-time.Hour))
	l.RestoreRevoked("ancient", time.Now().Add(-48*time.Hour)) // token expired long ago
	if !l.IsRevoked("recent") {
		t.Error("a recent revocation must be restored")
	}
	if l.IsRevoked("ancient") {
		t.Error("an expired token's revocation need not be kept")
	}
}
