package identity_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nexus-gateway/internal/identity"
)

// accepts reports whether an agent registered with storedHash can log in
// with secret.
func accepts(t *testing.T, agentID, secret, storedHash string) bool {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"agents": []identity.AgentRecord{{AgentID: agentID, SecretHash: storedHash}}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "agents.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := identity.LoadRegistry(path, time.Minute)
	if err != nil {
		t.Fatalf("LoadRegistry with hash %q: %v", storedHash, err)
	}
	_, err = reg.Authenticate(agentID, secret)
	return err == nil
}

func TestSecretHash_PBKDF2RoundTrip(t *testing.T) {
	h := identity.HashSecret("agent-1", "s3cret")
	if !strings.HasPrefix(h, "pbkdf2-sha256$600000$") {
		t.Fatalf("new hashes must use PBKDF2 with 600k iterations, got %q", h)
	}
	if !accepts(t, "agent-1", "s3cret", h) {
		t.Error("correct secret rejected")
	}
	if accepts(t, "agent-1", "wrong", h) || accepts(t, "agent-2", "s3cret", h) {
		t.Error("wrong secret or other agent accepted")
	}
	if identity.HashSecret("agent-1", "s3cret") == h {
		t.Error("two hashes of the same secret must differ (random salt)")
	}
}

func TestSecretHash_KnownHash(t *testing.T) {
	if !accepts(t, "agent-1", "correct-secret", correctSecretHash) {
		t.Error("a hash made by another PBKDF2 implementation must verify")
	}
}

func TestSecretHash_LegacyStillVerifies(t *testing.T) {
	sum := sha256.Sum256([]byte("agent-1:old"))
	h := hex.EncodeToString(sum[:])
	if !accepts(t, "agent-1", "old", h) || accepts(t, "agent-1", "x", h) {
		t.Error("legacy sha256 hashes must keep verifying")
	}
}

func TestSecretHash_MalformedNeverVerifies(t *testing.T) {
	for _, h := range []string{
		"pbkdf2-sha256$", "pbkdf2-sha256$abc$x$y", "pbkdf2-sha256$0$AA$AA",
		"pbkdf2-sha256$99999999999$AA$AA", "pbkdf2-sha256$1000$$", "pbkdf2-sha256$1000$AA",
	} {
		if accepts(t, "a", "b", h) {
			t.Errorf("%q must not verify", h)
		}
	}
}
