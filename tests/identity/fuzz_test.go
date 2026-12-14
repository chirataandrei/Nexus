package identity_test

import (
	"crypto/ed25519"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"nexus-gateway/internal/identity"
)

// FuzzVerify: arbitrary token strings must never panic or be accepted
// unless they are exactly a token signed by the key.
func FuzzVerify(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	good, _ := identity.Sign(priv, identity.Claims{Subject: "spiffe://x/agent/a/task/t", ExpiresAt: time.Now().Add(time.Hour).Unix(), AgentID: "a", TaskID: "t"})
	f.Add(good)
	f.Add("a.b.c")
	f.Add("..")
	f.Add("")
	f.Add(good + ".extra")
	f.Fuzz(func(t *testing.T, token string) {
		_, err := identity.Verify(pub, token)
		if err == nil && token != good {
			t.Fatalf("accepted a token that was never issued: %q", token)
		}
		_ = identity.TokenKeyID(token)
	})
}

// FuzzVerifySecret: a malformed stored hash must never panic, never
// verify, and never impose unbounded work.
func FuzzVerifySecret(f *testing.F) {
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil))) // one warning per legacy hash
	f.Add("pbkdf2-sha256$1000$AA$AA")
	f.Add("pbkdf2-sha256$99999999$AA$AA")
	f.Add("pbkdf2-sha256$")
	f.Add("deadbeef")
	f.Fuzz(func(t *testing.T, stored string) {
		if stored == "" {
			t.Skip("rejected when the registry is loaded")
		}
		if parts := strings.Split(stored, "$"); len(parts) == 4 {
			if iter, err := strconv.Atoi(parts[1]); err == nil && iter > 20_000 && iter <= 10_000_000 {
				t.Skip("valid but expensive")
			}
		}
		_ = accepts(t, "agent", "secret", stored)
	})
}
