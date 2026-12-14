package keystore_test

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"nexus-gateway/internal/keystore"
)

func TestLoadOrCreate_PersistsAcrossRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "k.json")
	k1, created, err := keystore.LoadOrCreate(path)
	if err != nil || !created {
		t.Fatalf("first call: created=%v err=%v", created, err)
	}
	k2, created, err := keystore.LoadOrCreate(path)
	if err != nil || created {
		t.Fatalf("second call: created=%v err=%v", created, err)
	}
	if string(k1) != string(k2) {
		t.Error("the key changed between loads")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("key file mode = %v, want 0600", fi.Mode().Perm())
	}
}

func TestLoadOrCreate_RejectsEditedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.json")
	if _, _, err := keystore.LoadOrCreate(path); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	var f map[string]string
	_ = json.Unmarshal(raw, &f)
	f["kid"] = "deadbeefdeadbeef"
	edited, _ := json.Marshal(f)
	_ = os.WriteFile(path, edited, 0o600)
	if _, _, err := keystore.LoadOrCreate(path); err == nil {
		t.Error("a key file with a mismatched kid must be rejected")
	}
}

func TestPublicKeySet_RoundTrip(t *testing.T) {
	priv, _, _ := keystore.LoadOrCreate(filepath.Join(t.TempDir(), "k.json"))
	pub := priv.Public().(ed25519.PublicKey)

	p := filepath.Join(t.TempDir(), "retired.json")
	body := `{"` + keystore.KeyID(pub) + `":"` + keystore.EncodePublic(pub) + `"}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := keystore.LoadPublicKeys(p)
	if err != nil || !set[keystore.KeyID(pub)].Equal(pub) {
		t.Fatalf("LoadPublicKeys: %v %v", set, err)
	}

	bad := `{"0000000000000000":"` + keystore.EncodePublic(pub) + `"}`
	_ = os.WriteFile(p, []byte(bad), 0o600)
	if _, err := keystore.LoadPublicKeys(p); err == nil {
		t.Error("a kid that doesn't match its key must be rejected")
	}
}
