package compliance_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"

	"nexus-gateway/internal/compliance"
)

func newTestChain(t *testing.T) (chain *compliance.Chain, path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "chain.jsonl")
	chain, err := compliance.OpenChain(path, 6)
	if err != nil {
		t.Fatalf("OpenChain failed: %v", err)
	}
	t.Cleanup(func() { chain.Close() })
	return chain, path
}

// hashOf computes a record's hash the way an attacker with the source
// code would. If it ever disagrees with the ledger, old files stop
// verifying.
func hashOf(rec compliance.Record) string {
	rec.Hash = ""
	raw, _ := json.Marshal(rec)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
