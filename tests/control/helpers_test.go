package control_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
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

func post(body string) *http.Request {
	return httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(body))
}
