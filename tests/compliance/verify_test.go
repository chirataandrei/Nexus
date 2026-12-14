package compliance_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"nexus-gateway/internal/compliance"
)

func TestVerifyHandler_ReportsOKForFreshChain(t *testing.T) {
	chain, _ := newTestChain(t)
	chain.Append(compliance.Record{Event: "request_received"})

	handler := compliance.VerifyHandler(chain)
	req := httptest.NewRequest(http.MethodGet, "/nexus/compliance/verify", nil)
	rec := httptest.NewRecorder()
	handler(rec, req)

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if resp["ok"] != true {
		t.Errorf("ok = %v, want true", resp["ok"])
	}
}
