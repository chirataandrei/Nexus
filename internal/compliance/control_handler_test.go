package compliance

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func newTestChain(t *testing.T) *Chain {
	t.Helper()
	path := filepath.Join(t.TempDir(), "chain.jsonl")
	c, err := OpenChain(path, 6)
	if err != nil {
		t.Fatalf("OpenChain failed: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestSuspendHandler_SuspendsAndLogsToChain(t *testing.T) {
	registry := NewSuspensionRegistry()
	chain := newTestChain(t)
	handler := SuspendHandler(registry, chain)

	payload := `{"agent_id":"agent-1","reason":"hallucination detected","operator":"andrei"}`
	req := httptest.NewRequest(http.MethodPost, "/nexus/control/suspend", strings.NewReader(payload))
	rec := httptest.NewRecorder()
	handler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if suspended, _ := registry.IsSuspended("agent-1"); !suspended {
		t.Error("the agent should be suspended after the call")
	}

	n, err := VerifyChain(chain.path)
	if err != nil || n != 1 {
		t.Errorf("the suspension should be logged to the chain: n=%d err=%v", n, err)
	}
}

func TestSuspendHandler_RejectsMissingFields(t *testing.T) {
	handler := SuspendHandler(NewSuspensionRegistry(), newTestChain(t))
	req := httptest.NewRequest(http.MethodPost, "/nexus/control/suspend", bytes.NewReader([]byte(`{"agent_id":"agent-1"}`)))
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (missing reason)", rec.Code)
	}
}

func TestResumeHandler_ResumesAndLogsToChain(t *testing.T) {
	registry := NewSuspensionRegistry()
	registry.Suspend("agent-1", "reason", "op")
	chain := newTestChain(t)
	handler := ResumeHandler(registry, chain)

	payload := `{"agent_id":"agent-1","operator":"andrei"}`
	req := httptest.NewRequest(http.MethodPost, "/nexus/control/resume", strings.NewReader(payload))
	rec := httptest.NewRecorder()
	handler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if suspended, _ := registry.IsSuspended("agent-1"); suspended {
		t.Error("the agent should no longer be suspended")
	}
}

func TestSuspendedListHandler_ReturnsCurrentList(t *testing.T) {
	registry := NewSuspensionRegistry()
	registry.Suspend("agent-1", "m", "op")
	handler := SuspendedListHandler(registry)

	req := httptest.NewRequest(http.MethodGet, "/nexus/control/suspended", nil)
	rec := httptest.NewRecorder()
	handler(rec, req)

	var list []SuspensionRecord
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(list) != 1 || list[0].AgentID != "agent-1" {
		t.Errorf("wrong list: %+v", list)
	}
}

func TestVerifyHandler_ReportsOKForFreshChain(t *testing.T) {
	chain := newTestChain(t)
	chain.Append(Record{Event: "request_received"})

	handler := VerifyHandler(chain)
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

func TestResumeHandler_ReportsFailedLedgerWrite(t *testing.T) {
	chain := newTestChain(t)
	chain.file.Close()
	rec := httptest.NewRecorder()
	ResumeHandler(NewSuspensionRegistry(), chain)(rec, httptest.NewRequest(http.MethodPost, "/nexus/control/resume", strings.NewReader(`{"agent_id":"agent-1"}`)))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), `"persisted":false`) {
		t.Errorf("status = %d, body = %s; want 500 with persisted:false", rec.Code, rec.Body)
	}
}
