package control_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"nexus-gateway/internal/compliance"
	"nexus-gateway/internal/control"
)

func TestSuspendHandler_SuspendsAndLogsToChain(t *testing.T) {
	registry := control.NewSuspensionRegistry()
	chain, path := newTestChain(t)
	handler := control.SuspendHandler(registry, chain)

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

	n, err := compliance.VerifyChain(path)
	if err != nil || n != 1 {
		t.Errorf("the suspension should be logged to the chain: n=%d err=%v", n, err)
	}
}

func TestSuspendHandler_RejectsMissingFields(t *testing.T) {
	chain, _ := newTestChain(t)
	handler := control.SuspendHandler(control.NewSuspensionRegistry(), chain)
	req := httptest.NewRequest(http.MethodPost, "/nexus/control/suspend", strings.NewReader(`{"agent_id":"agent-1"}`))
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (missing reason)", rec.Code)
	}
}

func TestResumeHandler_ResumesAndLogsToChain(t *testing.T) {
	registry := control.NewSuspensionRegistry()
	registry.Suspend("agent-1", "reason", "op")
	chain, _ := newTestChain(t)
	handler := control.ResumeHandler(registry, chain)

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
	registry := control.NewSuspensionRegistry()
	registry.Suspend("agent-1", "m", "op")
	handler := control.SuspendedListHandler(registry)

	req := httptest.NewRequest(http.MethodGet, "/nexus/control/suspended", nil)
	rec := httptest.NewRecorder()
	handler(rec, req)

	var list []control.SuspensionRecord
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(list) != 1 || list[0].AgentID != "agent-1" {
		t.Errorf("wrong list: %+v", list)
	}
}

func TestResumeHandler_ReportsFailedLedgerWrite(t *testing.T) {
	chain, _ := newTestChain(t)
	chain.Close() // every Append now fails
	rec := httptest.NewRecorder()
	control.ResumeHandler(control.NewSuspensionRegistry(), chain)(rec, httptest.NewRequest(http.MethodPost, "/nexus/control/resume", strings.NewReader(`{"agent_id":"agent-1"}`)))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), `"persisted":false`) {
		t.Errorf("status = %d, body = %s; want 500 with persisted:false", rec.Code, rec.Body)
	}
}

func TestRevokeHandler(t *testing.T) {
	c, path := newTestChain(t)
	r := &fakeRevoker{}
	h := control.RevokeHandler(r, c)
	do := func(body string) int {
		rec := httptest.NewRecorder()
		h(rec, post(body))
		return rec.Code
	}
	if code := do(`{"jti":"abc"}`); code != 400 {
		t.Errorf("missing reason: %d", code)
	}
	if code := do(`{"jti":"abc","reason":"stolen","operator":"op"}`); code != 200 || !r.got["abc"] {
		t.Errorf("revoke: code=%d revoked=%v", code, r.got)
	}
	var last compliance.Record
	if err := compliance.ReadRecords(path, func(rec compliance.Record) error { last = rec; return nil }); err != nil {
		t.Fatal(err)
	}
	if last.Event != "token_revoked" || last.JTI != "abc" {
		t.Errorf("ledger record = %+v", last)
	}
}

type fakeRevoker struct{ got map[string]bool }

func (f *fakeRevoker) Revoke(jti string) {
	if f.got == nil {
		f.got = map[string]bool{}
	}
	f.got[jti] = true
}
