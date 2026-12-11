package compliance

// Operator endpoints: suspend/resume an agent, revoke a token, verify the
// ledger. Each action is itself written to the ledger.

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"

	"nexus-gateway/internal/keystore"
)

const maxControlRequestBytes = 1 << 16

// decodePost rejects non-POST requests and decodes the JSON body into v.
func decodePost(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed, use POST", http.StatusMethodNotAllowed)
		return false
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxControlRequestBytes)).Decode(v); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// appendControl writes an operator action to the ledger and reports
// whether it was persisted.
func appendControl(chain *Chain, rec Record) bool {
	if _, err := chain.Append(rec); err != nil {
		slog.Error("nexus.compliance.chain_write_failed", "event", "chain_write_failed", "context", rec.Event, "error", err.Error())
		return false
	}
	return true
}

// notPersisted reports an action that is active in memory but missing
// from the ledger, so it won't survive a restart.
func notPersisted(w http.ResponseWriter, body map[string]any) {
	body["persisted"] = false
	body["error"] = "applied in memory but the ledger write failed; it will not survive a restart"
	writeJSON(w, http.StatusInternalServerError, body)
}

// SuspendHandler serves POST /nexus/control/suspend.
func SuspendHandler(registry *SuspensionRegistry, chain *Chain) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			AgentID  string `json:"agent_id"`
			Reason   string `json:"reason"`
			Operator string `json:"operator,omitempty"`
		}
		if !decodePost(w, r, &req) {
			return
		}
		if req.AgentID == "" || req.Reason == "" {
			http.Error(w, "agent_id and reason are required", http.StatusBadRequest)
			return
		}

		// Suspend first: the agent is blocked even if the ledger write fails.
		rec := registry.Suspend(req.AgentID, req.Reason, req.Operator)
		ok := appendControl(chain, Record{
			Event:            "agent_suspended",
			VerifiedAgentID:  req.AgentID,
			Decision:         "suspended",
			SuspensionReason: req.Reason,
			Operator:         req.Operator,
		})
		slog.Warn("nexus.control.agent_suspended", "event", "agent_suspended", "agent_id", req.AgentID, "reason", req.Reason, "operator", req.Operator)

		if !ok {
			notPersisted(w, map[string]any{"agent_id": req.AgentID, "suspended": true})
			return
		}
		writeJSON(w, http.StatusOK, rec)
	}
}

// ResumeHandler serves POST /nexus/control/resume.
func ResumeHandler(registry *SuspensionRegistry, chain *Chain) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			AgentID  string `json:"agent_id"`
			Operator string `json:"operator,omitempty"`
		}
		if !decodePost(w, r, &req) {
			return
		}
		if req.AgentID == "" {
			http.Error(w, "agent_id is required", http.StatusBadRequest)
			return
		}

		wasSuspended := registry.Resume(req.AgentID)
		appendControl(chain, Record{
			Event:           "agent_resumed",
			VerifiedAgentID: req.AgentID,
			Decision:        "resumed",
			Operator:        req.Operator,
		})
		slog.Info("nexus.control.agent_resumed", "event", "agent_resumed", "agent_id", req.AgentID, "operator", req.Operator, "was_suspended", wasSuspended)

		writeJSON(w, http.StatusOK, map[string]any{"agent_id": req.AgentID, "was_suspended": wasSuspended})
	}
}

// SuspendedListHandler serves GET /nexus/control/suspended.
func SuspendedListHandler(registry *SuspensionRegistry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed, use GET", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, registry.List())
	}
}

// TokenRevoker is implemented by identity.RevocationList.
type TokenRevoker interface {
	Revoke(jti string)
}

// RevokeHandler serves POST /nexus/control/revoke, which blocks a single
// token by jti without suspending the agent.
func RevokeHandler(revoker TokenRevoker, chain *Chain) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JTI      string `json:"jti"`
			Reason   string `json:"reason"`
			Operator string `json:"operator,omitempty"`
		}
		if !decodePost(w, r, &req) {
			return
		}
		if req.JTI == "" || req.Reason == "" {
			http.Error(w, "jti and reason are required", http.StatusBadRequest)
			return
		}

		revoker.Revoke(req.JTI)
		ok := appendControl(chain, Record{
			Event:            "token_revoked",
			JTI:              req.JTI,
			Decision:         "revoked",
			SuspensionReason: req.Reason,
			Operator:         req.Operator,
		})
		slog.Warn("nexus.control.token_revoked", "event", "token_revoked", "jti", req.JTI, "reason", req.Reason, "operator", req.Operator)

		body := map[string]any{"jti": req.JTI, "revoked": true}
		if !ok {
			notPersisted(w, body)
			return
		}
		writeJSON(w, http.StatusOK, body)
	}
}

// VerifyHandler serves GET /nexus/compliance/verify. With anchorPath set
// it also checks the signed anchors, which is what catches a full rewrite.
func VerifyHandler(path, anchorPath string, keys keystore.PublicKeySet) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed, use GET", http.StatusMethodNotAllowed)
			return
		}
		n, err := VerifyChain(path)
		anchored := 0
		if err == nil && anchorPath != "" {
			var anchors []Anchor
			anchors, err = VerifyAnchors(path, anchorPath, keys)
			anchored = len(anchors)
		}
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "verified_records": n, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "verified_records": n, "verified_anchors": anchored})
	}
}
