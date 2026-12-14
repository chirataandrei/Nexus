package identity

// POST /nexus/identity/token: the only place a long-lived secret is
// sent. The agent trades it for a short-lived token.

import (
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"nexus-gateway/internal/httpjson"
)

type TokenRequest struct {
	AgentID string `json:"agent_id"`
	Secret  string `json:"secret"`
	TaskID  string `json:"task_id"`
	// Scopes defaults to all of the agent's allowed scopes; it can ask
	// for fewer, never more.
	Scopes     []string `json:"scopes,omitempty"`
	TTLSeconds int      `json:"ttl_seconds,omitempty"` // capped by the agent's max TTL
}

type TokenResponse struct {
	Token     string   `json:"token"`
	SpiffeID  string   `json:"spiffe_id"`
	Scopes    []string `json:"scopes"`
	IssuedAt  int64    `json:"issued_at"`
	ExpiresAt int64    `json:"expires_at"`
}

// TokenHandler serves POST /nexus/identity/token. suspension may be nil.
func TokenHandler(registry *Registry, issuer *Issuer, suspension SuspensionChecker, limits TokenLimits) http.HandlerFunc {
	if suspension == nil {
		suspension = NoopSuspensionChecker{}
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if !httpjson.RequireMethod(w, r, http.MethodPost) {
			return
		}

		// Before reading the body or hashing, so a blocked client is cheap.
		ip := clientIP(r)
		if blocked, wait := limits.PerIP.Blocked(ip); blocked {
			tooManyAttempts(w, ip, "", wait)
			return
		}

		var req TokenRequest
		if !httpjson.Decode(w, r, &req) {
			return
		}

		if req.AgentID == "" || req.Secret == "" || req.TaskID == "" {
			http.Error(w, "agent_id, secret, and task_id are required", http.StatusBadRequest)
			return
		}

		agentKey := req.AgentID + "|" + ip
		if blocked, wait := limits.PerAgent.Blocked(agentKey); blocked {
			tooManyAttempts(w, ip, req.AgentID, wait)
			return
		}

		// A suspended agent gets no new token, even with the right secret.
		if suspended, reason := suspension.IsSuspended(req.AgentID); suspended {
			slog.Warn("nexus.identity.token_denied_suspended",
				"event", "token_denied_suspended",
				"agent_id", req.AgentID,
				"reason", reason,
			)
			http.Error(w, "agent is suspended: "+reason, http.StatusForbidden)
			return
		}

		rec, err := registry.Authenticate(req.AgentID, req.Secret)
		if err != nil {
			limits.PerIP.Fail(ip)
			limits.PerAgent.Fail(agentKey)
			slog.Warn("nexus.identity.auth_failed",
				"event", "bootstrap_auth_failed",
				"agent_id", req.AgentID,
				"remote_addr", r.RemoteAddr,
			)
			http.Error(w, "authentication failed", http.StatusUnauthorized)
			return
		}

		limits.PerAgent.Reset(agentKey)

		scopes := req.Scopes
		if len(scopes) == 0 {
			scopes = rec.AllowedScopes
		}
		if err := rec.EnsureScopesAllowed(scopes); err != nil {
			slog.Warn("nexus.identity.scope_denied",
				"event", "bootstrap_scope_denied",
				"agent_id", req.AgentID,
				"requested_scopes", scopes,
				"allowed_scopes", rec.AllowedScopes,
			)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}

		ttl := time.Duration(req.TTLSeconds) * time.Second
		if maxTTL := rec.MaxTTL(registry.DefaultMaxTTL()); ttl <= 0 || ttl > maxTTL {
			ttl = maxTTL
		}

		token, claims, err := issuer.IssueToken(req.AgentID, req.TaskID, scopes, ttl)
		if err != nil {
			slog.Error("nexus.identity.issue_failed", "event", "token_issue_failed", "agent_id", req.AgentID, "error", err.Error())
			http.Error(w, "cannot issue token", http.StatusInternalServerError)
			return
		}

		slog.Info("nexus.identity.token_issued",
			"event", "token_issued",
			"agent_id", claims.AgentID,
			"task_id", claims.TaskID,
			"spiffe_id", claims.Subject,
			"scopes", claims.Scopes,
			"ttl_seconds", int(ttl.Seconds()),
			"jti", claims.JTI,
			"kid", issuer.KeyID(),
		)

		httpjson.Write(w, http.StatusOK, TokenResponse{
			Token:     token,
			SpiffeID:  claims.Subject,
			Scopes:    claims.Scopes,
			IssuedAt:  claims.IssuedAt,
			ExpiresAt: claims.ExpiresAt,
		})
	}
}

func tooManyAttempts(w http.ResponseWriter, ip, agentID string, wait time.Duration) {
	retry := int(wait.Seconds()) + 1
	slog.Warn("nexus.identity.token_rate_limited",
		"event", "token_rate_limited",
		"remote_ip", ip,
		"agent_id", agentID,
		"retry_after_seconds", retry,
	)
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	http.Error(w, "too many failed attempts, retry later", http.StatusTooManyRequests)
}
