package finops

import (
	_ "embed"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"nexus-gateway/internal/httpjson"
)

//go:embed dashboard.html
var dashboardHTML []byte

// UsageEntry is one row of the dashboard: policy plus today's usage.
type UsageEntry struct {
	AgentID          string         `json:"agent_id"`
	DailyBudgetUSD   float64        `json:"daily_budget_usd"`
	MaxTokensPerTask int            `json:"max_tokens_per_task"`
	SpentUSDToday    float64        `json:"spent_usd_today"`
	Date             string         `json:"date,omitempty"`
	TaskTokens       map[string]int `json:"task_tokens,omitempty"`
}

// UsageHandler serves GET /nexus/finops/usage for every agent with a
// policy or with usage today.
func UsageHandler(tracker *Tracker, policies *PolicyRegistry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !httpjson.RequireMethod(w, r, http.MethodGet) {
			return
		}

		byAgent := map[string]*UsageEntry{}
		entry := func(agentID string) *UsageEntry {
			if e, ok := byAgent[agentID]; ok {
				return e
			}
			p := policies.For(agentID)
			e := &UsageEntry{AgentID: agentID, DailyBudgetUSD: p.DailyBudgetUSD, MaxTokensPerTask: p.MaxTokensPerTask}
			byAgent[agentID] = e
			return e
		}
		for _, p := range policies.Agents() {
			entry(p.AgentID)
		}
		for _, s := range tracker.Snapshot() {
			e := entry(s.AgentID)
			e.SpentUSDToday, e.Date, e.TaskTokens = s.SpentUSD, s.Date, s.TaskTokens
		}

		entries := make([]UsageEntry, 0, len(byAgent))
		for _, e := range byAgent {
			entries = append(entries, *e)
		}
		slices.SortFunc(entries, func(a, b UsageEntry) int { return strings.Compare(a.AgentID, b.AgentID) })

		httpjson.Write(w, http.StatusOK, entries)
	}
}

type policiesResponse struct {
	Default AgentPolicy   `json:"default"`
	Agents  []AgentPolicy `json:"agents"`
}

// PoliciesHandler serves GET and POST /nexus/finops/policies.
func PoliciesHandler(policies *PolicyRegistry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			httpjson.Write(w, http.StatusOK, policiesResponse{Default: policies.Defaults(), Agents: policies.Agents()})

		case http.MethodPost:
			var p AgentPolicy
			if !httpjson.Decode(w, r, &p) {
				return
			}
			if err := policies.Upsert(p); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			slog.Info("nexus.finops.policy_updated",
				"event", "policy_updated",
				"agent_id", p.AgentID,
				"daily_budget_usd", p.DailyBudgetUSD,
				"max_tokens_per_task", p.MaxTokensPerTask,
			)
			httpjson.Write(w, http.StatusOK, p)

		default:
			http.Error(w, "method not allowed, use GET or POST", http.StatusMethodNotAllowed)
		}
	}
}

// DashboardHandler serves a single static page. It calls the admin API
// with a token pasted by the user, so the page itself is public.
func DashboardHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !httpjson.RequireMethod(w, r, http.MethodGet) {
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(dashboardHTML)
	}
}
