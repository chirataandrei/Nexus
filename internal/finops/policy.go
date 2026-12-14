// Package finops enforces per-agent budgets on the request path: spend
// is read from each LLM response, and the next request is refused once
// the daily budget or the per-task token limit is used up.
//
// policy.go has the limits, tracker.go what was spent, enforcer.go the
// check before a request, recorder.go the metering after it.
package finops

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sync"
)

// AgentPolicy limits are off when 0. The day is a UTC calendar day.
type AgentPolicy struct {
	AgentID          string  `json:"agent_id"`
	DailyBudgetUSD   float64 `json:"daily_budget_usd"`
	MaxTokensPerTask int     `json:"max_tokens_per_task"` // stops a task stuck in a loop
	// MaxCostPerRequestUSD is reserved while a request is in flight, so
	// parallel requests can't overshoot the budget together.
	MaxCostPerRequestUSD float64 `json:"max_cost_per_request_usd"`
}

// FallbackMaxCostPerRequestUSD is reserved per request (capped at the
// daily budget) when a budgeted agent has no max_cost_per_request_usd.
// Without some reservation, a burst of parallel requests could overshoot
// the budget.
const FallbackMaxCostPerRequestUSD = 1.0

// effective fills in the fallback reservation.
func effective(p AgentPolicy) AgentPolicy {
	if p.DailyBudgetUSD > 0 && p.MaxCostPerRequestUSD <= 0 {
		p.MaxCostPerRequestUSD = math.Min(p.DailyBudgetUSD, FallbackMaxCostPerRequestUSD)
	}
	return p
}

type policiesFile struct {
	DefaultDailyBudgetUSD   float64       `json:"default_daily_budget_usd"`
	DefaultMaxTokensPerTask int           `json:"default_max_tokens_per_task"`
	DefaultMaxCostPerReqUSD float64       `json:"default_max_cost_per_request_usd"`
	Agents                  []AgentPolicy `json:"agents"`
}

type PolicyRegistry struct {
	defaults AgentPolicy // read-only after load

	mu     sync.RWMutex
	agents map[string]AgentPolicy
}

func LoadPolicyRegistry(path string) (*PolicyRegistry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("finops: cannot read policies %s: %w", path, err)
	}
	var f policiesFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("finops: invalid JSON in %s: %w", path, err)
	}

	r := &PolicyRegistry{
		defaults: AgentPolicy{
			DailyBudgetUSD:       f.DefaultDailyBudgetUSD,
			MaxTokensPerTask:     f.DefaultMaxTokensPerTask,
			MaxCostPerRequestUSD: f.DefaultMaxCostPerReqUSD,
		},
		agents: make(map[string]AgentPolicy, len(f.Agents)),
	}
	for _, p := range f.Agents {
		if p.AgentID == "" {
			return nil, fmt.Errorf("finops: policy without agent_id in %s", path)
		}
		r.agents[p.AgentID] = p
	}
	return r, nil
}

// For returns the agent's policy, or the defaults.
func (r *PolicyRegistry) For(agentID string) AgentPolicy {
	r.mu.RLock()
	p, ok := r.agents[agentID]
	r.mu.RUnlock()
	if !ok {
		p = r.defaults
		p.AgentID = agentID
	}
	return effective(p)
}

// Upsert changes a policy in memory only; a restart reloads the file.
func (r *PolicyRegistry) Upsert(p AgentPolicy) error {
	if p.AgentID == "" {
		return fmt.Errorf("finops: agent_id is required for a policy")
	}
	if p.DailyBudgetUSD < 0 || p.MaxTokensPerTask < 0 || p.MaxCostPerRequestUSD < 0 {
		return fmt.Errorf("finops: policy values cannot be negative")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.agents[p.AgentID] = p
	return nil
}

// Defaults are the values from the file, before effective() fills in a
// reservation.
func (r *PolicyRegistry) Defaults() AgentPolicy { return r.defaults }

// Agents returns the explicit per-agent policies.
func (r *PolicyRegistry) Agents() []AgentPolicy {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]AgentPolicy, 0, len(r.agents))
	for _, p := range r.agents {
		out = append(out, p)
	}
	return out
}
