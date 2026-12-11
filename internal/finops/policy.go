package finops

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sync"
)

// FallbackMaxCostPerRequestUSD is reserved per request (capped at the
// daily budget) when a budgeted agent has no max_cost_per_request_usd.
// Without some reservation, a burst of parallel requests could overshoot
// the budget.
const FallbackMaxCostPerRequestUSD = 1.0

func effective(p AgentPolicy) AgentPolicy {
	if p.DailyBudgetUSD > 0 && p.MaxCostPerRequestUSD <= 0 {
		p.MaxCostPerRequestUSD = math.Min(p.DailyBudgetUSD, FallbackMaxCostPerRequestUSD)
	}
	return p
}

// AgentPolicy limits are off when 0. The day is a UTC calendar day.
type AgentPolicy struct {
	AgentID          string  `json:"agent_id"`
	DailyBudgetUSD   float64 `json:"daily_budget_usd"`
	MaxTokensPerTask int     `json:"max_tokens_per_task"` // stops a task stuck in a loop
	// MaxCostPerRequestUSD is reserved while a request is in flight, so
	// parallel requests can't overshoot the budget together.
	MaxCostPerRequestUSD float64 `json:"max_cost_per_request_usd"`
}

type policiesFile struct {
	DefaultDailyBudgetUSD   float64       `json:"default_daily_budget_usd"`
	DefaultMaxTokensPerTask int           `json:"default_max_tokens_per_task"`
	DefaultMaxCostPerReqUSD float64       `json:"default_max_cost_per_request_usd"`
	Agents                  []AgentPolicy `json:"agents"`
}

type PolicyRegistry struct {
	mu                      sync.RWMutex
	defaultDailyBudgetUSD   float64
	defaultMaxTokensPerTask int
	defaultMaxCostPerReqUSD float64
	agents                  map[string]AgentPolicy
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
		defaultDailyBudgetUSD:   f.DefaultDailyBudgetUSD,
		defaultMaxTokensPerTask: f.DefaultMaxTokensPerTask,
		defaultMaxCostPerReqUSD: f.DefaultMaxCostPerReqUSD,
		agents:                  make(map[string]AgentPolicy, len(f.Agents)),
	}
	for _, p := range f.Agents {
		if p.AgentID == "" {
			return nil, fmt.Errorf("finops: policy without agent_id in %s", path)
		}
		r.agents[p.AgentID] = p
	}
	return r, nil
}

// For returns the agent's policy, or one built from the defaults.
func (r *PolicyRegistry) For(agentID string) AgentPolicy {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if p, ok := r.agents[agentID]; ok {
		return effective(p)
	}
	return effective(AgentPolicy{
		AgentID:              agentID,
		DailyBudgetUSD:       r.defaultDailyBudgetUSD,
		MaxTokensPerTask:     r.defaultMaxTokensPerTask,
		MaxCostPerRequestUSD: r.defaultMaxCostPerReqUSD,
	})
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

func (r *PolicyRegistry) DefaultMaxCostPerRequestUSD() float64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.defaultMaxCostPerReqUSD
}

func (r *PolicyRegistry) All() (defaults AgentPolicy, agents []AgentPolicy) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	defaults = AgentPolicy{DailyBudgetUSD: r.defaultDailyBudgetUSD, MaxTokensPerTask: r.defaultMaxTokensPerTask, MaxCostPerRequestUSD: r.defaultMaxCostPerReqUSD}
	agents = make([]AgentPolicy, 0, len(r.agents))
	for _, p := range r.agents {
		agents = append(agents, p)
	}
	return defaults, agents
}
