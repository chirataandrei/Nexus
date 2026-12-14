package finops

import (
	"fmt"
	"maps"
	"sync"
	"time"
)

type agentState struct {
	day         string // UTC, "2006-01-02"
	spentUSD    float64
	reservedUSD float64        // held by requests in flight
	taskTokens  map[string]int // task_id -> tokens
}

// Tracker keeps today's spend in memory. It resets per agent when the UTC day
// changes. Several gateway instances would need a shared store.
type Tracker struct {
	mu     sync.Mutex
	agents map[string]*agentState
	// Now is the clock. Change it only before first use.
	Now func() time.Time
}

func NewTracker() *Tracker {
	return &Tracker{
		agents: make(map[string]*agentState),
		Now:    time.Now,
	}
}

// ensureFreshLocked returns today's state for the agent. Hold t.mu.
func (t *Tracker) ensureFreshLocked(agentID string) *agentState {
	today := t.Now().UTC().Format("2006-01-02")
	st, ok := t.agents[agentID]
	if !ok || st.day != today {
		st = &agentState{day: today, taskTokens: make(map[string]int)}
		t.agents[agentID] = st
	}
	return st
}

// budgetEpsilon absorbs float error (ten times 0.1 isn't exactly 1.0).
const budgetEpsilon = 1e-9

// Authorize fails if the daily budget or the task's token limit is used
// up. Otherwise it may reserve MaxCostPerRequestUSD, which the caller
// must give back with Release.
func (t *Tracker) Authorize(agentID, taskID string, policy AgentPolicy) (reservedUSD float64, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	st := t.ensureFreshLocked(agentID)

	if policy.DailyBudgetUSD > 0 && st.spentUSD+st.reservedUSD >= policy.DailyBudgetUSD-budgetEpsilon {
		return 0, fmt.Errorf(
			"finops: daily budget exhausted for agent %q ($%.4f spent + $%.4f in flight of $%.2f today)",
			agentID, st.spentUSD, st.reservedUSD, policy.DailyBudgetUSD,
		)
	}

	if used := st.taskTokens[taskID]; policy.MaxTokensPerTask > 0 && used >= policy.MaxTokensPerTask {
		return 0, fmt.Errorf("finops: task token limit reached (agent %q, task %q: %d of %d tokens)",
			agentID, taskID, used, policy.MaxTokensPerTask)
	}

	if policy.DailyBudgetUSD > 0 && policy.MaxCostPerRequestUSD > 0 {
		st.reservedUSD += policy.MaxCostPerRequestUSD
		return policy.MaxCostPerRequestUSD, nil
	}
	return 0, nil
}

func (t *Tracker) Release(agentID string, reservedUSD float64) {
	if reservedUSD <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.agents[agentID]; ok {
		st.reservedUSD -= reservedUSD
		if st.reservedUSD < budgetEpsilon {
			st.reservedUSD = 0
		}
	}
}

func (t *Tracker) RecordSpend(agentID, taskID string, tokens int, costUSD float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.ensureFreshLocked(agentID)
	st.spentUSD += costUSD
	st.taskTokens[taskID] += tokens
}

// Spent returns what the agent has spent on the day of its last request.
func (t *Tracker) Spent(agentID string) float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.agents[agentID]; ok {
		return st.spentUSD
	}
	return 0
}

type AgentUsageSnapshot struct {
	AgentID    string         `json:"agent_id"`
	Date       string         `json:"date"`
	SpentUSD   float64        `json:"spent_usd"`
	TaskTokens map[string]int `json:"task_tokens"`
}

func (t *Tracker) Snapshot() []AgentUsageSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]AgentUsageSnapshot, 0, len(t.agents))
	for agentID, st := range t.agents {
		out = append(out, AgentUsageSnapshot{
			AgentID:    agentID,
			Date:       st.day,
			SpentUSD:   st.spentUSD,
			TaskTokens: maps.Clone(st.taskTokens),
		})
	}
	return out
}
