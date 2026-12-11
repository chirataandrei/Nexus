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

// Ledger tracks spend in memory. It resets per agent when the UTC day
// changes. Several gateway instances would need a shared store.
type Ledger struct {
	mu     sync.Mutex
	agents map[string]*agentState
	now    func() time.Time
}

func NewLedger() *Ledger {
	return &Ledger{
		agents: make(map[string]*agentState),
		now:    time.Now,
	}
}

// ensureFreshLocked returns today's state for the agent. Hold l.mu.
func (l *Ledger) ensureFreshLocked(agentID string) *agentState {
	today := l.now().UTC().Format("2006-01-02")
	st, ok := l.agents[agentID]
	if !ok || st.day != today {
		st = &agentState{day: today, taskTokens: make(map[string]int)}
		l.agents[agentID] = st
	}
	return st
}

// budgetEpsilon absorbs float error (ten times 0.1 isn't exactly 1.0).
const budgetEpsilon = 1e-9

// Authorize fails if the daily budget or the task's token limit is used
// up. Otherwise it may reserve MaxCostPerRequestUSD, which the caller
// must give back with Release.
func (l *Ledger) Authorize(agentID, taskID string, policy AgentPolicy) (reservedUSD float64, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	st := l.ensureFreshLocked(agentID)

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

func (l *Ledger) Release(agentID string, reservedUSD float64) {
	if reservedUSD <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if st, ok := l.agents[agentID]; ok {
		st.reservedUSD -= reservedUSD
		if st.reservedUSD < budgetEpsilon {
			st.reservedUSD = 0
		}
	}
}

func (l *Ledger) RecordSpend(agentID, taskID string, tokens int, costUSD float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.ensureFreshLocked(agentID)
	st.spentUSD += costUSD
	st.taskTokens[taskID] += tokens
}

// Spent returns what the agent has spent on the day of its last request.
func (l *Ledger) Spent(agentID string) float64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if st, ok := l.agents[agentID]; ok {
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

func (l *Ledger) Snapshot() []AgentUsageSnapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]AgentUsageSnapshot, 0, len(l.agents))
	for agentID, st := range l.agents {
		out = append(out, AgentUsageSnapshot{
			AgentID:    agentID,
			Date:       st.day,
			SpentUSD:   st.spentUSD,
			TaskTokens: maps.Clone(st.taskTokens),
		})
	}
	return out
}
