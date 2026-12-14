package finops_test

import (
	"os"
	"path/filepath"
	"testing"

	"nexus-gateway/internal/finops"
)

func writeTempPoliciesFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "finops_policies.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("cannot write temp file: %v", err)
	}
	return path
}

func TestLoadPolicyRegistry_ValidFile(t *testing.T) {
	path := writeTempPoliciesFile(t, `{
		"default_daily_budget_usd": 2.5,
		"default_max_tokens_per_task": 10000,
		"agents": [
			{"agent_id": "agent-1", "daily_budget_usd": 5.0, "max_tokens_per_task": 20000}
		]
	}`)

	reg, err := finops.LoadPolicyRegistry(path)
	if err != nil {
		t.Fatalf("LoadPolicyRegistry failed: %v", err)
	}

	p1 := reg.For("agent-1")
	if p1.DailyBudgetUSD != 5.0 || p1.MaxTokensPerTask != 20000 {
		t.Errorf("explicit policy read incorrectly: %+v", p1)
	}

	p2 := reg.For("unknown-agent")
	if p2.DailyBudgetUSD != 2.5 || p2.MaxTokensPerTask != 10000 {
		t.Errorf("the default policy should apply to an agent without its own policy: %+v", p2)
	}
}

func TestPolicyRegistry_Upsert(t *testing.T) {
	path := writeTempPoliciesFile(t, `{"agents": []}`)
	reg, err := finops.LoadPolicyRegistry(path)
	if err != nil {
		t.Fatalf("LoadPolicyRegistry failed: %v", err)
	}

	if err := reg.Upsert(finops.AgentPolicy{AgentID: "new-agent", DailyBudgetUSD: 3.0}); err != nil {
		t.Fatalf("Upsert failed: %v", err)
	}
	got := reg.For("new-agent")
	if got.DailyBudgetUSD != 3.0 {
		t.Errorf("Upsert wasn't reflected: %+v", got)
	}
}

func TestPolicyRegistry_UpsertRejectsInvalid(t *testing.T) {
	path := writeTempPoliciesFile(t, `{"agents": []}`)
	reg, err := finops.LoadPolicyRegistry(path)
	if err != nil {
		t.Fatalf("LoadPolicyRegistry failed: %v", err)
	}

	if err := reg.Upsert(finops.AgentPolicy{AgentID: ""}); err == nil {
		t.Error("Upsert should reject a policy without agent_id")
	}
	if err := reg.Upsert(finops.AgentPolicy{AgentID: "x", DailyBudgetUSD: -1}); err == nil {
		t.Error("Upsert should reject a negative budget")
	}
}

func TestLoadPolicyRegistry_RejectsMissingAgentID(t *testing.T) {
	path := writeTempPoliciesFile(t, `{"agents": [{"daily_budget_usd": 1.0}]}`)
	if _, err := finops.LoadPolicyRegistry(path); err == nil {
		t.Error("LoadPolicyRegistry should reject a policy without agent_id")
	}
}

// A budgeted agent with no max_cost_per_request_usd must still be protected
// from a concurrent burst: the safe fallback reservation applies.
func TestPolicy_FallbackReservationWhenMaxCostUnset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.json")
	if err := os.WriteFile(path, []byte(`{"default_daily_budget_usd": 3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := finops.LoadPolicyRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	pol := reg.For("anyone")
	if pol.MaxCostPerRequestUSD != 1.0 {
		t.Fatalf("fallback reservation = %v, want 1.0", pol.MaxCostPerRequestUSD)
	}
	tr := finops.NewTracker()
	granted := 0
	for i := 0; i < 10; i++ { // none released: all "in flight" together
		if _, err := tr.Authorize("anyone", "t", pol); err == nil {
			granted++
		}
	}
	if granted != 3 {
		t.Fatalf("%d requests in flight were admitted for a $3 budget with $1 reserved each, want 3", granted)
	}

	// A budget smaller than the fallback reserves the whole budget, and an
	// agent without one reserves nothing.
	for budget, want := range map[float64]float64{0.25: 0.25, 0: 0} {
		if err := reg.Upsert(finops.AgentPolicy{AgentID: "a", DailyBudgetUSD: budget}); err != nil {
			t.Fatal(err)
		}
		if got := reg.For("a").MaxCostPerRequestUSD; got != want {
			t.Errorf("reservation for a $%v budget = %v, want %v", budget, got, want)
		}
	}
}
