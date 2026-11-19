package core

import (
	"context"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/ledger"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// meteredAnalyst reports what each assessment cost.
type meteredAnalyst struct{ countingAnalyst }

func (meteredAnalyst) Assess(context.Context, *model.Incident, module.Toolbox) (*model.Assessment, error) {
	return &model.Assessment{Verdict: "malicious", Confidence: 0.9, Summary: "ok", TokensIn: 600, TokensOut: 100}, nil
}

func init() { module.Register("analyst.metered", func() module.Module { return meteredAnalyst{} }) }

// Analyst and chat tokens go to one ledger; once llm.daily_tokens is used
// up, the analyst queues nothing more and health says why.
func TestAnalystSharesTheLedger(t *testing.T) {
	ctx := context.Background()
	e, st, _ := newTestEngine(t, cfgYAML+"analyst: {enabled: true, module: analyst.metered, min_severity: high}\nllm: {daily_tokens: 1000}\n")
	bruteforce(ctx, e, "198.51.100.80", 4)
	st.Flush()
	incs, _ := st.ListIncidents(ctx, "src_ip:198.51.100.80", time.Time{}, 1)
	if len(incs) != 1 {
		t.Fatalf("want 1 incident, got %d", len(incs))
	}
	e.analyst.handle(ctx, incs[0].ID)
	if total, by := e.Ledger().Used(); total != 700 || by[ledger.Analyst] != 700 {
		t.Fatalf("ledger %d %v, want 700 for the analyst", total, by)
	}
	if got := e.Metrics.Get(`warden_llm_tokens_total{consumer="analyst"}`); got != 700 {
		t.Fatalf("metric %d", got)
	}
	e.ChargeLLM(ledger.Chat, 300) // the chat used the rest
	e.analyst.enqueue("other", "src_ip:198.51.100.81")
	if e.Metrics.Get(`warden_llm_budget_exhausted_total{consumer="analyst"}`) != 1 {
		t.Fatal("analyst queued an incident past the shared cap")
	}
	if it := e.analyst.health(); it.Status != HealthWarn || !strings.Contains(it.Reason, "llm.daily_tokens") {
		t.Fatalf("health %+v", it)
	}
}

// The ledger is in memory, so a restart reseeds today's counts from the
// store: the agent's runs per job and the analyst's and scorer's
// decision-log rows. Yesterday's and the agent's own decision rows (its run
// already counts them) are left out.
func TestLedgerSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	e, st, _ := newTestEngine(t, cfgYAML)
	now := e.Now()
	yesterday := now.Add(-48 * time.Hour)
	for _, r := range []store.AgentRun{
		{ID: "r1", Job: "investigate", Status: "done", TokensIn: 1000, TokensOut: 200, Started: now},
		{ID: "r2", Job: "investigate", Status: "done", TokensIn: 300, Started: now},
		{ID: "r3", Job: "posture", Status: "done", TokensIn: 50, TokensOut: 50, Started: now},
		{ID: "r4", Job: "investigate", Status: "done", TokensIn: 9999, Started: yesterday},
	} {
		if err := st.SaveRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []store.DecisionRecord{
		{ID: "d1", IncidentID: "i", Time: now, By: "analyst:anthropic", Verdict: "malicious", TokensIn: 400, TokensOut: 100},
		{ID: "d2", IncidentID: "i", Time: now, By: "scorer:scorer.jev", Verdict: "malicious", TokensIn: 70},
		{ID: "d3", IncidentID: "i", Time: now, By: "agent:investigate", Verdict: "malicious", TokensIn: 5000},
		{ID: "d4", IncidentID: "i", Time: yesterday, By: "analyst:anthropic", Verdict: "benign", TokensIn: 9999},
	} {
		if err := st.SaveDecision(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	cfg, _ := config.Parse([]byte(cfgYAML))
	e2, _ := newTestEngineOn(t, cfg, st)
	total, by := e2.Ledger().Used()
	want := map[string]int{"agent:investigate": 1500, "agent:posture": 100, ledger.Analyst: 500, ledger.Scorer: 70}
	if total != 2170 || !maps.Equal(by, want) {
		t.Fatalf("after a restart: %d %v, want 2170 %v", total, by, want)
	}
}
