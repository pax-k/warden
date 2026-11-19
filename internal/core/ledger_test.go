package core

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/ledger"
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
