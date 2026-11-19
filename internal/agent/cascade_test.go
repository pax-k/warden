package agent_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/agent"
	"github.com/pax-k/warden/internal/chat"
	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/replay"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/internal/thresholds"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// sureScorer answers like Jev's recorded answer for a brute force: a
// credential attack at 1.0.
type sureScorer struct{}

func (sureScorer) Provision(context.Context, module.Deps, module.Config) error { return nil }

func (sureScorer) Score(context.Context, module.ScorerState) (*model.Scores, error) {
	c := 1.0
	return &model.Scores{Model: "jev-1.13.0", ModelVersion: "jev-1.13.0", QuestionsVersion: 1, Verdict: "malicious", Confidence: 1,
		Summary: "Likely credential attack (1.00). (From Jev's scores; not written by a model.)",
		Answers: []model.Answer{{Question: "intent", Kind: "choice", Answer: "credential_attack", Probability: 1, Confidence: &c,
			Probabilities: map[string]float64{"credential_attack": 1}}}}, nil
}

func init() {
	module.Register("scorer.sure", func() module.Module { return sureScorer{} })
	module.DeclareSends("scorer.sure", module.SendsNothing, "")
}

// With the cascade on, a triggered Investigate run on a confident and
// agreeing incident is skipped and the model is never called (J3).
func TestInvestigateCascade(t *testing.T) {
	var calls atomic.Int32
	srv := fixtureServer(t, "investigate_1_tool.sse", "investigate_2_submit.sse")
	p := provider(t, srv.URL)
	th := filepath.Join(t.TempDir(), "th.yaml")
	if err := thresholds.Write(th, thresholds.File{Model: "jev-1.13.0", Questions: map[string]thresholds.Cutoff{"intent": {Review: 0.2, Act: 0.9}}}); err != nil {
		t.Fatal(err)
	}
	t.Chdir("../..")
	cfg, err := config.Load("testdata/replay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	on := false
	cfg.Scorer = config.Scorer{ModuleSpec: config.ModuleSpec{Module: "scorer.sure"}, Enabled: true, Shadow: &on, Thresholds: th,
		MinSeverity: model.Severity(1 << 30), DailyBudget: 10, Timeout: time.Minute}
	_, err = replay.Run(context.Background(), cfg, []replay.Input{{Path: "testdata/auth.log"}},
		replay.Options{Now: time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC), After: func(ctx context.Context, e *core.Engine) error {
			svc := chat.NewWith(e, p, "chat.anthropic", config.Chat{MaxTurns: 6, Timeout: time.Minute}, nil)
			a := agent.New(ctx, e, agentCfg(), svc, "", nil)
			inc := incidentFor(t, e, "198.51.100.23")
			r, err := a.RunNowTrigger(ctx, agent.JobInvestigate, inc.ID, "incident")
			if err != nil || r.Status != store.RunDone {
				t.Fatalf("run %+v err %v", r, err)
			}
			item, err := e.Store().ItemFor(ctx, agent.JobInvestigate, inc.ID)
			if err != nil || !strings.Contains(item.Body, "From Jev's scores") || item.RunID != r.ID {
				t.Fatalf("a cascaded incident needs its case: %+v %v", item, err)
			}
			got, _ := e.Store().GetIncident(ctx, inc.ID)
			if got.Assessment == nil || got.Assessment.By != "cascade:scorer.sure" {
				t.Fatalf("assessment %+v", got.Assessment)
			}
			b, _ := json.Marshal(r.Trace)
			if r.TokensIn != 0 || string(b) != "null" {
				calls.Add(1)
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatal("the model was called on a cascaded incident")
	}
}
