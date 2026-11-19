package core

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// fakeScorer answers like scorer.jev and records each state it was sent.
type fakeScorer struct {
	mu     sync.Mutex
	states []string
	fail   error
}

var theScorer = &fakeScorer{}

func (*fakeScorer) Provision(context.Context, module.Deps, module.Config) error { return nil }

func (f *fakeScorer) Score(_ context.Context, st module.ScorerState) (*model.Scores, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.states = append(f.states, string(st.State))
	if f.fail != nil {
		return nil, f.fail
	}
	return &model.Scores{Model: "jev-1.13.0", ModelVersion: "jev-1.13.0", QuestionsVersion: 1, Verdict: "malicious", Confidence: 0.9,
		Answers: []model.Answer{{Question: "intent", Kind: "choice", Answer: "credential_attack", Probability: 0.9,
			Probabilities: map[string]float64{"credential_attack": 0.9, "recon_scan": 0.1}}}, TokensIn: 1000}, nil
}

func (f *fakeScorer) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.states)
}

type idleScorer struct{ fakeScorer }

func (*idleScorer) Idle() string { return "no API key (TYPESAFE_API_KEY is not set)" }

func init() {
	module.Register("scorer.fake", func() module.Module { return theScorer })
	module.Register("scorer.idle", func() module.Module { return &idleScorer{} })
}

const scorerOn = "scorer: {enabled: true, module: scorer.fake}\n"

func incidentFor(t *testing.T, st *store.Store, ip string) *model.Incident {
	t.Helper()
	st.Flush()
	incs, _ := st.ListIncidents(context.Background(), "src_ip:"+ip, time.Time{}, 1)
	if len(incs) != 1 {
		t.Fatalf("want 1 incident for %s, got %d", ip, len(incs))
	}
	return &incs[0]
}

// Shadow mode: the scores land on the incident and in the decision log,
// and nothing else changes: the same actions, statuses and analyst state
// as without a scorer.
func TestScorerShadow(t *testing.T) {
	ctx := context.Background()
	*theScorer = fakeScorer{}
	base, baseSt, _ := newTestEngine(t, cfgYAML)
	bruteforce(ctx, base, "198.51.100.80", 4)
	e, st, _ := newTestEngine(t, cfgYAML+scorerOn)
	bruteforce(ctx, e, "198.51.100.80", 4)
	inc := incidentFor(t, st, "198.51.100.80")
	e.scorer.handle(ctx, inc.ID)

	if theScorer.calls() != 1 || strings.Contains(theScorer.states[0], "198.51.100") || !strings.Contains(theScorer.states[0], `"key_type":"src_ip"`) {
		t.Fatalf("calls %d, state %v", theScorer.calls(), theScorer.states)
	}
	got, _ := st.GetIncident(ctx, inc.ID)
	if got.Scores == nil || got.Scores.By != "scorer:scorer.fake" || !got.Scores.Shadow || got.Scores.StateHash == "" || got.Assessment != nil {
		t.Fatalf("incident scores: %+v (assessment %+v)", got.Scores, got.Assessment)
	}
	ds, _ := st.FindDecisions(ctx, store.DecisionFilter{IncidentID: inc.ID})
	if len(ds) != 1 || ds[0].By != "scorer:scorer.fake" || ds[0].StateHash != got.Scores.StateHash || ds[0].QuestionsVersion != 1 ||
		ds[0].ModelVersion != "jev-1.13.0" || ds[0].Answers[0].Probabilities["recon_scan"] != 0.1 || ds[0].TokensIn != 1000 {
		t.Fatalf("decision log: %+v", ds)
	}
	statuses := func(st *store.Store) string {
		var out []string
		for _, s := range []model.ActionStatus{model.ActionPending, model.ActionApplied, model.ActionDryRun} {
			as, _ := st.ListActions(ctx, s, 100)
			for _, a := range as {
				out = append(out, string(a.Kind)+":"+a.Target+":"+string(a.Status))
			}
		}
		return strings.Join(out, ",")
	}
	if a, b := statuses(baseSt), statuses(st); a != b || a == "" {
		t.Fatalf("the scorer changed actions: without %q, with %q", a, b)
	}
	if e.Metrics.Get(`warden_llm_tokens_total{consumer="scorer"}`) != 1000 {
		t.Error("scorer tokens not charged to the ledger")
	}

	// Unchanged state: not sent again.
	e.scorer.handle(ctx, inc.ID)
	if theScorer.calls() != 1 {
		t.Fatalf("unchanged state was scored again (%d calls)", theScorer.calls())
	}
	// The same behaviour from another address: answered from the cache.
	bruteforce(ctx, e, "198.51.100.81", 4)
	other := incidentFor(t, st, "198.51.100.81")
	e.scorer.handle(ctx, other.ID)
	if theScorer.calls() != 1 || e.Metrics.Get("warden_scorer_cache_hits_total") != 1 {
		t.Fatalf("cache: %d calls, %d hits", theScorer.calls(), e.Metrics.Get("warden_scorer_cache_hits_total"))
	}
	if o, _ := st.GetIncident(ctx, other.ID); o.Scores == nil {
		t.Fatal("a cache hit left no scores on the incident")
	}
	if ds, _ := st.FindDecisions(ctx, store.DecisionFilter{IncidentID: other.ID}); len(ds) != 1 || ds[0].TokensIn != 0 || ds[0].Verdict != "malicious" {
		t.Fatalf("a cache hit's decision row: %+v", ds)
	}
	if h := healthOf(e, "scorer"); h.Status != HealthOK {
		t.Fatalf("health %+v", h)
	}
}

func TestScorerOffSendsNothing(t *testing.T) {
	ctx := context.Background()
	*theScorer = fakeScorer{}
	e, _, _ := newTestEngine(t, cfgYAML+"scorer: {enabled: false, module: scorer.fake}\n")
	bruteforce(ctx, e, "198.51.100.82", 4)
	if e.scorer != nil || theScorer.calls() != 0 {
		t.Fatal("a disabled scorer was set up or called")
	}
	if h := healthOf(e, "scorer"); h.Status != HealthOff {
		t.Fatalf("health %+v", h)
	}
	idle, _, _ := newTestEngine(t, cfgYAML+"scorer: {enabled: true, module: scorer.idle}\n")
	if h := healthOf(idle, "scorer"); idle.scorer != nil || h.Status != HealthOff || !strings.Contains(h.Reason, "no API key") {
		t.Fatalf("idle scorer: %+v", h)
	}
}

func TestScorerErrorsAreLogged(t *testing.T) {
	ctx := context.Background()
	*theScorer = fakeScorer{fail: errors.New("scorer.jev: malformed answer: intent: choice \"x\" is not an option")}
	e, st, _ := newTestEngine(t, cfgYAML+scorerOn)
	bruteforce(ctx, e, "198.51.100.83", 4)
	inc := incidentFor(t, st, "198.51.100.83")
	e.scorer.handle(ctx, inc.ID)
	ds, _ := st.FindDecisions(ctx, store.DecisionFilter{IncidentID: inc.ID})
	if len(ds) != 1 || ds[0].Verdict != "unknown" || !strings.Contains(ds[0].Error, "malformed answer") {
		t.Fatalf("error row: %+v", ds)
	}
	if got, _ := st.GetIncident(ctx, inc.ID); got.Scores != nil {
		t.Fatal("a failed call left scores")
	}
	if h := healthOf(e, "scorer"); h.Status != HealthWarn || e.Metrics.Get(`warden_scorer_calls_total{ok="false"}`) != 1 {
		t.Fatalf("health %+v", h)
	}
}

func TestScorerBudgetAndShadowOnly(t *testing.T) {
	ctx := context.Background()
	*theScorer = fakeScorer{}
	e, st, _ := newTestEngine(t, cfgYAML+"scorer: {enabled: true, module: scorer.fake, daily_budget: 1}\n")
	bruteforce(ctx, e, "198.51.100.84", 4)
	e.scorer.handle(ctx, incidentFor(t, st, "198.51.100.84").ID)
	e.process(ctx, model.RawRecord{Tag: "sshd", Line: "Nov 18 10:00:09 h sshd[1]: Accepted password for root from 198.51.100.84 port 1 ssh2"})
	e.scorer.handle(ctx, incidentFor(t, st, "198.51.100.84").ID)
	if theScorer.calls() != 1 || e.Metrics.Get("warden_scorer_budget_exhausted_total") != 1 || healthOf(e, "scorer").Status != HealthWarn {
		t.Fatalf("budget: %d calls", theScorer.calls())
	}
}

// The shared token cap stops the scorer too, and health says so.
func TestScorerStopsAtTheSharedTokenCap(t *testing.T) {
	ctx := context.Background()
	*theScorer = fakeScorer{}
	e, st, _ := newTestEngine(t, cfgYAML+scorerOn+"llm: {daily_tokens: 10}\n")
	e.ChargeLLM("chat", 10)
	bruteforce(ctx, e, "198.51.100.85", 4)
	e.scorer.handle(ctx, incidentFor(t, st, "198.51.100.85").ID)
	if h := healthOf(e, "scorer"); theScorer.calls() != 0 || h.Status != HealthWarn || !strings.Contains(h.Reason, "llm.daily_tokens") {
		t.Fatalf("%d calls, health %+v", theScorer.calls(), h)
	}
}
