package eval

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"

	_ "github.com/pax-k/warden/modules/actuator/dryrun"
	_ "github.com/pax-k/warden/modules/detector/baseline"
	_ "github.com/pax-k/warden/modules/detector/pathprobe"
	_ "github.com/pax-k/warden/modules/detector/threshold"
	_ "github.com/pax-k/warden/modules/parser/nginx"
	_ "github.com/pax-k/warden/modules/parser/sshd"
)

// recorded holds the answers of a live `warden eval --jev --analyst` run
// (2026-11-19, jev-1.13.0 and claude-opus-5-5): the scorer's by state hash,
// the analyst's by incident key. Rebuild it with
// WARDEN_EVAL_RECORD=<the --keep store> go test ./internal/eval -run TestRecord.
type recorded struct {
	Scorer  map[string]model.Scores     `json:"scorer"`
	Analyst map[string]model.Assessment `json:"analyst"`
}

const fixturePath = "../../testdata/eval/recorded.json"

var (
	fixture      recorded
	scorerCalls  atomic.Int32
	analystCalls atomic.Int32
)

type recScorer struct{}

func (recScorer) Provision(context.Context, module.Deps, module.Config) error { return nil }

func (recScorer) Score(_ context.Context, st module.ScorerState) (*model.Scores, error) {
	scorerCalls.Add(1)
	sc, ok := fixture.Scorer[st.Hash]
	if !ok {
		return nil, errors.New("no recorded answer for state " + st.Hash)
	}
	return &sc, nil
}

type recAnalyst struct{}

func (recAnalyst) Provision(context.Context, module.Deps, module.Config) error { return nil }

func (recAnalyst) Assess(_ context.Context, inc *model.Incident, _ module.Toolbox) (*model.Assessment, error) {
	analystCalls.Add(1)
	as, ok := fixture.Analyst[inc.Key]
	if !ok {
		return nil, errors.New("no recorded assessment for " + inc.Key)
	}
	return &as, nil
}

func (recAnalyst) Summarize(context.Context, []model.Finding) (string, error) { return "", nil }

func init() {
	module.Register("scorer.recorded", func() module.Module { return recScorer{} })
	module.DeclareSends("scorer.recorded", module.SendsNothing, "")
	module.Register("analyst.recorded", func() module.Module { return recAnalyst{} })
	module.DeclareSends("analyst.recorded", module.SendsNothing, "")
}

func loadFixture(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
}

func replayConfig(t *testing.T) *config.Config {
	t.Helper()
	t.Chdir("../..") // rule_files globs are repo-relative
	cfg, err := config.Load("testdata/replay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Scorer.Module, cfg.Analyst.Module = "scorer.recorded", "analyst.recorded"
	return cfg
}

// The corpus through both recorded models: every labelled incident is
// judged by both, and the report counts the labels it used.
func TestEvalRecorded(t *testing.T) {
	loadFixture(t)
	cfg := replayConfig(t)
	c, err := LoadCorpus("testdata/eval/corpus.yaml", ".")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db := filepath.Join(t.TempDir(), "eval.db")

	// Off by default: no model is called.
	scorerCalls.Store(0)
	analystCalls.Store(0)
	n, err := Replay(ctx, cfg, c, db, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if n != len(c.Labels) || scorerCalls.Load() != 0 || analystCalls.Load() != 0 {
		t.Fatalf("labelled %d of %d; calls without opt-in: scorer %d, analyst %d", n, len(c.Labels), scorerCalls.Load(), analystCalls.Load())
	}

	db = filepath.Join(t.TempDir(), "eval2.db")
	if _, err := Replay(ctx, cfg, c, db, Options{Jev: true, Analyst: true}); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(db, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rep, err := Measure(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Labelled != 15 || rep.Malicious != 10 || rep.Benign != 5 || len(rep.Candidates) != 2 {
		t.Fatalf("report: %+v", rep)
	}
	for _, cand := range rep.Candidates {
		m := cand.Metrics
		if m.N != 15 || m.Errors != 0 || m.FPR == nil || m.Recall == nil || m.CostUSD == nil {
			t.Errorf("%s %s: %+v", cand.By, cand.ModelVersion, m)
		}
		t.Logf("%s %s: accuracy %.2f FPR %.2f recall %.2f Brier %.3f ECE %.3f cost $%.4f", cand.By, cand.ModelVersion,
			m.Accuracy, *m.FPR, *m.Recall, m.Brier, m.ECE, *m.CostUSD)
	}
	// The recorded answers' numbers: the corpus and the code fix them.
	an, sc := rep.Candidates[0].Metrics, rep.Candidates[1].Metrics
	if !near(an.Accuracy, 13.0/15) || !near(*an.FPR, 0) || !near(*an.Recall, 0.8) || !near(sc.Accuracy, 10.0/15) || !near(*sc.FPR, 1) || !near(*sc.Recall, 1) {
		t.Errorf("metrics moved: analyst %.3f/%.2f, scorer %.3f/%.2f", an.Accuracy, *an.FPR, sc.Accuracy, *sc.FPR)
	}
	th := ComputeThresholds(rep.Candidates[1], time.Unix(0, 0)) // scorer:… sorts after analyst:…
	if th.By != "scorer:scorer.recorded" || th.Labels != 15 {
		t.Errorf("thresholds for %s over %d labels", th.By, th.Labels)
	}
}

// TestRecord rebuilds the fixture from a store a live run kept.
func TestRecord(t *testing.T) {
	db := os.Getenv("WARDEN_EVAL_RECORD")
	if db == "" {
		t.Skip("set WARDEN_EVAL_RECORD to a store kept by warden eval --jev --analyst --keep")
	}
	ctx := context.Background()
	st, err := store.Open(db, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	incs, err := st.ListIncidents(ctx, "", time.Time{}, 100000)
	if err != nil {
		t.Fatal(err)
	}
	out := recorded{Scorer: map[string]model.Scores{}, Analyst: map[string]model.Assessment{}}
	for _, inc := range incs {
		rows, err := st.FindDecisions(ctx, store.DecisionFilter{IncidentID: inc.ID, Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range rows {
			if d.Error != "" {
				continue
			}
			switch {
			case d.QuestionsVersion > 0:
				if _, ok := out.Scorer[d.StateHash]; !ok {
					out.Scorer[d.StateHash] = model.Scores{Model: d.Model, ModelVersion: d.ModelVersion, QuestionsVersion: d.QuestionsVersion,
						Verdict: d.Verdict, Confidence: d.Confidence, Answers: d.Answers, TokensIn: d.TokensIn, TokensOut: d.TokensOut}
				}
			default:
				if _, ok := out.Analyst[inc.Key]; !ok {
					out.Analyst[inc.Key] = model.Assessment{Model: d.Model, ModelVersion: d.ModelVersion, Verdict: d.Verdict,
						Confidence: d.Confidence, Summary: "recorded", Answers: d.Answers, TokensIn: d.TokensIn, TokensOut: d.TokensOut, LatencyMS: d.LatencyMS}
				}
			}
		}
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	if err := os.WriteFile(fixturePath, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("recorded %d scorer answers and %d assessments", len(out.Scorer), len(out.Analyst))
}

// The Go forecaster on the replayed series: the spray is caught, the busy
// benign hour and the warm-up page no one.
func TestForecaster(t *testing.T) {
	cfg := replayConfig(t)
	f, err := RunForecast(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !f.SprayCaught || f.BusyAlarm || f.WarmupAlarm {
		t.Fatalf("%+v", f)
	}
}

// A model's failed calls count in its own row, and an incident's newest row
// is its judgement even when that call failed.
func TestMeasureErrors(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "m.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	t0 := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	for _, id := range []string{"a", "b"} {
		if err := st.SaveIncident(ctx, &model.Incident{ID: id, Key: "src_ip:192.0.2." + id, Opened: t0, Updated: t0}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.SaveLabel(ctx, store.DecisionLabel{IncidentID: id, Label: "malicious", Actor: "test", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	ok := func(id, inc string, at time.Duration) store.DecisionRecord {
		return store.DecisionRecord{ID: id, IncidentID: inc, Time: t0.Add(at), By: "scorer:jev", ModelVersion: "jev-1.13.0", Verdict: "malicious", Confidence: 0.9}
	}
	failed := func(id, inc string, at time.Duration) store.DecisionRecord {
		return store.DecisionRecord{ID: id, IncidentID: inc, Time: t0.Add(at), By: "scorer:jev", Verdict: "unknown", Error: "timeout"}
	}
	for _, d := range []store.DecisionRecord{ok("1", "a", 0), ok("2", "b", 0), failed("3", "b", time.Minute)} {
		if err := st.SaveDecision(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := Measure(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Candidates) != 1 || rep.Candidates[0].ModelVersion != "jev-1.13.0" || rep.Candidates[0].Metrics.N != 1 || rep.Candidates[0].Metrics.Errors != 1 {
		t.Fatalf("%+v", rep.Candidates)
	}
}
