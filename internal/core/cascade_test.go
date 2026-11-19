package core

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/internal/thresholds"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// recordedScorer answers with Jev's recorded answer for an SSH brute force
// (testdata/jev/bruteforce-answer.json, jev-1.13.0), changed per test row.
type recordedScorer struct {
	mu      sync.Mutex
	edit    func(map[string]any) // changes the recorded answers; nil keeps them
	fail    error
	version string // overrides the recorded model version
}

var cascScorer = &recordedScorer{}

func (*recordedScorer) Provision(context.Context, module.Deps, module.Config) error { return nil }

func (r *recordedScorer) Score(context.Context, module.ScorerState) (*model.Scores, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil {
		return nil, r.fail
	}
	b, err := os.ReadFile("../../testdata/jev/bruteforce-answer.json")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Model   string                    `json:"model"`
		Answers map[string]map[string]any `json:"answers"`
	}
	if err := json.Unmarshal(b, &resp); err != nil {
		return nil, err
	}
	answers := map[string]any{}
	for k, v := range resp.Answers {
		answers[k] = v
	}
	if r.edit != nil {
		r.edit(answers)
	}
	var out []model.Answer
	for id, raw := range answers {
		a := raw.(map[string]any)
		ma := model.Answer{Question: id, Kind: a["type"].(string)}
		if c, ok := a["confidence"].(float64); ok {
			ma.Confidence = &c
		}
		if ps, ok := a["probabilities"].(map[string]any); ok {
			ma.Probabilities = map[string]float64{}
			best, bp := "", -1.0
			for k, v := range ps {
				ma.Probabilities[k] = v.(float64)
				if v.(float64) > bp || (v.(float64) == bp && k < best) {
					best, bp = k, v.(float64)
				}
			}
			ma.Answer, ma.Probability = best, bp
		}
		if ch, ok := a["choice"].(string); ok {
			ma.Answer = ch
		}
		out = append(out, ma)
	}
	if r.version != "" {
		resp.Model = r.version
	}
	return &model.Scores{Model: "jev-1.13.0", ModelVersion: resp.Model, QuestionsVersion: 1, Verdict: "malicious", Confidence: 1, Answers: out, Summary: "Likely credential attack (from scores)"}, nil
}

func init() { module.Register("scorer.cascade", func() module.Module { return cascScorer }) }

const cascadeRules = `
host: test
parsers: [{module: parser.sshd}]
detectors:
  - module: detector.threshold
    config:
      rules:
        - id: ssh-bruteforce
          match: {kind: auth.fail}
          group_by: src_ip
          count: 3
          window: 10m
          severity: high
          labels: {confidence: RULECONF}
          propose: {kind: block_ip}
policy:
  mode: enforce
  default: ask
enforcer:
  actuators: [{module: actuator.dryrun}]
analyst: {enabled: true, module: analyst.counting, min_severity: info}
`

func cascadeEngine(t *testing.T, ruleConf, extra string) (*Engine, *store.Store) {
	t.Helper()
	th := filepath.Join(t.TempDir(), "th.yaml")
	if err := thresholds.Write(th, thresholds.File{Model: "jev-1.13.0", Labels: 15,
		Questions: map[string]thresholds.Cutoff{"intent": {Review: 0.2, Act: 0.9}}}); err != nil {
		t.Fatal(err)
	}
	cfg := strings.Replace(cascadeRules, "RULECONF", ruleConf, 1) +
		"scorer: {enabled: true, module: scorer.cascade, shadow: false, thresholds: " + quote(th) + "}\n" + extra
	e, st, _ := newTestEngine(t, cfg)
	return e, st
}

// Every row of the cascade table (docs/jev-plan.md §J3).
func TestCascadeTable(t *testing.T) {
	setIntent := func(probs map[string]any, choice string, conf float64) func(map[string]any) {
		return func(a map[string]any) {
			a["intent"] = map[string]any{"type": "choice", "choice": choice, "confidence": conf, "probabilities": probs}
		}
	}
	tests := []struct {
		name     string
		ruleConf string
		edit     func(map[string]any)
		fail     error
		llm      bool
		result   string
	}{
		{"confident and agreeing: the LLM is skipped", "3", nil, nil, false, cascadeSkip},
		{"unsure: between review and act", "3", setIntent(map[string]any{"credential_attack": 0.6, "legit_user_error": 0.4}, "credential_attack", 0.6), nil, true, cascadeUnsure},
		{"not enough evidence", "3", setIntent(map[string]any{"not_enough_evidence": 1.0}, "not_enough_evidence", 0.9), nil, true, cascadeUnsure},
		{"confident but disagreeing: benign on a confidence-3 rule", "3", setIntent(map[string]any{"benign_automation": 0.95, "recon_scan": 0.05}, "benign_automation", 0.95), nil, true, cascadeDisagree},
		{"confident, but the rule is low confidence", "1", nil, nil, true, cascadeRulesWeak},
		{"scorer error", "3", nil, errors.New("scorer.jev: Too Many Requests, retry after 30s"), true, cascadeNoScores},
		{"cutoffs measured on another model", "3", nil, nil, true, cascadeModel},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			cascScorer.mu.Lock()
			cascScorer.edit, cascScorer.fail, cascScorer.version = tt.edit, tt.fail, ""
			if tt.result == cascadeModel {
				cascScorer.version = "jev-1.14.0"
			}
			cascScorer.mu.Unlock()
			analystCalls = nil
			e, st := cascadeEngine(t, tt.ruleConf, "")
			bruteforce(ctx, e, "198.51.100.90", 4)
			inc := incidentFor(t, st, "198.51.100.90")
			e.analyst.handle(ctx, inc.ID)
			if ran := len(analystCalls) > 0; ran != tt.llm {
				t.Fatalf("LLM ran: %v, want %v", ran, tt.llm)
			}
			if got := e.Metrics.Get(`warden_cascade_total{result="` + tt.result + `"}`); got != 1 {
				t.Errorf("cascade result %s counted %d times", tt.result, got)
			}
			got, _ := st.GetIncident(ctx, inc.ID)
			if !tt.llm {
				if got.Assessment == nil || got.Assessment.By != "cascade:scorer.cascade" || !strings.Contains(got.Assessment.Summary, "from scores") {
					t.Fatalf("assessment: %+v", got.Assessment)
				}
				ds, _ := st.FindDecisions(ctx, store.DecisionFilter{IncidentID: inc.ID, By: "cascade:scorer.cascade"})
				if len(ds) != 1 || ds[0].ModelVersion != "jev-1.13.0" {
					t.Fatalf("decision log: %+v", ds)
				}
			}
		})
	}
}

// Shadow mode (the default) never skips the LLM, however confident.
func TestCascadeOffInShadow(t *testing.T) {
	ctx := context.Background()
	cascScorer.mu.Lock()
	cascScorer.edit, cascScorer.fail, cascScorer.version = nil, nil, ""
	cascScorer.mu.Unlock()
	analystCalls = nil
	e, st, _ := newTestEngine(t, strings.Replace(cascadeRules, "RULECONF", "3", 1)+"scorer: {enabled: true, module: scorer.cascade}\n")
	bruteforce(ctx, e, "198.51.100.91", 4)
	e.analyst.handle(ctx, incidentFor(t, st, "198.51.100.91").ID)
	if len(analystCalls) != 1 || e.casc != nil {
		t.Fatalf("shadow mode skipped the LLM (%d calls)", len(analystCalls))
	}
}

// A missing thresholds file: nothing is skipped and health says why.
func TestCascadeWithoutThresholds(t *testing.T) {
	ctx := context.Background()
	analystCalls = nil
	e, st, _ := newTestEngine(t, strings.Replace(cascadeRules, "RULECONF", "3", 1)+
		"scorer: {enabled: true, module: scorer.cascade, shadow: false, thresholds: /nonexistent/th.yaml}\n")
	bruteforce(ctx, e, "198.51.100.92", 4)
	e.analyst.handle(ctx, incidentFor(t, st, "198.51.100.92").ID)
	if len(analystCalls) != 1 {
		t.Fatal("the LLM was skipped without a thresholds file")
	}
	if h := healthOf(e, "scorer"); h.Status != HealthWarn || !strings.Contains(h.Reason, "thresholds file not loaded") {
		t.Fatalf("health %+v", h)
	}
}

// Urgency brings a notification forward for an incident below the alert
// threshold, once, and never holds one back.
func TestCascadeUrgency(t *testing.T) {
	ctx := context.Background()
	cascScorer.mu.Lock()
	cascScorer.edit, cascScorer.fail, cascScorer.version = nil, nil, "" // recorded urgency: level 3 at 0.93
	cascScorer.mu.Unlock()
	e, st := cascadeEngine(t, "3", "reporting: {alert_min_severity: critical}\n")
	bruteforce(ctx, e, "198.51.100.93", 4) // a high incident: below critical
	inc := incidentFor(t, st, "198.51.100.93")
	e.ScoreNow(ctx, inc.ID)
	if e.Metrics.Get("warden_cascade_urgent_total") != 1 {
		t.Fatal("urgency 3 at 0.93 (act 0.9) did not bring the report forward")
	}
	e.process(ctx, model.RawRecord{Tag: "sshd", Line: "Nov 18 10:00:09 h sshd[1]: Failed password for root from 198.51.100.93 port 1 ssh2"})
	e.ScoreNow(ctx, inc.ID)
	if e.Metrics.Get("warden_cascade_urgent_total") != 1 {
		t.Fatal("the same incident was brought forward twice")
	}

	// Below act confidence: nothing is brought forward.
	cascScorer.mu.Lock()
	cascScorer.edit = func(a map[string]any) {
		a["urgency"] = map[string]any{"type": "score", "confidence": 0.5, "probabilities": map[string]any{"3": 0.5, "2": 0.5}}
	}
	cascScorer.mu.Unlock()
	e2, st2 := cascadeEngine(t, "3", "reporting: {alert_min_severity: critical}\n")
	bruteforce(ctx, e2, "198.51.100.94", 4)
	e2.ScoreNow(ctx, incidentFor(t, st2, "198.51.100.94").ID)
	if e2.Metrics.Get("warden_cascade_urgent_total") != 0 {
		t.Fatal("an unsure urgency brought a report forward")
	}
}

func quote(s string) string { b, _ := json.Marshal(s); return string(b) }
