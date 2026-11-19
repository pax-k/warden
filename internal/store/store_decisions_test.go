package store

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

func TestDecisionLog(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "w.db"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	t0 := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)

	recs := []DecisionRecord{
		{ID: "d1", IncidentID: "inc1", Time: t0, By: "analyst:anthropic", Model: "claude-opus-5-5", ModelVersion: "claude-opus-5-5-20261101",
			EvidenceHash: "h1", Verdict: "malicious", Confidence: 0.9,
			Answers: []model.Answer{{Question: "verdict", Answer: "malicious", Probability: 0.9}}, ActionIDs: []string{"a1"}},
		{ID: "d2", IncidentID: "inc1", Time: t0.Add(time.Minute), By: "analyst:anthropic", Verdict: "benign", Confidence: 0.6},
		{ID: "d3", IncidentID: "inc2", Time: t0.Add(2 * time.Minute), By: "analyst:local", Verdict: "unknown"},
	}
	for _, d := range recs {
		if err := s.SaveDecision(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SaveDecision(ctx, DecisionRecord{ID: "x"}); err == nil {
		t.Fatal("a record without incident and by was accepted")
	}

	labels := []DecisionLabel{
		{DecisionID: "d2", Label: "reject", Actor: "operator", Time: t0.Add(3 * time.Minute)},      // d2 only
		{IncidentID: "inc1", Label: "malicious", Actor: "operator", Time: t0.Add(4 * time.Minute)}, // d1 and d2
		{ActionID: "a1", Label: "confirm", Actor: "web:admin", Time: t0.Add(5 * time.Minute)},      // d1, through its action
		{IncidentID: "other", Label: "benign", Actor: "operator", Time: t0},                        // no row
	}
	for _, l := range labels {
		if _, err := s.SaveLabel(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []DecisionLabel{{Label: "x", Actor: "y", Time: t0}, {IncidentID: "inc1", Actor: "y", Time: t0},
		{IncidentID: "inc1", Label: "x", Time: t0}, {IncidentID: "inc1", Label: "x", Actor: "y"}} {
		if _, err := s.SaveLabel(ctx, bad); err == nil {
			t.Fatalf("invalid label accepted: %+v", bad)
		}
	}

	tests := []struct {
		name   string
		f      DecisionFilter
		ids    []string
		labels map[string][]string // decision id -> label values
	}{
		{"all, newest first", DecisionFilter{}, []string{"d3", "d2", "d1"},
			map[string][]string{"d1": {"malicious", "confirm"}, "d2": {"reject", "malicious"}, "d3": {}}},
		{"by incident", DecisionFilter{IncidentID: "inc1"}, []string{"d2", "d1"}, nil},
		{"by analyst", DecisionFilter{By: "analyst:local"}, []string{"d3"}, nil},
		{"since", DecisionFilter{Since: t0.Add(time.Minute)}, []string{"d3", "d2"}, nil},
		{"limit", DecisionFilter{Limit: 1}, []string{"d3"}, nil},
		{"by id", DecisionFilter{ID: "d1"}, []string{"d1"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := s.FindDecisions(ctx, tt.f)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, d := range got {
				ids = append(ids, d.ID)
				if want, ok := tt.labels[d.ID]; ok {
					var ls []string
					for _, l := range d.Labels {
						ls = append(ls, l.Label)
					}
					if !slices.Equal(ls, want) {
						t.Errorf("%s labels = %v, want %v", d.ID, ls, want)
					}
				}
			}
			if !slices.Equal(ids, tt.ids) {
				t.Fatalf("ids = %v, want %v", ids, tt.ids)
			}
		})
	}

	got, _ := s.FindDecisions(ctx, DecisionFilter{IncidentID: "inc1", Limit: 1000})
	d1 := got[1]
	if d1.Model != "claude-opus-5-5" || d1.ModelVersion != "claude-opus-5-5-20261101" || d1.EvidenceHash != "h1" ||
		len(d1.Answers) != 1 || d1.Answers[0].Probability != 0.9 || len(d1.ActionIDs) != 1 || !d1.Time.Equal(t0) {
		t.Fatalf("round trip lost fields: %+v", d1)
	}
	if got[0].Answers == nil || got[0].ActionIDs == nil {
		t.Fatal("empty lists should be [] not null")
	}

	lt := []struct {
		name string
		f    LabelFilter
		want []string // label values, newest first
	}{
		{"all", LabelFilter{}, []string{"confirm", "malicious", "reject", "benign"}},
		{"incident", LabelFilter{IncidentID: "inc1"}, []string{"malicious"}},
		{"decision", LabelFilter{DecisionID: "d2"}, []string{"reject"}},
		{"action", LabelFilter{ActionID: "a1"}, []string{"confirm"}},
		{"limit", LabelFilter{Limit: 2}, []string{"confirm", "malicious"}},
		{"none", LabelFilter{IncidentID: "nope"}, []string{}},
	}
	for _, tt := range lt {
		t.Run("labels "+tt.name, func(t *testing.T) {
			got, err := s.FindLabels(ctx, tt.f)
			if err != nil {
				t.Fatal(err)
			}
			ls := []string{}
			for _, l := range got {
				ls = append(ls, l.Label)
				if l.Actor == "" || l.Time.IsZero() {
					t.Errorf("label lost fields: %+v", l)
				}
			}
			if !slices.Equal(ls, tt.want) {
				t.Fatalf("labels = %v, want %v", ls, tt.want)
			}
		})
	}
}

// Scorer rows keep the state hash, questions version, error, latency,
// tokens and full probabilities (J1).
func TestDecisionLogScorerRow(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "w.db"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	conf := 0.8
	in := DecisionRecord{ID: "s1", IncidentID: "inc1", Time: time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC), By: "scorer:jev",
		Model: "jev-1.13.0", ModelVersion: "jev-1.13.0", EvidenceHash: "e", StateHash: "st", QuestionsVersion: 1,
		Verdict: "malicious", Confidence: 0.8, LatencyMS: 120, TokensIn: 900, TokensOut: 10,
		Answers: []model.Answer{{Question: "intent", Kind: "choice", Answer: "credential_attack", Probability: 0.8,
			Probabilities: map[string]float64{"credential_attack": 0.8, "recon_scan": 0.2}, Confidence: &conf}}}
	if err := s.SaveDecision(ctx, in); err != nil {
		t.Fatal(err)
	}
	bad := DecisionRecord{ID: "s2", IncidentID: "inc1", Time: in.Time.Add(time.Second), By: "scorer:jev", Verdict: "unknown", Error: "answer intent: choice \"x\" is not an option"}
	if err := s.SaveDecision(ctx, bad); err != nil {
		t.Fatal(err)
	}
	got, err := s.FindDecisions(ctx, DecisionFilter{IncidentID: "inc1"})
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	g := got[1]
	if g.StateHash != "st" || g.QuestionsVersion != 1 || g.LatencyMS != 120 || g.TokensIn != 900 || g.TokensOut != 10 ||
		g.Answers[0].Probabilities["recon_scan"] != 0.2 || g.Answers[0].Confidence == nil || *g.Answers[0].Confidence != 0.8 {
		t.Errorf("scorer row: %+v", g)
	}
	if got[0].Error != bad.Error || got[0].Verdict != "unknown" {
		t.Errorf("error row: %+v", got[0])
	}
}
