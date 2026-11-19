package eval

import (
	"math"
	"testing"
	"time"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

// Known values, worked by hand.
func TestBrierAndECE(t *testing.T) {
	s := []Sample{{P: 0.9, Malicious: true}, {P: 0.8, Malicious: false}, {P: 0.3, Malicious: true}, {P: 0.1, Malicious: false}}
	// (0.1² + 0.8² + 0.7² + 0.1²) / 4 = (0.01 + 0.64 + 0.49 + 0.01) / 4
	if b := Brier(s); !near(b, 0.2875) {
		t.Errorf("Brier = %v, want 0.2875", b)
	}
	// Bins (10): 0.1 → bin 1 (gap 0.1), 0.3 → bin 3 (gap 0.7), 0.8 → bin 8
	// (gap 0.8), 0.9 → bin 9 (gap 0.1); each weight 1/4: (0.1+0.7+0.8+0.1)/4.
	if e := ECE(s, 10); !near(e, 0.425) {
		t.Errorf("ECE = %v, want 0.425", e)
	}
	// A perfectly calibrated pair: P 0.5 for one malicious and one benign.
	if e := ECE([]Sample{{P: 0.5, Malicious: true}, {P: 0.5}}, 10); !near(e, 0) {
		t.Errorf("calibrated ECE = %v", e)
	}
	if b := Brier([]Sample{{P: 1, Malicious: true}, {P: 0}}); b != 0 {
		t.Errorf("perfect Brier = %v", b)
	}
	if e := ECE([]Sample{{P: 1, Malicious: true}}, 10); e != 0 {
		t.Errorf("P = 1 falls outside the bins: %v", e)
	}
}

func TestCompute(t *testing.T) {
	s := []Sample{
		{P: 0.9, Malicious: true, LatencyMS: 100, TokensIn: 1000},
		{P: 0.8, Malicious: false, LatencyMS: 200, TokensIn: 1000},
		{P: 0.3, Malicious: true, LatencyMS: 300, TokensIn: 1000},
		{P: 0.1, Malicious: false, LatencyMS: 400, TokensIn: 1000, TokensOut: 50},
	}
	m := Compute(s, &Price{In: 4, Out: 20}, 1)
	if m.N != 4 || m.Positives != 2 || m.Accuracy != 0.5 || *m.FPR != 0.5 || *m.Recall != 0.5 || m.Errors != 1 {
		t.Fatalf("%+v", m)
	}
	if m.LatencyP50 != 200 || m.LatencyP95 != 400 {
		t.Errorf("latency %d %d", m.LatencyP50, m.LatencyP95)
	}
	// 4000 in at $4/M + 50 out at $20/M = 0.016 + 0.001
	if !near(*m.CostUSD, 0.017) {
		t.Errorf("cost %v", *m.CostUSD)
	}
	if m := Compute([]Sample{{P: 0.9, Malicious: true}}, nil, 0); m.FPR != nil || m.CostUSD != nil {
		t.Errorf("no benign labels or price: %+v", m)
	}
}

func TestThresholds(t *testing.T) {
	c := Candidate{By: "scorer:jev", ModelVersion: "jev-1.13.0", samples: []Sample{
		{P: 0.05}, {P: 0.1}, {P: 0.2}, {P: 0.55}, // benign
		{P: 0.6, Malicious: true}, {P: 0.9, Malicious: true}, {P: 0.95, Malicious: true}, {P: 0.99, Malicious: true},
		{P: 0.3, Malicious: true},
	}}
	th := ComputeThresholds(c, time.Unix(0, 0))
	q := th.Questions["intent"]
	// Act: the top run of malicious samples is 0.6..0.99 (4 of them, the
	// benign 0.55 just below): the lowest is 0.6.
	if q.Act != 0.6 {
		t.Errorf("act = %v, want 0.6", q.Act)
	}
	// Review: the bottom run of benign samples is 0.05..0.2 (3), then the
	// malicious 0.3: midway, 0.25.
	if !near(q.Review, 0.25) {
		t.Errorf("review = %v, want 0.25", q.Review)
	}
	few := ComputeThresholds(Candidate{samples: []Sample{{P: 0.9, Malicious: true}, {P: 0.1}}}, time.Unix(0, 0)).Questions["intent"]
	if few.Act != Never || few.Review != 0 {
		t.Errorf("too few labels: %+v, want the defaults", few)
	}
}
