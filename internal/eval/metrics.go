// Package eval measures warden's models on labelled incidents (P2a, J2):
// accuracy, the false-positive rate and calibration of each model's
// "malicious" probability, latency and cost, and whether the Go forecaster
// catches a distributed spray without paging on a busy benign hour. Its
// thresholds file is what the cascade (J3) reads.
package eval

import (
	"math"
	"sort"
)

// Sample is one model judgement of one labelled incident.
type Sample struct {
	P         float64 // the model's probability that the incident is malicious
	Malicious bool    // the label
	LatencyMS int64
	TokensIn  int
	TokensOut int
}

// Price is what a model costs per million tokens, in US dollars.
type Price struct{ In, Out float64 }

// Prices for the models warden pins (checked 2026-11-19). A model not in
// the table is reported without a cost.
var Prices = map[string]Price{
	"jev-1.13.0":      {In: 0.042}, // output tokens are free
	"jev-1.14.0":      {In: 0.042}, // the same price
	"claude-opus-5-5": {In: 4.00, Out: 20.00},
}

// Metrics summarize a model's samples.
type Metrics struct {
	N         int     `json:"n"`
	Positives int     `json:"positives"` // labelled malicious
	Accuracy  float64 `json:"accuracy"`  // P > 0.5 counts as malicious; 0.5 ("unknown") does not
	// FPR is the share of benign incidents judged malicious; NaN without
	// benign labels (JSON: null).
	FPR        *float64 `json:"false_positive_rate"`
	Recall     *float64 `json:"recall"` // share of malicious incidents caught
	Brier      float64  `json:"brier"`
	ECE        float64  `json:"ece"` // expected calibration error, 10 equal-width bins
	Errors     int      `json:"errors"`
	LatencyP50 int64    `json:"latency_p50_ms"`
	LatencyP95 int64    `json:"latency_p95_ms"`
	TokensIn   int      `json:"tokens_in"`
	TokensOut  int      `json:"tokens_out"`
	// CostUSD is nil when the model has no known price.
	CostUSD *float64 `json:"cost_usd"`
}

// Compute summarizes samples. price may be nil.
func Compute(samples []Sample, price *Price, errors int) Metrics {
	m := Metrics{N: len(samples), Errors: errors}
	if m.N == 0 {
		return m
	}
	var tp, fp, tn, fn int
	var lat []int64
	for _, s := range samples {
		pred := s.P > 0.5
		switch {
		case pred && s.Malicious:
			tp++
		case pred && !s.Malicious:
			fp++
		case !pred && s.Malicious:
			fn++
		default:
			tn++
		}
		if s.Malicious {
			m.Positives++
		}
		m.TokensIn += s.TokensIn
		m.TokensOut += s.TokensOut
		lat = append(lat, s.LatencyMS)
	}
	m.Accuracy = float64(tp+tn) / float64(m.N)
	if fp+tn > 0 {
		v := float64(fp) / float64(fp+tn)
		m.FPR = &v
	}
	if tp+fn > 0 {
		v := float64(tp) / float64(tp+fn)
		m.Recall = &v
	}
	m.Brier = Brier(samples)
	m.ECE = ECE(samples, 10)
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	m.LatencyP50, m.LatencyP95 = percentile(lat, 0.50), percentile(lat, 0.95)
	if price != nil {
		v := (float64(m.TokensIn)*price.In + float64(m.TokensOut)*price.Out) / 1e6
		m.CostUSD = &v
	}
	return m
}

// Brier is the mean squared error of the probabilities against the labels:
// 0 is perfect, 0.25 is always saying 0.5.
func Brier(samples []Sample) float64 {
	if len(samples) == 0 {
		return 0
	}
	sum := 0.0
	for _, s := range samples {
		d := s.P - y(s)
		sum += d * d
	}
	return sum / float64(len(samples))
}

// ECE is the expected calibration error over equal-width bins: the
// sample-weighted mean gap between each bin's average probability and its
// share of malicious labels.
func ECE(samples []Sample, bins int) float64 {
	if len(samples) == 0 || bins <= 0 {
		return 0
	}
	sumP := make([]float64, bins)
	sumY := make([]float64, bins)
	n := make([]int, bins)
	for _, s := range samples {
		b := int(s.P * float64(bins))
		if b >= bins {
			b = bins - 1 // P = 1 goes in the last bin
		}
		if b < 0 {
			b = 0
		}
		sumP[b] += s.P
		sumY[b] += y(s)
		n[b]++
	}
	ece := 0.0
	for b := range bins {
		if n[b] == 0 {
			continue
		}
		ece += float64(n[b]) / float64(len(samples)) * math.Abs(sumP[b]/float64(n[b])-sumY[b]/float64(n[b]))
	}
	return ece
}

func y(s Sample) float64 {
	if s.Malicious {
		return 1
	}
	return 0
}

// percentile is the nearest-rank percentile of sorted values.
func percentile(sorted []int64, q float64) int64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(math.Ceil(q*float64(len(sorted)))) - 1
	if i < 0 {
		i = 0
	}
	return sorted[i]
}
