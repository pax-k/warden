package eval

import (
	"fmt"
	"os"
	"sort"
	"time"

	"gopkg.in/yaml.v3"
)

// Thresholds is the file the cascade (J3) reads: per pinned scorer model,
// where on the malicious probability to send an incident for review and
// where the scores alone are trusted to agree with the rules. Thresholds
// start conservative; a model upgrade reruns `warden eval` before the pin
// moves.
type Thresholds struct {
	Generated    time.Time                 `yaml:"generated"`
	By           string                    `yaml:"by"`
	ModelVersion string                    `yaml:"model_version"`
	Labels       int                       `yaml:"labels"`
	Questions    map[string]QuestionCutoff `yaml:"questions"`
	Note         string                    `yaml:"note"`
}

// QuestionCutoff: below Review the scores alone may say "benign"; at or
// above Act they may say "malicious"; between, the LLM decides. Act 1.01
// means never: the corpus did not support it.
type QuestionCutoff struct {
	Review float64 `yaml:"review"`
	Act    float64 `yaml:"act"`
}

// Never is an Act that no probability reaches.
const Never = 1.01

// minPerSide is how many labels of each kind a cutoff needs before it is
// set from data rather than to its conservative default.
const minPerSide = 3

// ComputeThresholds picks, for the intent's malicious probability: Act, the
// lowest cutoff at which every labelled incident at or above it was
// malicious (no false positive on the corpus), over at least minPerSide of
// them; Review, the highest cutoff below which every incident was benign.
// Without enough labels of a kind the cutoff stays at its default (Review
// 0, Act Never): the LLM keeps deciding.
func ComputeThresholds(c Candidate, now time.Time) Thresholds {
	t := Thresholds{Generated: now.UTC(), By: c.By, ModelVersion: c.ModelVersion, Labels: len(c.samples),
		Questions: map[string]QuestionCutoff{"intent": {Review: 0, Act: Never}},
		Note:      "computed by warden eval on the labelled corpus; review: below it the scores may say benign; act: at or above it they may say malicious; between, the LLM decides"}
	s := append([]Sample(nil), c.samples...)
	sort.Slice(s, func(i, j int) bool { return s[i].P < s[j].P })
	cut := t.Questions["intent"]
	// Act: scan down from the top while every sample is malicious.
	run := 0
	for i := len(s) - 1; i >= 0 && s[i].Malicious; i-- {
		run++
		if run >= minPerSide && (i == 0 || s[i-1].P < s[i].P) {
			cut.Act = s[i].P
		}
	}
	// Review: scan up from the bottom while every sample is benign.
	run = 0
	for i := 0; i < len(s) && !s[i].Malicious; i++ {
		run++
		if run >= minPerSide && (i == len(s)-1 || s[i+1].P > s[i].P) {
			cut.Review = nextAbove(s, i)
		}
	}
	if cut.Review >= cut.Act {
		cut.Review = 0 // never overlap: leave it to the LLM
	}
	t.Questions["intent"] = cut
	return t
}

// nextAbove is a cutoff just above sample i: midway to the next one.
func nextAbove(s []Sample, i int) float64 {
	if i+1 < len(s) {
		return (s[i].P + s[i+1].P) / 2
	}
	return s[i].P
}

// WriteThresholds writes the file.
func WriteThresholds(path string, t Thresholds) error {
	b, err := yaml.Marshal(t)
	if err != nil {
		return err
	}
	head := fmt.Sprintf("# warden eval thresholds for %s (%s), read by the cascade (J3).\n", t.ModelVersion, t.By)
	return os.WriteFile(path, append([]byte(head), b...), 0o644)
}
