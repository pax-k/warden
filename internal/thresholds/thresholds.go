// Package thresholds is the cutoff file `warden eval` writes (P2a) and the
// cascade reads (J3), and the one rule both use to turn a scorer's answers
// into a probability that the incident is an attack.
package thresholds

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/model"
)

// Never is an Act no probability reaches: the scores alone may never say
// "malicious".
const Never = 1.01

// File is the thresholds file: per pinned scorer model, where on the
// malicious probability to trust the scores.
type File struct {
	Generated    time.Time         `yaml:"generated"`
	By           string            `yaml:"by"`
	Model        string            `yaml:"model_version"`
	Labels       int               `yaml:"labels"`
	Questions    map[string]Cutoff `yaml:"questions"`
	Note         string            `yaml:"note"`
}

// Cutoff: below Review the scores alone may say "benign"; at or above Act
// they may say "malicious"; between, the LLM decides.
type Cutoff struct {
	Review float64 `yaml:"review"`
	Act    float64 `yaml:"act"`
}

// Intent is the cutoff for the intent question, or the safe default (the
// LLM always decides) when the file has none.
func (f *File) Intent() Cutoff {
	if f == nil {
		return Cutoff{Review: 0, Act: Never}
	}
	if c, ok := f.Questions["intent"]; ok {
		return c
	}
	return Cutoff{Review: 0, Act: Never}
}

// ModelVersion is the model the cutoffs were measured on; "" for none.
func (f *File) ModelVersion() string {
	if f == nil {
		return ""
	}
	return f.Model
}

// Read loads a thresholds file.
func Read(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for q, c := range f.Questions {
		if c.Review < 0 || c.Act > Never || c.Review > c.Act {
			return nil, fmt.Errorf("%s: question %s: review %.3f and act %.3f must satisfy 0 <= review <= act <= %.2f", path, q, c.Review, c.Act, Never)
		}
	}
	return &f, nil
}

// Write writes a thresholds file.
func Write(path string, f File) error {
	b, err := yaml.Marshal(f)
	if err != nil {
		return err
	}
	head := fmt.Sprintf("# warden eval thresholds for %s (%s), read by the cascade (scorer.shadow: false).\n", f.Model, f.By)
	return os.WriteFile(path, append([]byte(head), b...), 0o644)
}

// hostile are the intent options that mean an attack.
var hostile = []string{"credential_attack", "exploit_attempt", "recon_scan"}

// MaliciousP is a scorer's probability that the incident is an attack: the
// intent distribution's mass on the hostile options plus half of
// not_enough_evidence. ok is false without an intent distribution.
func MaliciousP(answers []model.Answer) (p float64, ok bool) {
	for _, a := range answers {
		if a.Question == "intent" && len(a.Probabilities) > 0 {
			p = 0.5 * a.Probabilities["not_enough_evidence"]
			for _, h := range hostile {
				p += a.Probabilities[h]
			}
			return min(max(p, 0), 1), true
		}
	}
	return 0, false
}
