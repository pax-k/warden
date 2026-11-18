// Package threshold implements generic "N matching events per key within a
// window" rules defined in YAML.
package threshold

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/modules/detector/internal/window"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() { module.Register("detector.threshold", func() module.Module { return &Detector{} }) }

// Propose describes the action a rule suggests when it fires.
type Propose struct {
	Kind   model.ActionKind `yaml:"kind"`
	Target string           `yaml:"target"` // event field, e.g. "src_ip"
	TTL    time.Duration    `yaml:"ttl"`    // 0 = let policy escalation decide
}

// Rule is one threshold rule.
type Rule struct {
	ID          string            `yaml:"id"`
	Description string            `yaml:"description"`
	Match       map[string]string `yaml:"match"`    // field -> glob
	GroupBy     string            `yaml:"group_by"` // field
	Distinct    string            `yaml:"distinct"` // optional: count distinct values of this field
	Count       int               `yaml:"count"`
	Window      time.Duration     `yaml:"window"`
	Severity    model.Severity    `yaml:"severity"`
	Propose     *Propose          `yaml:"propose"`

	win *window.Windows
}

type config struct {
	Rules     []Rule   `yaml:"rules"`
	RuleFiles []string `yaml:"rule_files"` // globs
	MaxKeys   int      `yaml:"max_keys"`
}

type Detector struct {
	rules []*Rule
}

func (d *Detector) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	var cfg config
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	rules := cfg.Rules
	for _, g := range cfg.RuleFiles {
		files, err := filepath.Glob(g)
		if err != nil {
			return err
		}
		for _, f := range files {
			rs, err := LoadFile(f)
			if err != nil {
				return err
			}
			rules = append(rules, rs...)
		}
	}
	seen := map[string]bool{}
	for i := range rules {
		r := rules[i]
		if err := r.validate(); err != nil {
			return err
		}
		if seen[r.ID] {
			return fmt.Errorf("threshold: duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		r.win = window.New(r.Window, cfg.MaxKeys)
		d.rules = append(d.rules, &r)
	}
	return nil
}

// LoadFile reads a YAML file containing a list of rules (or {rules: [...]}).
func LoadFile(name string) ([]Rule, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var wrapped struct {
		Rules []Rule `yaml:"rules"`
	}
	if err := yaml.Unmarshal(b, &wrapped); err == nil && len(wrapped.Rules) > 0 {
		return wrapped.Rules, nil
	}
	var list []Rule
	if err := yaml.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return list, nil
}

func (r *Rule) validate() error {
	switch {
	case r.ID == "":
		return fmt.Errorf("threshold: rule without id")
	case r.GroupBy == "":
		return fmt.Errorf("threshold rule %s: group_by is required", r.ID)
	case r.Count <= 0:
		return fmt.Errorf("threshold rule %s: count must be > 0", r.ID)
	case r.Window <= 0:
		return fmt.Errorf("threshold rule %s: window must be > 0", r.ID)
	}
	for f, g := range r.Match {
		if _, err := path.Match(g, ""); err != nil {
			return fmt.Errorf("threshold rule %s: bad glob for %s: %q", r.ID, f, g)
		}
	}
	if r.Propose != nil && r.Propose.Target == "" {
		r.Propose.Target = r.GroupBy
	}
	return nil
}

func (r *Rule) matches(e *model.Event) bool {
	for f, g := range r.Match {
		if ok, _ := path.Match(g, e.Field(f)); !ok {
			return false
		}
	}
	return true
}

func (d *Detector) Observe(e *model.Event) []model.Signal {
	var out []model.Signal
	for _, r := range d.rules {
		if !r.matches(e) {
			continue
		}
		key := e.Field(r.GroupBy)
		if key == "" {
			continue
		}
		val := ""
		if r.Distinct != "" {
			val = e.Field(r.Distinct)
		}
		score := r.win.Add(key, e.Time, val, 1, e.ID, r.Distinct != "")
		if score < r.Count {
			continue
		}
		ids, ok := r.win.Fire(key, e.Time)
		if !ok {
			continue
		}
		unit := "events"
		if r.Distinct != "" {
			unit = "distinct " + r.Distinct + " values"
		}
		s := model.Signal{
			ID:       model.NewID(e.Time),
			Time:     e.Time,
			RuleID:   r.ID,
			Severity: r.Severity,
			Key:      r.GroupBy + ":" + key,
			Summary:  fmt.Sprintf("%s: %d %s from %s=%s within %s", r.ID, score, unit, r.GroupBy, key, r.Window),
			EventIDs: ids,
		}
		if r.Propose != nil {
			if t := e.Field(r.Propose.Target); t != "" {
				s.Proposes = []model.Proposal{{
					Kind: r.Propose.Kind, Target: t, TTL: r.Propose.TTL,
					Reason: s.Summary, By: "rule:" + r.ID,
				}}
			}
		}
		out = append(out, s)
	}
	return out
}

// ParseRules decodes and validates rules from YAML: a list, a {rules: [...]}
// document, or a single rule mapping.
func ParseRules(b []byte) ([]Rule, error) {
	var wrapped struct {
		Rules []Rule `yaml:"rules"`
	}
	var list []Rule
	if err := yaml.Unmarshal(b, &wrapped); err == nil && len(wrapped.Rules) > 0 {
		list = wrapped.Rules
	} else if err := yaml.Unmarshal(b, &list); err != nil {
		var one Rule
		if err2 := yaml.Unmarshal(b, &one); err2 != nil || one.ID == "" {
			return nil, fmt.Errorf("threshold: %w", err)
		}
		list = []Rule{one}
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("threshold: no rules found")
	}
	seen := map[string]bool{}
	for i := range list {
		if err := list[i].validate(); err != nil {
			return nil, err
		}
		if seen[list[i].ID] {
			return nil, fmt.Errorf("threshold: duplicate rule id %q", list[i].ID)
		}
		seen[list[i].ID] = true
	}
	return list, nil
}

// Describe is a one-line human summary of the rule's condition.
func (r *Rule) Describe() string {
	what := "events"
	if len(r.Match) > 0 {
		keys := make([]string, 0, len(r.Match))
		for k := range r.Match {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, k+"="+r.Match[k])
		}
		what = "events with " + strings.Join(parts, ", ")
	}
	if r.Distinct != "" {
		return fmt.Sprintf("%d distinct %s values across %s per %s within %s", r.Count, r.Distinct, what, r.GroupBy, r.Window)
	}
	return fmt.Sprintf("%d %s per %s within %s", r.Count, what, r.GroupBy, r.Window)
}

// Rules implements module.RuleLister.
func (d *Detector) Rules() []module.RuleInfo {
	out := make([]module.RuleInfo, 0, len(d.rules))
	for _, r := range d.rules {
		info := module.RuleInfo{ID: r.ID, Description: r.Description, Severity: r.Severity, Summary: r.Describe()}
		if r.Propose != nil {
			info.Proposes = r.Propose.Kind
		}
		if b, err := yaml.Marshal(r); err == nil {
			info.YAML = string(b)
		}
		out = append(out, info)
	}
	return out
}
