// Package threshold implements generic "N matching events per key within a
// window" rules defined in YAML, and two-stage sequence rules: "N matching
// events, then an event matching `then`, for the same key within the window"
// (e.g. a successful login after failed ones).
//
// Match values are globs: `*` matches any characters (including `/`), `?` one
// character, `[...]` a character class; `a|b` matches either alternative.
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
	// Then makes this a sequence rule: it fires when an event matching
	// Then.Match arrives for a key that already has Count matching events
	// within Window. The Then event is not counted itself.
	Then *Then `yaml:"then,omitempty"`

	win *window.Windows
}

// Then is the second stage of a sequence rule.
type Then struct {
	Match map[string]string `yaml:"match"`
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

// NewDetector builds a detector for already-parsed rules (rule packs use one
// detector per rule, so a reload can keep the state of unchanged rules).
func NewDetector(rules []Rule, maxKeys int) (*Detector, error) {
	if err := ValidateRules(rules); err != nil {
		return nil, err
	}
	d := &Detector{}
	for i := range rules {
		r := rules[i]
		_ = r.validate() // fills defaults (propose target)
		r.win = window.New(r.Window, maxKeys)
		d.rules = append(d.rules, &r)
	}
	return d, nil
}

// ValidateRules checks rules and that their ids are unique.
func ValidateRules(rules []Rule) error {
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
	if err := validGlobs(r.Match); err != nil {
		return fmt.Errorf("threshold rule %s: %w", r.ID, err)
	}
	if r.Then != nil {
		if len(r.Then.Match) == 0 {
			return fmt.Errorf("threshold rule %s: then.match must not be empty", r.ID)
		}
		if err := validGlobs(r.Then.Match); err != nil {
			return fmt.Errorf("threshold rule %s: then: %w", r.ID, err)
		}
	}
	if r.Propose != nil && r.Propose.Target == "" {
		r.Propose.Target = r.GroupBy
	}
	return nil
}

func validGlobs(m map[string]string) error {
	for f, g := range m {
		for _, alt := range strings.Split(g, "|") {
			if _, err := path.Match(alt, ""); err != nil {
				return fmt.Errorf("bad glob for %s: %q", f, g)
			}
		}
	}
	return nil
}

// matchAll reports whether every field of e matches its glob; a glob may list
// alternatives separated by "|".
func matchAll(m map[string]string, e *model.Event) bool {
	for f, g := range m {
		v := e.Field(f)
		ok := false
		for _, alt := range strings.Split(g, "|") {
			if globMatch(alt, v) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func (r *Rule) matches(e *model.Event) bool { return matchAll(r.Match, e) }

// slashSub stands in for '/' so path.Match's '*' also spans slashes (log
// fields such as URL paths are not file paths).
const slashSub = "\x00"

func globMatch(pattern, v string) bool {
	if strings.Contains(pattern, "/") || strings.Contains(v, "/") {
		pattern, v = strings.ReplaceAll(pattern, "/", slashSub), strings.ReplaceAll(v, "/", slashSub)
	}
	ok, _ := path.Match(pattern, v)
	return ok
}

func (d *Detector) Observe(e *model.Event) []model.Signal {
	var out []model.Signal
	for _, r := range d.rules {
		if r.Then != nil && matchAll(r.Then.Match, e) {
			if sig, ok := r.observeThen(e); ok {
				out = append(out, sig)
			}
			continue
		}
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
		if r.Then != nil || score < r.Count {
			continue // sequence rules only fire on their `then` event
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

// observeThen handles the second stage of a sequence rule.
func (r *Rule) observeThen(e *model.Event) (model.Signal, bool) {
	key := e.Field(r.GroupBy)
	if key == "" {
		return model.Signal{}, false
	}
	score := r.win.Score(key, e.Time, r.Distinct != "")
	if score < r.Count {
		return model.Signal{}, false
	}
	r.win.AddEventID(key, e.ID)
	ids, ok := r.win.Fire(key, e.Time)
	if !ok {
		return model.Signal{}, false
	}
	s := model.Signal{
		ID:       model.NewID(e.Time),
		Time:     e.Time,
		RuleID:   r.ID,
		Severity: r.Severity,
		Key:      r.GroupBy + ":" + key,
		Summary:  fmt.Sprintf("%s: %s after %d matching events from %s=%s within %s", r.ID, describeMatch(r.Then.Match), score, r.GroupBy, key, r.Window),
		EventIDs: ids,
	}
	if r.Propose != nil {
		if t := e.Field(r.Propose.Target); t != "" {
			s.Proposes = []model.Proposal{{Kind: r.Propose.Kind, Target: t, TTL: r.Propose.TTL, Reason: s.Summary, By: "rule:" + r.ID}}
		}
	}
	return s, true
}

func describeMatch(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, ", ")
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
		what = "events with " + describeMatch(r.Match)
	}
	var first string
	if r.Distinct != "" {
		first = fmt.Sprintf("%d distinct %s values across %s per %s within %s", r.Count, r.Distinct, what, r.GroupBy, r.Window)
	} else {
		first = fmt.Sprintf("%d %s per %s within %s", r.Count, what, r.GroupBy, r.Window)
	}
	if r.Then != nil {
		return "an event with " + describeMatch(r.Then.Match) + " after " + first
	}
	return first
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
