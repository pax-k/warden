// Package threshold implements detection rules in YAML with Sigma
// correlation semantics:
//
//	type: event_count       N matching events per key within the timespan
//	type: value_count       N distinct values of a field per key
//	type: temporal_ordered  steps A, B, … in this order per key within the timespan
//	type: temporal          all steps A, B, … in any order per key within the timespan
//	type: match             a match-only rule other rules reference by id; never fires itself
//
// The older form keeps working as aliases: `count` alone is event_count,
// `distinct` is value_count, and `then: {match}` is a two-step
// temporal_ordered rule whose first step needs `count` events.
//
// Match values are globs: `*` matches any characters (including `/`), `?` one
// character, `[...]` a character class; `a|b` matches either alternative.
// `when:` is an optional condition over the event (kind, src_ip, user,
// source, the parser's fields by name, and fields["geo.country"] for dotted
// names), in expr-lang unless `lang:` names another registered language. `group_by` is a field or a list of fields.
package threshold

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/modules/detector/internal/window"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("detector.threshold", func() module.Module { return &Detector{} })
	module.DeclareSends("detector.threshold", module.SendsNothing, "")
}

// Rule types.
const (
	TypeEventCount      = "event_count"
	TypeValueCount      = "value_count"
	TypeTemporal        = "temporal"
	TypeTemporalOrdered = "temporal_ordered"
	TypeMatch           = "match"
)

// MaxCount is the highest count a rule may set. The window keeps up to
// count entries per key, so this bounds memory per key.
const MaxCount = 100_000

// Propose describes the action a rule suggests when it fires.
type Propose struct {
	Kind   model.ActionKind `yaml:"kind"`
	Target string           `yaml:"target"` // event field, e.g. "src_ip"
	TTL    time.Duration    `yaml:"ttl"`    // 0 = let policy escalation decide
}

// GroupBy is one field or a list of fields that form the correlation key.
type GroupBy []string

// UnmarshalYAML accepts a string or a list.
func (g *GroupBy) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*g = GroupBy{n.Value}
		return nil
	}
	var l []string
	if err := n.Decode(&l); err != nil {
		return err
	}
	*g = l
	return nil
}

// MarshalYAML writes a single field as a plain string.
func (g GroupBy) MarshalYAML() (any, error) {
	if len(g) == 1 {
		return g[0], nil
	}
	return []string(g), nil
}

func (g GroupBy) String() string { return strings.Join(g, ",") }

// Rule is one rule.
type Rule struct {
	ID          string            `yaml:"id"`
	Description string            `yaml:"description,omitempty"`
	Type        string            `yaml:"type,omitempty"`
	Match       map[string]string `yaml:"match,omitempty"` // field -> glob
	When        string            `yaml:"when,omitempty"`  // condition, in Lang
	Lang        string            `yaml:"lang,omitempty"`  // when's language: expr (default) or a registered one
	Rules       []string          `yaml:"rules,omitempty"` // referenced match-only rules (the steps)
	GroupBy     GroupBy           `yaml:"group_by,omitempty"`
	Distinct    string            `yaml:"distinct,omitempty"` // value_count: the field whose distinct values are counted
	Count       int               `yaml:"count,omitempty"`
	Window      time.Duration     `yaml:"window,omitempty"`
	Timespan    time.Duration     `yaml:"timespan,omitempty"` // alias of window
	Severity    model.Severity    `yaml:"severity,omitempty"`
	Propose     *Propose          `yaml:"propose,omitempty"`
	Labels      *model.Labels     `yaml:"labels,omitempty"`
	// Then is the older two-step form of temporal_ordered: it fires when an
	// event matching Then.Match arrives for a key that already has Count
	// matching events within the window. The Then event is not counted.
	Then *Then `yaml:"then,omitempty"`

	win   *window.Windows
	steps []step
	cond  Condition
	tmp   map[string]*temporalState
	ops   int
	maxK  int
	// lastSweep and onShed: see maybeSweep and shed.
	lastSweep time.Time
	onShed    func()
}

// maybeSweep sweeps the temporal state every 4096 operations, and when the
// map is full at most once per gap: a full map of live keys has nothing to
// delete, so sweeping it on every event only burns the hot path.
func (r *Rule) maybeSweep(now time.Time) {
	r.ops++
	full := len(r.tmp) >= r.maxK
	if r.ops%4096 == 0 || (full && (r.lastSweep.IsZero() || now.Sub(r.lastSweep) >= max(r.span()/16, time.Second))) {
		r.sweep(now)
	}
}

// shed counts a key refused because the rule already tracks maxK keys.
func (r *Rule) shed() {
	if r.onShed != nil {
		r.onShed()
	}
}

// Then is the second stage of an older-form sequence rule.
type Then struct {
	Match map[string]string `yaml:"match"`
}

// step is one condition a correlation rule waits for.
type step struct {
	id    string
	match map[string]string
	cond  Condition
}

type temporalState struct {
	seen  []time.Time
	ids   []string
	last  time.Time
	fired time.Time
}

type config struct {
	Rules     []Rule   `yaml:"rules"`
	RuleFiles []string `yaml:"rule_files"` // globs
	MaxKeys   int      `yaml:"max_keys"`
}

// Detector evaluates a set of rules (match-only rules among them are only
// referenced).
type Detector struct {
	rules []*Rule
	only  string // when set, Rules() lists only this rule
}

// ListOnly makes Rules() list just the rule with this id. Packs compile each
// correlation rule together with the match-only rules it references; those
// are listed once, by their own detector.
func (d *Detector) ListOnly(id string) *Detector {
	d.only = id
	return d
}

func (d *Detector) Provision(_ context.Context, deps module.Deps, c module.Config) error {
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
	nd, err := NewDetector(rules, cfg.MaxKeys)
	if err != nil {
		return err
	}
	d.rules = nd.rules
	d.CountShed(deps)
	return nil
}

// CountShed reports keys each rule refuses at its key cap as
// warden_detector_keys_shed_total{rule=...}: a flood of distinct sources
// makes a rule blind to new ones, and that must be visible.
func (d *Detector) CountShed(deps module.Deps) {
	for _, r := range d.rules {
		name := `warden_detector_keys_shed_total{rule="` + r.ID + `"}`
		inc := func() { deps.Add(name, 1) }
		r.onShed = inc
		r.win.OnShed = inc
	}
}

// NewDetector builds a detector for already-parsed rules. Rules that
// reference match-only rules must be given together with them.
func NewDetector(rules []Rule, maxKeys int) (*Detector, error) {
	if err := ValidateRules(rules); err != nil {
		return nil, err
	}
	byID := map[string]*Rule{}
	d := &Detector{}
	for i := range rules {
		r := rules[i]
		_ = r.validate()
		// The same key cap bounds the window and the temporal state.
		r.maxK = maxKeys
		if r.maxK <= 0 {
			r.maxK = window.DefaultMaxKeys
		}
		r.win = window.New(r.span(), r.maxK, r.Count)
		byID[r.ID] = &r
		d.rules = append(d.rules, &r)
	}
	for _, r := range d.rules {
		if err := r.compile(byID); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// ValidateRules checks rules, that their ids are unique, and that every
// referenced rule exists in the list and is match-only.
func ValidateRules(rules []Rule) error {
	byID := map[string]*Rule{}
	for i := range rules {
		r := rules[i]
		if err := r.validate(); err != nil {
			return err
		}
		if byID[r.ID] != nil {
			return fmt.Errorf("threshold: duplicate rule id %q", r.ID)
		}
		byID[r.ID] = &r
	}
	for _, r := range byID {
		for _, ref := range r.Rules {
			t, ok := byID[ref]
			switch {
			case !ok:
				return fmt.Errorf("threshold rule %s: references unknown rule %q (it must be in the same file set or pack)", r.ID, ref)
			case t.kind() != TypeMatch:
				return fmt.Errorf("threshold rule %s: references %q, which is not a match-only rule (type: match)", r.ID, ref)
			}
		}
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

// kind is the rule's type, derived from the older fields when not set.
func (r *Rule) kind() string {
	switch {
	case r.Type != "":
		return r.Type
	case r.Then != nil:
		return TypeTemporalOrdered
	case r.Distinct != "":
		return TypeValueCount
	default:
		return TypeEventCount
	}
}

// IsMatchOnly reports whether the rule only exists to be referenced.
func (r *Rule) IsMatchOnly() bool { return r.kind() == TypeMatch }

func (r *Rule) span() time.Duration {
	if r.Timespan > 0 {
		return r.Timespan
	}
	return r.Window
}

var attackRE = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

func (r *Rule) validate() error {
	if r.ID == "" {
		return fmt.Errorf("threshold: rule without id")
	}
	fail := func(format string, a ...any) error {
		return fmt.Errorf("threshold rule %s: %s", r.ID, fmt.Sprintf(format, a...))
	}
	if err := validGlobs(r.Match); err != nil {
		return fail("%v", err)
	}
	if r.Lang != "" && r.When == "" {
		return fail("lang: %q without a when: condition", r.Lang)
	}
	if r.When != "" {
		if _, err := compileWhen(r.Lang, r.When); err != nil {
			return fail("when: %v", err)
		}
	}
	if l := r.Labels; l != nil {
		if l.Confidence < 0 || l.Confidence > 3 || l.Spoofable < 0 || l.Spoofable > 3 {
			return fail("labels: confidence and spoofable are 0-3")
		}
		for _, a := range l.Attack {
			if !attackRE.MatchString(a) {
				return fail("labels.attack: %q is not an ATT&CK technique id (e.g. T1110.001)", a)
			}
		}
	}
	k := r.kind()
	if k == TypeMatch {
		switch {
		case len(r.Match) == 0 && r.When == "":
			return fail("a match-only rule needs match or when")
		case len(r.Rules) > 0 || r.Then != nil || r.Propose != nil || r.Count != 0 || len(r.GroupBy) > 0:
			return fail("a match-only rule takes only id, description, match and when")
		}
		return nil
	}
	switch {
	case len(r.GroupBy) == 0:
		return fail("group_by is required")
	case r.span() <= 0:
		return fail("window (or timespan) must be > 0")
	case r.Then != nil && k != TypeTemporalOrdered:
		return fail("then is the older form of temporal_ordered")
	}
	for _, f := range r.GroupBy {
		if f == "" {
			return fail("group_by has an empty field")
		}
	}
	switch k {
	case TypeEventCount, TypeValueCount:
		if r.Count <= 0 {
			return fail("count must be > 0")
		}
		if r.Count > MaxCount {
			return fail("count must be <= %d", MaxCount)
		}
		if len(r.Match) == 0 && r.When == "" && len(r.Rules) == 0 {
			return fail("needs match, when or rules")
		}
		if k == TypeValueCount && r.Distinct == "" {
			return fail("value_count needs distinct (the field whose values are counted)")
		}
	case TypeTemporal, TypeTemporalOrdered:
		if r.Then != nil {
			if len(r.Then.Match) == 0 {
				return fail("then.match must not be empty")
			}
			if err := validGlobs(r.Then.Match); err != nil {
				return fail("then: %v", err)
			}
			if r.Count <= 0 {
				return fail("count must be > 0")
			}
		} else if len(r.Rules) < 2 {
			return fail("%s needs at least two rules", k)
		}
		if r.Count < 0 {
			return fail("count must be >= 0")
		}
		if r.Count > MaxCount {
			return fail("count must be <= %d", MaxCount)
		}
	default:
		return fail("unknown type %q", k)
	}
	if r.Propose != nil && r.Propose.Target == "" {
		r.Propose.Target = r.GroupBy[0]
	}
	return nil
}

// compile builds the rule's steps from its own match/when or the rules it
// references.
func (r *Rule) compile(byID map[string]*Rule) error {
	if r.When != "" {
		p, err := compileWhen(r.Lang, r.When)
		if err != nil {
			return fmt.Errorf("threshold rule %s: when: %w", r.ID, err)
		}
		r.cond = p
	}
	r.steps = nil
	switch {
	case len(r.Rules) > 0:
		for _, id := range r.Rules {
			ref := byID[id]
			s := step{id: id, match: ref.Match}
			if ref.When != "" {
				p, err := compileWhen(ref.Lang, ref.When)
				if err != nil {
					return fmt.Errorf("threshold rule %s: when: %w", ref.ID, err)
				}
				s.cond = p
			}
			r.steps = append(r.steps, s)
		}
	case r.Then != nil:
		r.steps = []step{{id: r.ID, match: r.Match, cond: r.cond}, {id: r.ID + ".then", match: r.Then.Match}}
	default:
		r.steps = []step{{id: r.ID, match: r.Match, cond: r.cond}}
	}
	if r.kind() == TypeTemporal {
		r.tmp = map[string]*temporalState{}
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

// env is the variables a `when` condition sees, built once per event.
type env struct {
	e *model.Event
	m map[string]any
}

func (v *env) get() map[string]any {
	if v.m == nil {
		fields := map[string]any{}
		// raw is the original log line (untrusted text; rules may match it,
		// e.g. Sigma keyword searches over access logs).
		v.m = map[string]any{"kind": v.e.Kind, "user": v.e.User, "source": v.e.Source, "src_ip": v.e.Field("src_ip"), "raw": v.e.Raw, "fields": fields}
		for k, val := range v.e.Fields {
			fields[k] = val
			if !strings.ContainsAny(k, ".-") {
				if _, taken := v.m[k]; !taken {
					v.m[k] = val
				}
			}
		}
	}
	return v.m
}

func (s *step) matches(e *model.Event, ev *env) bool {
	if !matchAll(s.match, e) {
		return false
	}
	if s.cond == nil {
		return true
	}
	return s.cond.Match(ev.get())
}

// key builds the correlation key ("src_ip:1.2.3.4" or
// "src_ip:1.2.3.4|user:root"); empty if any group field is missing.
func (r *Rule) key(e *model.Event) (string, string) {
	parts := make([]string, 0, len(r.GroupBy))
	vals := make([]string, 0, len(r.GroupBy))
	for _, f := range r.GroupBy {
		v := e.Field(f)
		if v == "" {
			return "", ""
		}
		parts = append(parts, f+":"+v)
		vals = append(vals, v)
	}
	return strings.Join(parts, "|"), strings.Join(vals, "|")
}

func (d *Detector) Observe(e *model.Event) []model.Signal {
	var out []model.Signal
	ev := &env{e: e}
	for _, r := range d.rules {
		if r.IsMatchOnly() {
			continue
		}
		var sig *model.Signal
		switch r.kind() {
		case TypeEventCount, TypeValueCount:
			sig = r.observeCount(e, ev)
		case TypeTemporalOrdered:
			sig = r.observeOrdered(e, ev)
		case TypeTemporal:
			sig = r.observeTemporal(e, ev)
		}
		if sig != nil {
			out = append(out, *sig)
		}
	}
	return out
}

func (r *Rule) signal(e *model.Event, key, summary string, ids []string) *model.Signal {
	s := &model.Signal{
		ID: model.NewID(e.Time), Time: e.Time, RuleID: r.ID, Severity: r.Severity,
		Key: key, Summary: summary, EventIDs: ids, Labels: r.Labels,
	}
	if r.Propose != nil {
		if t := e.Field(r.Propose.Target); t != "" {
			s.Proposes = []model.Proposal{{Kind: r.Propose.Kind, Target: t, TTL: r.Propose.TTL, Reason: summary, By: "rule:" + r.ID, Labels: r.Labels}}
		}
	}
	return s
}

func (r *Rule) anyStep(e *model.Event, ev *env) bool {
	for i := range r.steps {
		if r.steps[i].matches(e, ev) {
			return true
		}
	}
	return false
}

func (r *Rule) observeCount(e *model.Event, ev *env) *model.Signal {
	if !r.anyStep(e, ev) {
		return nil
	}
	key, vals := r.key(e)
	if key == "" {
		return nil
	}
	val := ""
	if r.Distinct != "" {
		val = e.Field(r.Distinct)
	}
	score := r.win.Add(key, e.Time, val, 1, e.ID, r.Distinct != "")
	if score < r.Count {
		return nil
	}
	ids, ok := r.win.Fire(key, e.Time)
	if !ok {
		return nil
	}
	unit := "events"
	if r.Distinct != "" {
		unit = "distinct " + r.Distinct + " values"
	}
	return r.signal(e, key, fmt.Sprintf("%s: %d %s from %s=%s within %s", r.ID, score, unit, r.GroupBy, vals, r.span()), ids)
}

// observeOrdered: step 0 needs Count events (default 1) in the sliding
// window; each later step must follow the previous one within the timespan.
// An event is handled by the latest step it matches.
func (r *Rule) observeOrdered(e *model.Event, ev *env) *model.Signal {
	j := -1
	for i := len(r.steps) - 1; i >= 0; i-- {
		if r.steps[i].matches(e, ev) {
			j = i
			break
		}
	}
	if j < 0 {
		return nil
	}
	key, vals := r.key(e)
	if key == "" {
		return nil
	}
	need := max(r.Count, 1)
	if j == 0 {
		r.win.Add(key, e.Time, "", 1, e.ID, false)
		return nil
	}
	st := r.orderedState(key, e.Time)
	if st == nil {
		return nil // shed load rather than grow unbounded
	}
	if j == 1 {
		if r.win.Score(key, e.Time, false) < need {
			return nil
		}
	} else if st.seen[j-1].IsZero() || e.Time.Sub(st.seen[j-1]) > r.span() {
		return nil
	}
	r.win.AddEventID(key, e.ID)
	if j < len(r.steps)-1 {
		st.seen[j] = e.Time
		return nil
	}
	score := r.win.Score(key, e.Time, false)
	ids, ok := r.win.Fire(key, e.Time)
	if !ok {
		return nil
	}
	delete(r.tmp, key)
	what := r.steps[j].id
	if r.Then != nil {
		what = describeMatch(r.Then.Match)
	}
	return r.signal(e, key, fmt.Sprintf("%s: %s after %d matching events from %s=%s within %s", r.ID, what, score, r.GroupBy, vals, r.span()), ids)
}

// orderedState returns key's state, or nil when the rule already tracks
// maxK keys. Like the temporal state it is swept once it goes quiet.
func (r *Rule) orderedState(key string, now time.Time) *temporalState {
	if r.tmp == nil {
		r.tmp = map[string]*temporalState{}
	}
	r.maybeSweep(now)
	st := r.tmp[key]
	if st == nil {
		if len(r.tmp) >= r.maxK {
			r.shed()
			return nil
		}
		st = &temporalState{seen: make([]time.Time, len(r.steps))}
		r.tmp[key] = st
	}
	st.last = now
	return st
}

// observeTemporal fires when every step has been seen for the key within the
// timespan, in any order.
func (r *Rule) observeTemporal(e *model.Event, ev *env) *model.Signal {
	var hit []int
	for i := range r.steps {
		if r.steps[i].matches(e, ev) {
			hit = append(hit, i)
		}
	}
	if len(hit) == 0 {
		return nil
	}
	key, vals := r.key(e)
	if key == "" {
		return nil
	}
	if r.tmp == nil {
		r.tmp = map[string]*temporalState{}
	}
	r.maybeSweep(e.Time)
	st := r.tmp[key]
	if st == nil {
		if len(r.tmp) >= r.maxK {
			r.shed()
			return nil // shed load rather than grow unbounded
		}
		st = &temporalState{seen: make([]time.Time, len(r.steps))}
		r.tmp[key] = st
	}
	for _, i := range hit {
		st.seen[i] = e.Time
	}
	if len(st.ids) < 50 {
		st.ids = append(st.ids, e.ID)
	}
	st.last = e.Time
	cut := e.Time.Add(-r.span())
	for _, t := range st.seen {
		if t.IsZero() || t.Before(cut) {
			return nil
		}
	}
	if !st.fired.IsZero() && e.Time.Sub(st.fired) < r.span() {
		return nil
	}
	ids := st.ids
	*st = temporalState{seen: make([]time.Time, len(r.steps)), fired: e.Time, last: e.Time}
	names := make([]string, len(r.steps))
	for i := range r.steps {
		names[i] = r.steps[i].id
	}
	return r.signal(e, key, fmt.Sprintf("%s: all of %s from %s=%s within %s", r.ID, strings.Join(names, ", "), r.GroupBy, vals, r.span()), ids)
}

func (r *Rule) sweep(now time.Time) {
	r.lastSweep = now
	for k, st := range r.tmp {
		if now.Sub(st.last) > r.span() && now.Sub(st.fired) > r.span() {
			delete(r.tmp, k)
		}
	}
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
	if err := ValidateRules(list); err != nil {
		return nil, err
	}
	for i := range list {
		_ = list[i].validate()
	}
	return list, nil
}

// Describe is a one-line human summary of the rule's condition.
func (r *Rule) Describe() string {
	what := "events"
	if len(r.Match) > 0 {
		what = "events with " + describeMatch(r.Match)
	}
	if r.When != "" {
		what += " where " + r.When
	}
	if len(r.Rules) > 0 && r.kind() != TypeTemporal && r.kind() != TypeTemporalOrdered {
		what = "events matching " + strings.Join(r.Rules, " or ")
	}
	switch r.kind() {
	case TypeMatch:
		return "match-only (referenced by other rules): " + what
	case TypeValueCount:
		return fmt.Sprintf("%d distinct %s values across %s per %s within %s", r.Count, r.Distinct, what, r.GroupBy, r.span())
	case TypeTemporal:
		return fmt.Sprintf("all of %s, in any order, per %s within %s", strings.Join(r.Rules, ", "), r.GroupBy, r.span())
	case TypeTemporalOrdered:
		if r.Then != nil {
			return "an event with " + describeMatch(r.Then.Match) + " after " + fmt.Sprintf("%d %s per %s within %s", r.Count, what, r.GroupBy, r.span())
		}
		first := r.Rules[0]
		if r.Count > 1 {
			first = fmt.Sprintf("%d× %s", r.Count, first)
		}
		return fmt.Sprintf("%s, then %s, in order, per %s within %s", first, strings.Join(r.Rules[1:], ", then "), r.GroupBy, r.span())
	}
	return fmt.Sprintf("%d %s per %s within %s", r.Count, what, r.GroupBy, r.span())
}

// Rules implements module.RuleLister. Match-only rules are listed too: their
// ids are taken, and the dashboard shows what correlation rules build on.
func (d *Detector) Rules() []module.RuleInfo {
	out := make([]module.RuleInfo, 0, len(d.rules))
	for _, r := range d.rules {
		if d.only != "" && r.ID != d.only {
			continue
		}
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
