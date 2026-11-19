package packs

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/correlate"
	"github.com/pax-k/warden/internal/packs/section"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Fixture limits keep a reload's fixture run short.
const (
	MaxFixtureBytes = 4 << 20
	MaxFixtureLines = 50000
	// fixtureWindow groups signals into incidents (the daemon's default
	// correlation window).
	fixtureWindow = time.Hour
)

// Fixture is a log sample that travels with a pack, with what the pack must
// do with it. Fixtures run offline: the sample goes through the parsers and
// only this pack's rules.
type Fixture struct {
	Name    string `yaml:"name"`
	LogType string `yaml:"log_type"`           // parser tag: sshd, nginx, …
	Log     string `yaml:"log,omitempty"`      // inline lines
	LogFile string `yaml:"log_file,omitempty"` // or a file, relative to the pack file
	// Fields are set on every parsed event, standing in for enrichers
	// (geo.country, intel.lists, …), which fixtures do not run.
	Fields map[string]string `yaml:"fields,omitempty"`
	// Parser, when set, is the one parser the sample goes through, built
	// with this config (parser.regex or parser.json patterns), so
	// config-driven parsers are tested with the pack that relies on them.
	Parser *FixtureParser `yaml:"parser,omitempty"`
	Expect *Expect        `yaml:"expect"`
}

// FixtureParser is a parser module and its config, for one fixture.
type FixtureParser struct {
	Module string    `yaml:"module"`
	Config yaml.Node `yaml:"config"`
}

// build provisions the fixture's own parser.
func (fp *FixtureParser) build(ctx context.Context, clk clock.Clock) (module.Parser, error) {
	m, err := module.New(fp.Module)
	if err != nil {
		return nil, fmt.Errorf("parser %s: %w", fp.Module, err)
	}
	p, ok := m.(module.Parser)
	if !ok {
		return nil, fmt.Errorf("%s is not a parser", fp.Module)
	}
	var cfg module.Config = module.EmptyConfig{}
	if fp.Config.Kind != 0 {
		cfg = &fp.Config
	}
	deps := module.Deps{Name: "fixture", Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: clk}
	if err := m.Provision(ctx, deps, cfg); err != nil {
		return nil, fmt.Errorf("parser %s: %w", fp.Module, err)
	}
	return p, nil
}

// Expect is a fixture's expected outcome.
type Expect struct {
	// Rules maps rule id to how many signals it raises (Sigma's
	// match_count). Every rule of the pack not listed must raise none.
	Rules map[string]int `yaml:"rules"`
	// Incidents and Keys, when set, must match exactly.
	Incidents *int     `yaml:"incidents,omitempty"`
	Keys      []string `yaml:"keys,omitempty"`
}

// FixtureResult is one fixture's outcome.
type FixtureResult struct {
	Name     string
	Got      Expect
	Lines    int
	Failures []string // empty: passed
	Err      error    // the fixture could not run
}

// OK reports whether the fixture ran and passed.
func (r FixtureResult) OK() bool { return r.Err == nil && len(r.Failures) == 0 }

func (f *Fixture) validate(i int) error {
	name := f.Name
	if name == "" {
		name = fmt.Sprintf("#%d", i+1)
	}
	switch {
	case f.LogType == "":
		return fmt.Errorf("test %s: log_type (parser tag) is required", name)
	case (f.Log == "") == (f.LogFile == ""):
		return fmt.Errorf("test %s: give exactly one of log and log_file", name)
	case f.Parser != nil && !strings.HasPrefix(f.Parser.Module, "parser."):
		return fmt.Errorf("test %s: parser.module must name a parser module (parser.regex, parser.json, …)", name)
	}
	return nil
}

// FixtureParsers provisions every registered parser with its defaults. The
// caller decides which parser modules are linked in.
func FixtureParsers(ctx context.Context, clk clock.Clock) ([]module.Parser, error) {
	deps := module.Deps{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: clk}
	var out []module.Parser
	for _, id := range module.IDs() {
		if !strings.HasPrefix(id, "parser.") {
			continue
		}
		m, err := module.New(id)
		if err != nil {
			return nil, err
		}
		p, ok := m.(module.Parser)
		if !ok {
			continue
		}
		if err := m.Provision(ctx, deps, module.EmptyConfig{}); err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errors.New("no parsers registered")
	}
	return out, nil
}

// fixtureDetectors builds fresh detectors for a pack, the way the daemon
// would run it. A built-in data pack runs inside its module (its section's
// BuiltinUnits).
func fixtureDetectors(p *Pack) ([]module.Detector, error) {
	if p.Builtin {
		var out []module.Detector
		for _, s := range p.Sections {
			sec, _ := section.Lookup(s.Name)
			if sec.BuiltinUnits == nil {
				continue
			}
			units, err := sec.BuiltinUnits(s.Rules)
			if err != nil {
				return nil, err
			}
			for _, u := range units {
				d, err := u.Build()
				if err != nil {
					return nil, err
				}
				out = append(out, d)
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	pds, err := compile(p, nil, nil)
	if err != nil {
		return nil, err
	}
	out := make([]module.Detector, len(pds))
	for i, d := range pds {
		out[i] = d.Detector
	}
	return out, nil
}

// FiringRuleIDs are the rules of the pack that can raise signals (match-only
// rules never do).
func FiringRuleIDs(p *Pack) []string {
	dets, err := fixtureDetectors(p)
	if err != nil {
		return nil
	}
	var ids []string
	for _, d := range dets {
		rl, ok := d.(module.RuleLister)
		if !ok {
			continue
		}
		for _, r := range rl.Rules() {
			if !strings.HasPrefix(r.Summary, "match-only") {
				ids = append(ids, r.ID)
			}
		}
	}
	sort.Strings(ids)
	return ids
}

// RunFixtures runs every fixture of the pack.
func RunFixtures(ctx context.Context, p *Pack, parsers []module.Parser) []FixtureResult {
	out := make([]FixtureResult, 0, len(p.Tests))
	for i := range p.Tests {
		out = append(out, runFixture(ctx, p, &p.Tests[i], parsers))
	}
	return out
}

// FixtureErrors runs the pack's fixtures and returns one error describing
// every failure, or nil.
func FixtureErrors(ctx context.Context, p *Pack, parsers []module.Parser) error {
	var errs []error
	for _, r := range RunFixtures(ctx, p, parsers) {
		switch {
		case r.Err != nil:
			errs = append(errs, fmt.Errorf("test %q: %w", r.Name, r.Err))
		case len(r.Failures) > 0:
			errs = append(errs, fmt.Errorf("test %q: %s", r.Name, strings.Join(r.Failures, "; ")))
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("pack %s fails its own tests: %w", p.Meta.ID, errors.Join(errs...))
}

func runFixture(ctx context.Context, p *Pack, f *Fixture, parsers []module.Parser) FixtureResult {
	res := FixtureResult{Name: f.Name}
	lines, err := fixtureLines(p, f)
	if err != nil {
		res.Err = err
		return res
	}
	res.Lines = len(lines)
	if f.Parser != nil {
		ps, err := f.Parser.build(ctx, clock.Real{})
		if err != nil {
			res.Err = err
			return res
		}
		parsers = []module.Parser{ps}
	}
	dets, err := fixtureDetectors(p)
	if err != nil {
		res.Err = err
		return res
	}
	counts := map[string]int{}
	corr := correlate.New(fixtureWindow)
	incidents := 0
	keys := map[string]bool{}
	for n, line := range lines {
		if n%1000 == 0 && ctx.Err() != nil {
			res.Err = ctx.Err()
			return res
		}
		rec := model.RawRecord{Source: "fixture", Tag: f.LogType, Line: line}
		for _, ps := range parsers {
			if !ps.Accepts(&rec) {
				continue
			}
			evs, err := ps.Parse(&rec)
			if err != nil || len(evs) == 0 {
				continue
			}
			for i := range evs {
				if len(f.Fields) > 0 && evs[i].Fields == nil {
					evs[i].Fields = map[string]string{}
				}
				for k, v := range f.Fields {
					evs[i].Fields[k] = v
				}
				for _, d := range dets {
					for _, s := range d.Observe(&evs[i]) {
						counts[s.RuleID]++
						if corr.Add(s).New {
							incidents++
						}
						keys[s.Key] = true
					}
				}
			}
			break
		}
	}
	res.Got = Expect{Rules: counts, Incidents: &incidents, Keys: slices.Sorted(func(yield func(string) bool) {
		for k := range keys {
			if !yield(k) {
				return
			}
		}
	})}
	if f.Expect == nil {
		res.Failures = append(res.Failures, "no expect: block (run with --generate to write one)")
		return res
	}
	res.Failures = compareExpect(*f.Expect, res.Got, FiringRuleIDs(p))
	return res
}

func compareExpect(want, got Expect, ruleIDs []string) []string {
	var fails []string
	ids := map[string]bool{}
	for _, id := range ruleIDs {
		ids[id] = true
	}
	for id := range want.Rules {
		if !ids[id] {
			fails = append(fails, fmt.Sprintf("expects rule %s, which this pack does not have", id))
		}
	}
	for _, id := range ruleIDs {
		if w, g := want.Rules[id], got.Rules[id]; w != g {
			fails = append(fails, fmt.Sprintf("rule %s raised %d signals, want %d", id, g, w))
		}
	}
	if want.Incidents != nil && *want.Incidents != *got.Incidents {
		fails = append(fails, fmt.Sprintf("%d incidents, want %d", *got.Incidents, *want.Incidents))
	}
	if want.Keys != nil && !slices.Equal(slices.Sorted(slices.Values(want.Keys)), got.Keys) {
		fails = append(fails, fmt.Sprintf("incident keys %v, want %v", got.Keys, want.Keys))
	}
	sort.Strings(fails)
	return fails
}

func fixtureLines(p *Pack, f *Fixture) ([]string, error) {
	var r io.Reader
	if f.Log != "" {
		r = strings.NewReader(f.Log)
	} else {
		if p.Builtin {
			return nil, errors.New("built-in packs carry their samples inline (log:)")
		}
		path := f.LogFile
		if !filepath.IsAbs(path) {
			path = filepath.Join(filepath.Dir(p.Source), path)
		}
		fh, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer fh.Close()
		r = fh
	}
	var lines []string
	size := 0
	sc := bufio.NewScanner(io.LimitReader(r, MaxFixtureBytes+1))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		size += len(sc.Bytes()) + 1
		if size > MaxFixtureBytes || len(lines) >= MaxFixtureLines {
			return nil, fmt.Errorf("sample larger than %d lines or %d bytes", MaxFixtureLines, MaxFixtureBytes)
		}
		if l := strings.TrimRight(sc.Text(), "\r"); strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	return lines, sc.Err()
}

// ParseRuleFile reads a plain rule file ({rules: [...], tests: [...]}, the
// rule_files of detector.threshold) as a pack with a threshold section, so
// its tests can run too.
func ParseRuleFile(b []byte, source string) (*Pack, error) {
	var rf struct {
		Rules yaml.Node `yaml:"rules"`
		Tests []Fixture `yaml:"tests"`
	}
	if err := yaml.Unmarshal(b, &rf); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	if rf.Rules.Kind == 0 || len(rf.Rules.Content) == 0 {
		return nil, fmt.Errorf("%s: no rules", source)
	}
	sec, ok := section.Lookup("threshold")
	if !ok {
		return nil, fmt.Errorf("%s: the threshold section is not registered (built without detector.threshold?)", source)
	}
	rules, err := sec.Decode(&rf.Rules)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	base := strings.TrimSuffix(filepath.Base(source), filepath.Ext(source))
	p := &Pack{Meta: Meta{ID: "rules." + base, Version: 1, Mode: ModeEnforce}, Sections: []Section{{Name: "threshold", Rules: rules}}, Tests: rf.Tests, Source: source}
	for i := range p.Tests {
		if err := p.Tests[i].validate(i); err != nil {
			return nil, fmt.Errorf("%s: %w", source, err)
		}
	}
	return p, nil
}

// LoadAny parses a pack file, or a plain rule file when it has no pack header.
func LoadAny(name string) (*Pack, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var head struct {
		Pack *Meta `yaml:"pack"`
	}
	_ = yaml.Unmarshal(b, &head)
	if head.Pack == nil {
		return ParseRuleFile(b, name)
	}
	return Parse(b, name, false)
}

// WriteExpectations replaces each test's expect: block in the file with what
// the fixtures produced (`warden rules test --fixtures --generate`). Only
// those blocks change; the rest of the file is kept byte for byte.
func WriteExpectations(name string, results []FixtureResult) error {
	b, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return errors.New("not a YAML mapping")
	}
	root := doc.Content[0]
	var tests *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "tests" {
			tests = root.Content[i+1]
		}
	}
	if tests == nil || tests.Kind != yaml.SequenceNode || len(tests.Content) != len(results) {
		return errors.New("tests: section does not match the fixtures that ran")
	}
	for _, r := range results {
		if r.Err != nil {
			return fmt.Errorf("test %q: %w", r.Name, r.Err)
		}
	}
	lines := strings.SplitAfter(string(b), "\n")
	indentOf := func(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }
	blank := func(l string) bool { return strings.TrimSpace(l) == "" }
	// Edit from the last test up, so earlier line numbers stay valid.
	for i := len(tests.Content) - 1; i >= 0; i-- {
		t := tests.Content[i]
		if t.Kind != yaml.MappingNode || t.Style&yaml.FlowStyle != 0 {
			return fmt.Errorf("test %d: write tests as block mappings to use --generate", i+1)
		}
		col := t.Column - 1 // indentation of the test's keys
		start := t.Line - 1
		end := start + 1 // first line after the test
		for end < len(lines) && (blank(lines[end]) || indentOf(lines[end]) >= col) {
			end++
		}
		for end > start+1 && blank(lines[end-1]) {
			end--
		}
		block := expectText(strings.Repeat(" ", col), results[i].Got)
		from, to := end, end // insert at the end of the test by default
		for j := 0; j+1 < len(t.Content); j += 2 {
			if k := t.Content[j]; k.Value == "expect" {
				from, to = k.Line-1, k.Line
				for to < end && (blank(lines[to]) || indentOf(lines[to]) > col) {
					to++
				}
				for to > from+1 && blank(lines[to-1]) {
					to--
				}
			}
		}
		if from == len(lines) && from > 0 && !strings.HasSuffix(lines[from-1], "\n") {
			lines[from-1] += "\n"
		}
		lines = slices.Concat(lines[:from], []string{block}, lines[to:])
	}
	out := strings.Join(lines, "")
	var check yaml.Node
	if err := yaml.Unmarshal([]byte(out), &check); err != nil {
		return fmt.Errorf("generated file does not parse (not written): %w", err)
	}
	tmp := name + ".tmp"
	if err := os.WriteFile(tmp, []byte(out), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, name)
}

// expectText renders an expect: block at the given indentation.
func expectText(ind string, got Expect) string {
	ids := make([]string, 0, len(got.Rules))
	for id, n := range got.Rules {
		if n > 0 {
			ids = append(ids, fmt.Sprintf("%s: %d", id, n))
		}
	}
	sort.Strings(ids)
	keys := make([]string, len(got.Keys))
	for i, k := range got.Keys {
		keys[i] = strconv.Quote(k)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%sexpect:\n", ind)
	fmt.Fprintf(&b, "%s  rules: { %s }\n", ind, strings.Join(ids, ", "))
	if len(ids) == 0 {
		b.Reset()
		fmt.Fprintf(&b, "%sexpect:\n%s  rules: {}\n", ind, ind)
	}
	fmt.Fprintf(&b, "%s  incidents: %d\n", ind, *got.Incidents)
	if len(keys) > 0 {
		fmt.Fprintf(&b, "%s  keys: [%s]\n", ind, strings.Join(keys, ", "))
	}
	return b.String()
}

var (
	parsersOnce sync.Once
	parsersVal  []module.Parser
	parsersErr  error
)

// checkFixtures runs a loading pack's own tests; a pack that fails them is
// not loaded (on reload, the running set is kept).
func checkFixtures(p *Pack) error {
	if len(p.Tests) == 0 {
		return nil
	}
	parsersOnce.Do(func() { parsersVal, parsersErr = FixtureParsers(context.Background(), clock.Real{}) })
	if parsersErr != nil {
		return parsersErr
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return FixtureErrors(ctx, p, parsersVal)
}
