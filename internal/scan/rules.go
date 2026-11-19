// Package scan is YARA file scanning (I7a): the `yara` pack section, the
// catalogue of loaded YARA rules, and the `warden scan` job that walks the
// configured roots and reports hits to the daemon (ADR 0006). The engine is
// yargo, a pure-Go YARA subset: its regexes run on go-re2 compiled to Go
// (wasm2go), so it needs neither cgo nor executable memory.
//
// A pack's YARA rules look like this:
//
//	pack: {id: our-webshells, version: 1}
//	yara:
//	  author: Example Ltd     # default for rules without meta.author
//	  license: MIT           # default for rules without meta.license
//	  source: |
//	    rule php_eval_post {
//	      meta:
//	        description = "eval of request input"
//	        severity = "high"
//	      strings:
//	        $a = /eval\s*\(\s*\$_(POST|GET|REQUEST)/
//	      condition: $a
//	    }
//
// A section with `engine: yr` (I7c) runs with the YARA-X binary set in
// scan.yr instead, for rules yargo cannot run (most third-party rules, and
// modules such as math, hash and elf). The daemon never runs yr: it reads
// those rules' names and meta with a small lexer (yrRules), and the job
// compiles and runs them (engine.go).
//
// Each YARA rule is a warden rule with the id <pack>-<rule name in lower
// case, "_" as "-">. The job never acts: a hit becomes a finding and a
// file.yara event in the daemon, which decides their severity (info while
// the pack is in monitor).
package scan

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sansecio/yargo/ast"
	"github.com/sansecio/yargo/parser"
	"github.com/sansecio/yargo/scanner"
	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/packs/section"
	"github.com/pax-k/warden/pkg/model"
)

// Sample is one test of a yara section.
type Sample struct {
	Name    string   `yaml:"name"`
	Content string   `yaml:"content"`
	Expect  []string `yaml:"expect"` // YARA rule names
}

// Limits on one pack's section. They bound what the daemon parses and
// compiles from a pack file.
const (
	MaxSource   = 1 << 20
	MaxRules    = 500
	maxMetaText = 300
)

// Rule is one loaded YARA rule as warden knows it.
type Rule struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"` // the YARA rule name
	Pack        string         `json:"pack"`
	Author      string         `json:"author"`
	License     string         `json:"license"`
	Description string         `json:"description,omitempty"`
	Severity    model.Severity `json:"severity"`
}

// Set is one pack's yara section: checked, with its rules' metadata, and
// compiled.
type Set struct {
	// Engine runs the rules: yargo (the default, in the binary) or yr, the
	// YARA-X binary set in scan.yr (I7c), for rules yargo cannot run.
	Engine  string `yaml:"engine"`
	Author  string `yaml:"author"`
	License string `yaml:"license"`
	Source  string `yaml:"source"`
	// Tests are file contents and the rule names each must match (none:
	// it must match nothing). They run whenever the pack loads.
	Tests []Sample `yaml:"tests"`

	rules    []Rule         // ID and Pack unset: they need the pack id
	compiled *scanner.Rules // yargo only
}

// The engines a yara section can name.
const (
	EngineYargo = "yargo"
	EngineYR    = "yr"
)

var ruleNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// Slug is the rule-id part for a YARA rule name.
func Slug(name string) string { return strings.ReplaceAll(strings.ToLower(name), "_", "-") }

// RuleID is a YARA rule's warden rule id in a pack: <pack>-<slug>, or the
// pack id alone for a rule named like its pack (an approved draft's pack).
func RuleID(packID, name string) string {
	if s := Slug(name); s != packID {
		return packID + "-" + s
	}
	return packID
}

// Check parses and compiles YARA source with yargo and returns the rules'
// metadata. It refuses what yargo cannot run: a syntax or module it lacks,
// a construct it parses but would never match, or a regex it cannot use.
// author and license are the defaults for rules without that meta.
func Check(src, author, license string) ([]Rule, *scanner.Rules, error) {
	if strings.TrimSpace(src) == "" {
		return nil, nil, errors.New("source is empty")
	}
	if len(src) > MaxSource {
		return nil, nil, fmt.Errorf("source is %d bytes, more than %d", len(src), MaxSource)
	}
	rs, err := parser.New().Parse(src)
	if err != nil {
		return nil, nil, fmt.Errorf("outside the rule syntax yargo supports: %w", err)
	}
	if len(rs.Warnings) > 0 {
		return nil, nil, fmt.Errorf("outside yargo's subset (the rule would never match): %s", strings.Join(rs.Warnings, "; "))
	}
	if len(rs.Rules) == 0 || len(rs.Rules) > MaxRules {
		return nil, nil, fmt.Errorf("%d rules; a pack holds 1 to %d", len(rs.Rules), MaxRules)
	}
	out := make([]Rule, 0, len(rs.Rules))
	seen := map[string]string{}
	for _, r := range rs.Rules {
		if !ruleNameRE.MatchString(r.Name) {
			return nil, nil, fmt.Errorf("rule name %q: use letters, digits and _ (at most 64)", r.Name)
		}
		if other, dup := seen[Slug(r.Name)]; dup {
			return nil, nil, fmt.Errorf("rules %q and %q get the same rule id", other, r.Name)
		}
		seen[Slug(r.Name)] = r.Name
		info, err := ruleInfo(r, author, license)
		if err != nil {
			return nil, nil, fmt.Errorf("rule %s: %w", r.Name, err)
		}
		out = append(out, info)
	}
	compiled, err := scanner.Compile(rs)
	if err != nil {
		return nil, nil, fmt.Errorf("yargo cannot compile it: %w", err)
	}
	return out, compiled, nil
}

func ruleInfo(r *ast.Rule, author, license string) (Rule, error) {
	return metaInfo(r.Name, func(k string) (string, error) {
		for _, m := range r.Meta {
			if m.Key == k {
				s, ok := m.Value.(string)
				if !ok {
					return "", fmt.Errorf("meta %s must be a string", k)
				}
				if len(s) > maxMetaText {
					return "", fmt.Errorf("meta %s is longer than %d", k, maxMetaText)
				}
				return strings.TrimSpace(s), nil
			}
		}
		return "", nil
	}, author, license)
}

// metaInfo makes a rule's catalogue entry from its meta.
func metaInfo(name string, meta func(string) (string, error), author, license string) (Rule, error) {
	info := Rule{Name: name, Author: author, License: license, Severity: model.SevHigh}
	for k, dst := range map[string]*string{"author": &info.Author, "license": &info.License, "description": &info.Description} {
		v, err := meta(k)
		if err != nil {
			return Rule{}, err
		}
		if v != "" {
			*dst = v
		}
	}
	if info.Author == "" || info.License == "" {
		return Rule{}, errors.New("needs an author and a licence (meta author and license, or the section's author and license)")
	}
	sev, err := meta("severity")
	if err != nil {
		return Rule{}, err
	}
	if sev != "" {
		s, ok := model.ParseSeverity(sev)
		if !ok {
			return Rule{}, fmt.Errorf("meta severity %q: use info, low, medium, high or critical", sev)
		}
		info.Severity = s
	}
	return info, nil
}

func decode(n *yaml.Node) (section.Rules, error) {
	var s Set
	if err := section.Strict(n, &s); err != nil {
		return nil, err
	}
	s.Author, s.License = strings.TrimSpace(s.Author), strings.TrimSpace(s.License)
	switch s.Engine {
	case "", EngineYargo:
		s.Engine = EngineYargo
	case EngineYR:
		if len(s.Tests) > 0 {
			return nil, errors.New("engine yr: tests run with yargo in the daemon, which never runs yr; check the rules with warden rules check --yr")
		}
		rules, err := CheckYR(s.Source, s.Author, s.License)
		if err != nil {
			return nil, err
		}
		s.rules = rules
		return &s, nil
	default:
		return nil, fmt.Errorf("engine %q: use yargo or yr", s.Engine)
	}
	rules, compiled, err := Check(s.Source, s.Author, s.License)
	if err != nil {
		return nil, err
	}
	s.rules, s.compiled = rules, compiled
	if err := s.runTests(); err != nil {
		return nil, err
	}
	return &s, nil
}

const (
	maxTests       = 100
	maxTestContent = 64 << 10
)

// runTests matches each sample and compares the rule names that fired.
func (s *Set) runTests() error {
	if len(s.Tests) > maxTests {
		return fmt.Errorf("at most %d tests", maxTests)
	}
	p := []Pack{{ID: "t", rules: s.compiled}}
	for i, t := range s.Tests {
		if t.Name == "" || len(t.Content) > maxTestContent {
			return fmt.Errorf("tests[%d]: needs a name and at most %d bytes of content", i, maxTestContent)
		}
		ids, err := Match(p, []byte(t.Content), 5*time.Second)
		if err != nil {
			return fmt.Errorf("test %q: %w", t.Name, err)
		}
		var got []string
		for _, id := range ids {
			got = append(got, s.nameOf(strings.TrimPrefix(id, "t-")))
		}
		want := slices.Clone(t.Expect)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			return fmt.Errorf("test %q: matched %v, want %v", t.Name, got, want)
		}
	}
	return nil
}

func (s *Set) nameOf(slug string) string {
	for _, r := range s.rules {
		if Slug(r.Name) == slug {
			return r.Name
		}
	}
	return slug
}

// TestedElsewhere says why a yr section has no tests here.
func (s *Set) TestedElsewhere() string {
	if s.Engine == EngineYR {
		return "engine yr runs only in warden scan; compile its rules with warden rules check --yr PATH"
	}
	return ""
}

// SelfTested reports that the section's own tests ran on load.
func (s *Set) SelfTested() int { return len(s.Tests) }

// Len, RuleIDs and Units make a Set a section.Rules. A yara section is
// data: it compiles to no detector, and the scan job reads it.
func (s *Set) Len() int { return len(s.rules) }

func (s *Set) RuleIDs(packID string) []string {
	ids := make([]string, len(s.rules))
	for i, r := range s.rules {
		ids[i] = RuleID(packID, r.Name)
	}
	return ids
}

func (s *Set) Units(string) ([]section.Unit, error) { return nil, nil }

// Pack is one active pack's YARA rules, ready to scan with.
type Pack struct {
	ID     string
	Source string         // for the cache key: a changed rule rescans every file
	Engine string         // EngineYargo or EngineYR
	rules  *scanner.Rules // yargo's; nil for yr
}

type catalog struct {
	rules map[string]Rule
	packs []Pack
}

var current atomic.Pointer[catalog]

func install(all []section.Installed) error {
	c := &catalog{rules: map[string]Rule{}}
	for _, in := range all {
		s := in.Rules.(*Set)
		for _, r := range s.rules {
			r.Pack, r.ID = in.PackID, RuleID(in.PackID, r.Name)
			c.rules[r.ID] = r
		}
		c.packs = append(c.packs, Pack{ID: in.PackID, Source: s.Source, Engine: s.Engine, rules: s.compiled})
	}
	current.Store(c)
	return nil
}

// Lookup returns a loaded YARA rule by rule id.
func Lookup(id string) (Rule, bool) {
	c := current.Load()
	if c == nil {
		return Rule{}, false
	}
	r, ok := c.rules[id]
	return r, ok
}

// IsYRPack reports whether id is a loaded pack whose yara section runs
// with yr.
func IsYRPack(id string) bool {
	c := current.Load()
	if c == nil {
		return false
	}
	return slices.ContainsFunc(c.packs, func(p Pack) bool { return p.ID == id && p.Engine == EngineYR })
}

// Rules lists the loaded YARA rules, sorted by id.
func Rules() []Rule {
	c := current.Load()
	if c == nil {
		return nil
	}
	out := make([]Rule, 0, len(c.rules))
	for _, r := range c.rules {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Packs are the active packs' compiled rules (for the job).
func Packs() []Pack {
	c := current.Load()
	if c == nil {
		return nil
	}
	return c.packs
}

// Match scans one file's content with every yargo pack and returns the
// rule ids that matched. timeout bounds each pack's scan. Run also uses yr
// for yr packs.
func Match(packs []Pack, buf []byte, timeout time.Duration) ([]string, error) {
	var ids []string
	var errs []error
	for _, p := range packs {
		if p.rules == nil {
			continue // a yr pack
		}
		var m scanner.MatchRules
		if err := p.rules.ScanMem(buf, 0, timeout, &m); err != nil {
			errs = append(errs, fmt.Errorf("pack %s: %w", p.ID, err))
			continue
		}
		for _, r := range m {
			ids = append(ids, RuleID(p.ID, r.Rule))
		}
	}
	return ids, errors.Join(errs...)
}

func init() {
	section.Register(section.Section{Name: "yara", Decode: decode, Install: install,
		// A draft is one YARA rule (I8c). It is checked like a pack's, and
		// warden-scan.service runs its clean scan; the daemon never scans.
		Draft: &section.Draft{Data: true, Validate: func(r section.Rules) error {
			if r.Len() != 1 {
				return fmt.Errorf("a YARA draft holds exactly one rule, found %d", r.Len())
			}
			if r.(*Set).Engine != EngineYargo {
				return errors.New("a YARA draft runs with yargo (engine yr is for vendored and operator packs)")
			}
			return nil
		}}})
}
