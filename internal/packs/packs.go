// Package packs loads rule packs: single YAML files that ship new detection as
// data instead of a release.
//
//	pack:
//	  id: cve-2026-12345
//	  version: 3
//	  description: Payloads for the FooCMS template injection
//	  references: [https://nvd.nist.gov/vuln/detail/CVE-2026-12345]
//	  mode: monitor            # monitor (default) | enforce
//	  expires: 2027-03-01      # optional; inactive after this date
//	threshold:                 # detector.threshold rules
//	  - id: cve-2026-12345-probe
//	    match: { kind: http.req, path: "*/foo/render*" }
//	    group_by: src_ip
//	    count: 1
//	    window: 10m
//	    severity: high
//	    propose: { kind: block_ip }
//	pathprobe:                 # detector.pathprobe patterns, scored per pack
//	  - { contains: "{{constructor", weight: 3 }
//
// Every other top-level key is a section registered by the engine it belongs
// to (internal/packs/section): threshold, pathprobe and ua_classes today.
// Each pack is validated on its own: an error or an id clash fails that pack
// only. Packs in monitor mode decide as usual but never execute (policy turns
// their verdicts into dry runs). Built-in packs are data read by modules
// (path-probe defaults, User-Agent classes) and are listed for reference.
package packs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/packs/section"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Modes.
const (
	ModeMonitor = "monitor"
	ModeEnforce = "enforce"
)

// Meta is a pack's header.
type Meta struct {
	ID          string   `yaml:"id"`
	Version     int      `yaml:"version"`
	Description string   `yaml:"description"`
	References  []string `yaml:"references"`
	Mode        string   `yaml:"mode"`
	Expires     string   `yaml:"expires"` // YYYY-MM-DD, inclusive
}

// Pack is one parsed rule pack.
type Pack struct {
	Meta  Meta      `yaml:"pack"`
	Tests []Fixture `yaml:"tests"` // samples the pack must handle as expected
	// Sections are the pack's registered sections, in the pack's order.
	Sections []Section `yaml:"-"`

	Source  string    `yaml:"-"`
	Builtin bool      `yaml:"-"`
	UsedBy  string    `yaml:"-"` // module that reads a built-in data pack
	Hash    string    `yaml:"-"`
	expires time.Time // zero: never
}

// Section is one section of a pack.
type Section struct {
	Name  string
	Rules section.Rules
}

// Section returns the pack's section by name, or nil.
func (p *Pack) Section(name string) section.Rules {
	for _, s := range p.Sections {
		if s.Name == name {
			return s.Rules
		}
	}
	return nil
}

var idRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,62}[a-z0-9]$`)

// Parse decodes and validates one pack. Unknown fields are errors, so typos
// don't silently disable a rule; a top-level key no engine registered is an
// unknown section.
func Parse(b []byte, source string, builtin bool) (*Pack, error) {
	var doc struct {
		Meta  Meta                 `yaml:"pack"`
		Tests []Fixture            `yaml:"tests"`
		Rest  map[string]yaml.Node `yaml:",inline"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	p := &Pack{Meta: doc.Meta, Tests: doc.Tests}
	sum := sha256.Sum256(b)
	p.Source, p.Builtin, p.Hash = source, builtin, hex.EncodeToString(sum[:])
	for _, name := range keyOrder(b, doc.Rest) {
		sec, ok := section.Lookup(name)
		if !ok {
			return nil, fmt.Errorf("%s: unknown section %q (sections: pack, tests, %s)", source, name, strings.Join(section.Names(), ", "))
		}
		n := doc.Rest[name]
		r, err := sec.Decode(&n)
		if err != nil {
			return nil, fmt.Errorf("%s: pack %s: %s: %w", source, p.Meta.ID, name, err)
		}
		p.Sections = append(p.Sections, Section{Name: name, Rules: r})
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return p, nil
}

// keyOrder lists the section keys in the order the pack writes them, so its
// rules list in that order too.
func keyOrder(b []byte, rest map[string]yaml.Node) []string {
	var root yaml.Node
	var out []string
	if yaml.Unmarshal(b, &root) == nil && len(root.Content) == 1 && root.Content[0].Kind == yaml.MappingNode {
		m := root.Content[0]
		for i := 0; i+1 < len(m.Content); i += 2 {
			if _, ok := rest[m.Content[i].Value]; ok {
				out = append(out, m.Content[i].Value)
			}
		}
	}
	if len(out) != len(rest) { // cannot happen for a document that decoded; keep every key
		out = out[:0]
		for k := range rest {
			out = append(out, k)
		}
		sort.Strings(out)
	}
	return out
}

func (p *Pack) validate() error {
	m := &p.Meta
	switch {
	case m.ID == "":
		return errors.New("pack.id is required (is this a rule pack? it needs a `pack:` header)")
	case !idRE.MatchString(m.ID):
		return fmt.Errorf("pack.id %q: use lower-case letters, digits, '-' and '.'", m.ID)
	case m.Version < 1:
		return fmt.Errorf("pack %s: version must be >= 1", m.ID)
	}
	switch m.Mode {
	case "":
		m.Mode = ModeMonitor
	case ModeMonitor, ModeEnforce:
	default:
		return fmt.Errorf("pack %s: mode must be monitor or enforce", m.ID)
	}
	if m.Expires != "" {
		t, err := time.Parse("2006-01-02", m.Expires)
		if err != nil {
			return fmt.Errorf("pack %s: expires must be YYYY-MM-DD", m.ID)
		}
		p.expires = t.AddDate(0, 0, 1) // inclusive: active through that day (UTC)
	}
	n := 0
	for _, s := range p.Sections {
		n += s.Rules.Len()
	}
	if n == 0 {
		return fmt.Errorf("pack %s: no rules", m.ID)
	}
	for i := range p.Tests {
		if err := p.Tests[i].validate(i); err != nil {
			return fmt.Errorf("pack %s: %w", m.ID, err)
		}
	}
	return nil
}

// RuleIDs are the ids of the pack's rules.
func (p *Pack) RuleIDs() []string {
	var ids []string
	for _, s := range p.Sections {
		ids = append(ids, s.Rules.RuleIDs(p.Meta.ID)...)
	}
	return ids
}

// Expired reports whether the pack's expiry date has passed.
func (p *Pack) Expired(now time.Time) bool { return !p.expires.IsZero() && !now.Before(p.expires) }

func (p *Pack) info() core.PackInfo {
	return core.PackInfo{
		ID: p.Meta.ID, Version: p.Meta.Version, Description: p.Meta.Description, References: p.Meta.References,
		Mode: p.Meta.Mode, DeclaredMode: p.Meta.Mode, Source: p.Source, Hash: p.Hash, Builtin: p.Builtin, UsedBy: p.UsedBy,
		Rules: p.RuleIDs(), Expires: p.Meta.Expires,
	}
}

// Builtin returns the packs shipped in the binary: the data packs that
// registered sections carry (path-probe defaults, User-Agent classes). They
// are read by their modules (UsedBy) and are not compiled into extra
// detectors.
func Builtin() []*Pack {
	var out []*Pack
	for _, name := range section.Names() {
		sec, _ := section.Lookup(name)
		if sec.Builtin == nil {
			continue
		}
		p, err := Parse(sec.Builtin, "builtin:"+name, true)
		if err != nil {
			panic(err) // covered by tests; a broken built-in pack is a build bug
		}
		p.Source, p.UsedBy = "builtin:"+p.Meta.ID, sec.UsedBy
		out = append(out, p)
	}
	return out
}

// Result is a loaded and compiled pack set.
type Result struct {
	Detectors []core.PackDetector
	Modes     map[string]string // rule id -> mode
	Info      []core.PackInfo   // every pack, including failed and inactive ones
	Errors    []error
	// Cache maps each compiled detector's key (name + rule definition hash)
	// to its inner detector, so the next Build can reuse unchanged ones and
	// keep their window state.
	Cache map[string]module.Detector
	// active are the loaded, unexpired operator packs (for data sections).
	active []*Pack
}

// Build loads the built-in packs and every *.yaml file in dirs, validates each
// pack on its own, and compiles the active ones. taken holds rule ids already
// in use (configured detectors, approved drafts) with their owner.
func Build(dirs []string, taken map[string]string, now time.Time) *Result {
	return BuildReusing(dirs, taken, now, nil)
}

// BuildReusing is Build, reusing detectors from a previous Result's Cache
// whose rule definition is unchanged.
func BuildReusing(dirs []string, taken map[string]string, now time.Time, cache map[string]module.Detector) *Result {
	res := &Result{Modes: map[string]string{}, Cache: map[string]module.Detector{}}
	used := map[string]string{}
	for k, v := range taken {
		used[k] = v
	}
	packIDs := map[string]string{}
	fail := func(info core.PackInfo, err error) {
		info.Error = err.Error()
		res.Info = append(res.Info, info)
		res.Errors = append(res.Errors, err)
	}

	for _, p := range Builtin() {
		packIDs[p.Meta.ID] = p.Source
		res.Info = append(res.Info, p.info())
	}

	for _, dir := range dirs {
		files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
		if err != nil {
			res.Errors = append(res.Errors, err)
			continue
		}
		sort.Strings(files)
		for _, f := range files {
			if strings.HasPrefix(filepath.Base(f), ".") {
				continue // hidden: editor swap and temp files
			}
			b, err := os.ReadFile(f)
			if err != nil {
				fail(core.PackInfo{Source: f}, err)
				continue
			}
			p, err := Parse(b, f, false)
			if err != nil {
				fail(core.PackInfo{Source: f}, err)
				continue
			}
			info := p.info()
			if other, dup := packIDs[p.Meta.ID]; dup {
				fail(info, fmt.Errorf("%s: pack id %q is already used by %s", f, p.Meta.ID, other))
				continue
			}
			if err := clash(p, used); err != nil {
				fail(info, fmt.Errorf("%s: %w", f, err))
				continue
			}
			packIDs[p.Meta.ID] = f
			if p.Expired(now) {
				info.Inactive = "expired on " + p.Meta.Expires
				res.Info = append(res.Info, info)
				continue
			}
			if err := checkFixtures(p); err != nil {
				fail(info, fmt.Errorf("%s: %w", f, err))
				continue
			}
			dets, err := compile(p, cache, res.Cache)
			if err != nil {
				fail(info, fmt.Errorf("%s: %w", f, err))
				continue
			}
			for _, id := range p.RuleIDs() {
				used[id] = "pack " + p.Meta.ID
				res.Modes[id] = p.Meta.Mode
			}
			res.Detectors = append(res.Detectors, dets...)
			res.Info = append(res.Info, info)
			res.active = append(res.active, p)
		}
	}
	return res
}

func clash(p *Pack, used map[string]string) error {
	for _, id := range p.RuleIDs() {
		if owner, ok := used[id]; ok {
			return fmt.Errorf("rule id %q is already used by %s", id, owner)
		}
	}
	return nil
}

// Compile turns a pack into detectors through its sections: one per
// threshold rule (so a reload can keep the state of unchanged rules), one
// for its path-probe patterns, and so on.
func Compile(p *Pack) ([]core.PackDetector, error) { return compile(p, nil, nil) }

func compile(p *Pack, reuse, keep map[string]module.Detector) ([]core.PackDetector, error) {
	var out []core.PackDetector
	for _, s := range p.Sections {
		units, err := s.Rules.Units(p.Meta.ID)
		if err != nil {
			return nil, err
		}
		for _, u := range units {
			name := "pack:" + p.Meta.ID + "/" + u.Name
			key := name + "@" + defHash(u.Def)
			inner, ok := reuse[key]
			if !ok {
				d, err := u.Build()
				if err != nil {
					return nil, err
				}
				inner = d
			}
			if keep != nil {
				keep[key] = inner
			}
			out = append(out, core.PackDetector{Name: name, Detector: &annotated{Detector: inner, p: p, mode: p.Meta.Mode}})
		}
	}
	return out, nil
}

// defHash identifies a rule definition: same YAML, same detector state.
func defHash(v any) string {
	b, err := yaml.Marshal(v)
	if err != nil {
		return "?"
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// annotated adds the pack's identity to a detector's rule listing.
type annotated struct {
	module.Detector
	p    *Pack
	mode string // effective mode (declared, or the operator's promotion)
}

func (a *annotated) Observe(e *model.Event) []model.Signal { return a.Detector.Observe(e) }

func (a *annotated) Rules() []module.RuleInfo {
	rl, ok := a.Detector.(module.RuleLister)
	if !ok {
		return nil
	}
	infos := rl.Rules()
	for i := range infos {
		infos[i].Pack, infos[i].PackVersion, infos[i].Source, infos[i].Mode = a.p.Meta.ID, a.p.Meta.Version, a.p.Source, a.mode
		if infos[i].Description == "" {
			infos[i].Description = a.p.Meta.Description
		}
	}
	return infos
}

// Apply builds the packs for cfg's rule dirs and installs them in the engine.
func Apply(e *core.Engine, dirs []string, now time.Time) *Result {
	res := Build(dirs, e.NonPackRuleIDs(), now)
	e.SetPacks(res.Detectors, res.Modes, res.Info)
	res.InstallData()
	return res
}

// InstallData hands each data section (ua_classes, yara) the content of the
// active operator packs, so a reload that drops a pack drops its data too.
// Apply calls it; a job that only needs the data (warden scan) calls it
// after Build.
func (res *Result) InstallData() {
	for _, name := range section.Names() {
		sec, _ := section.Lookup(name)
		if sec.Install == nil {
			continue
		}
		var all []section.Installed
		for _, p := range res.active {
			if r := p.Section(name); r != nil {
				all = append(all, section.Installed{PackID: p.Meta.ID, Rules: r})
			}
		}
		if err := sec.Install(all); err != nil {
			res.Errors = append(res.Errors, fmt.Errorf("section %s: %w", name, err))
		}
	}
}

// packOf returns the pack id of a compiled detector name ("pack:<id>/<rule>").
func packOf(name string) string {
	id, _, _ := strings.Cut(strings.TrimPrefix(name, "pack:"), "/")
	return id
}

// setMode changes a pack's effective mode in a built result in place.
func (res *Result) setMode(packID, mode string) {
	for i, d := range res.Detectors {
		if a, ok := d.Detector.(*annotated); ok && packOf(d.Name) == packID {
			res.Detectors[i].Detector = &annotated{Detector: a.Detector, p: a.p, mode: mode}
		}
	}
	// Every rule of the pack, including those of data sections (yara),
	// which compile to no detector.
	if p := res.pack(packID); p != nil {
		for _, id := range p.RuleIDs() {
			res.Modes[id] = mode
		}
	}
	for i := range res.Info {
		if res.Info[i].ID == packID && res.Info[i].Error == "" && !res.Info[i].Builtin {
			res.Info[i].Mode = mode
			res.Info[i].Promoted = mode != res.Info[i].DeclaredMode
		}
	}
}

// pack returns the parsed pack behind a loaded pack id.
func (res *Result) pack(id string) *Pack {
	for _, p := range res.active {
		if p.Meta.ID == id {
			return p
		}
	}
	return nil
}

// compiles reports whether a loaded pack compiled to at least one detector.
func (res *Result) compiles(id string) bool {
	for _, d := range res.Detectors {
		if packOf(d.Name) == id {
			return true
		}
	}
	return false
}
