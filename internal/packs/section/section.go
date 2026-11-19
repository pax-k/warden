// Package section is the registry of rule pack sections (G6a): each
// top-level key of a pack other than `pack:` and `tests:` belongs to an
// engine that registered it (threshold, pathprobe, ua_classes, and later
// YARA, attribution, shape, exec). internal/packs loads, validates,
// compiles, tests and backtests packs through this registry and imports no
// concrete detector or parser; the engines register from their own
// packages.
package section

import (
	"bytes"
	"fmt"
	"slices"
	"sort"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/module"
)

// Unit is one detector a section compiles for a pack.
type Unit struct {
	// Name is the detector's name within the pack ("pack:<id>/<name>").
	Name string
	// Def is the definition the detector is built from: a reload reuses a
	// detector (and keeps its window state) when its Def is unchanged.
	Def any
	// Build makes a fresh detector.
	Build func() (module.Detector, error)
}

// Rules is one section of one pack, decoded and validated.
type Rules interface {
	// Len is how many entries the section holds (a pack with none in any
	// section is refused).
	Len() int
	// RuleIDs are the rule ids the section adds to a pack, which must not
	// clash with any other rule.
	RuleIDs(packID string) []string
	// Units are the detectors it compiles to; data sections have none.
	Units(packID string) ([]Unit, error)
}

// Section is one registered section kind.
type Section struct {
	// Name is the top-level YAML key.
	Name string
	// Decode reads and validates the section's node.
	Decode func(n *yaml.Node) (Rules, error)
	// Builtin, when set, is a data pack shipped in the binary for this
	// section, read by UsedBy (a module id).
	Builtin []byte
	UsedBy  string
	// BuiltinUnits, when set, are the detectors the built-in pack runs as
	// inside its module (its fixtures run through them).
	BuiltinUnits func(r Rules) ([]Unit, error)
	// Install, for data sections, hands the section's content from every
	// active operator pack to the module that uses it.
	Install func(all []Installed) error
	// Draft, when set, lets internal/drafts take a single entry of this
	// section as a rule draft (G6b). nil: the section can't be drafted.
	Draft *Draft
}

// Draft is what a section adds to drafting. A draft is one entry that
// compiles to exactly one detector; internal/drafts checks that, the id and
// clashes, then simulates, queues, attaches and retires it through Units.
type Draft struct {
	// Validate refuses what a section doesn't let a draft set (drafts are
	// often model-written: labels that steer policy, a ban on a field the
	// attacker writes). The entry has already passed Decode.
	Validate func(r Rules) error
	// Canonical is the text stored and reviewed for the entry. nil: the
	// section's own key over a one-item list.
	Canonical func(r Rules) ([]byte, error)
	// ProposesKind is the action kind the entry proposes, for the
	// simulation's report ("" when it proposes nothing).
	ProposesKind func(r Rules) string
	// Data marks a data section's draft (yara, I8c): it compiles to no
	// detector. internal/drafts stores it with a pending result that its
	// module fills in later, and approves it as a pack of its own in
	// monitor, named after its rule id, which the module then reads.
	Data bool
}

// Installed is one active pack's content for a section.
type Installed struct {
	PackID string
	Rules  Rules
}

var (
	mu       sync.RWMutex
	sections = map[string]Section{}
)

// Register adds a section. It panics on a bad or duplicate registration,
// which is a build bug (registration runs in init).
func Register(s Section) {
	mu.Lock()
	defer mu.Unlock()
	switch {
	case s.Name == "" || s.Name == "pack" || s.Name == "tests" || s.Decode == nil:
		panic(fmt.Sprintf("section: bad registration %q", s.Name))
	case sections[s.Name].Name != "":
		panic(fmt.Sprintf("section: %q registered twice", s.Name))
	}
	sections[s.Name] = s
}

// Lookup returns a registered section.
func Lookup(name string) (Section, bool) {
	mu.RLock()
	defer mu.RUnlock()
	s, ok := sections[name]
	return s, ok
}

// Names lists the registered sections, sorted.
func Names() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(sections))
	for n := range sections {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Unregister removes a section (tests only).
func Unregister(name string) {
	mu.Lock()
	defer mu.Unlock()
	delete(sections, name)
}

// Strict decodes n into out and refuses unknown fields, so a typo in a
// pack fails it instead of silently dropping a rule.
func Strict(n *yaml.Node, out any) error {
	b, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		// The decoder's line numbers count from the section's start.
		return fmt.Errorf("in the section starting at line %d: %w", n.Line, err)
	}
	return nil
}

// Known reports whether name is a registered section (for error messages).
func Known(name string) bool { return slices.Contains(Names(), name) }
