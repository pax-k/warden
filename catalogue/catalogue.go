// Package catalogue holds data installed with warden under
// /usr/share/warden/catalogue: the deployment targets `warden init --target`
// reads. The files are embedded too, so init works without the install.
package catalogue

import (
	_ "embed"
	"fmt"
	"os"
	"slices"

	"gopkg.in/yaml.v3"
)

// Dir is where packages install the catalogue.
const Dir = "/usr/share/warden/catalogue"

//go:embed targets.yaml
var targetsYAML []byte

// Target is one deployment target.
type Target struct {
	Name       string            `yaml:"name"`
	Summary    string            `yaml:"summary"`
	Match      []string          `yaml:"match"`
	Enforce    bool              `yaml:"enforce"`
	NeverTouch []string          `yaml:"never_touch"`
	Requires   []string          `yaml:"requires"`
	Lost       []string          `yaml:"lost"`
	Reason     string            `yaml:"reason"`
	Reasons    map[string]string `yaml:"reasons"`
}

// Targets is the parsed targets file.
type Targets struct {
	Targets []Target `yaml:"targets"`
}

// Names lists the targets in file order.
func (t Targets) Names() []string {
	out := make([]string, len(t.Targets))
	for i, x := range t.Targets {
		out[i] = x.Name
	}
	return out
}

// Get returns the named target.
func (t Targets) Get(name string) (Target, bool) {
	for _, x := range t.Targets {
		if x.Name == name {
			return x, true
		}
	}
	return Target{}, false
}

// ForKind returns the first target that matches a platform kind.
func (t Targets) ForKind(kind string) (Target, bool) {
	for _, x := range t.Targets {
		if slices.Contains(x.Match, kind) {
			return x, true
		}
	}
	return Target{}, false
}

// ReasonFor says why a target does not enforce, for one cause (a platform
// kind, "netns" or "nftables").
func (x Target) ReasonFor(cause string) string {
	if r := x.Reasons[cause]; r != "" {
		return r
	}
	return x.Reason
}

// Embedded returns the targets built into the binary.
func Embedded() Targets {
	t, err := ParseTargets(targetsYAML)
	if err != nil {
		panic("catalogue/targets.yaml: " + err.Error()) // caught by the tests
	}
	return t
}

// LoadTargets reads a targets file. A missing file is not an error: the
// embedded copy is returned with ok false.
func LoadTargets(path string) (t Targets, fromFile bool, err error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return Embedded(), false, nil
	}
	if err != nil {
		return Embedded(), false, err
	}
	t, err = ParseTargets(b)
	if err != nil {
		return Embedded(), false, fmt.Errorf("%s: %w", path, err)
	}
	return t, true, nil
}

// ParseTargets parses and checks a targets file.
func ParseTargets(b []byte) (Targets, error) {
	var t Targets
	if err := yaml.Unmarshal(b, &t); err != nil {
		return t, err
	}
	seen := map[string]bool{}
	for _, x := range t.Targets {
		if x.Name == "" {
			return t, fmt.Errorf("a target has no name")
		}
		if seen[x.Name] {
			return t, fmt.Errorf("target %q listed twice", x.Name)
		}
		seen[x.Name] = true
		if !x.Enforce && x.Reason == "" {
			return t, fmt.Errorf("target %q does not enforce and gives no reason", x.Name)
		}
	}
	for _, need := range []string{"host", "detect-only"} {
		if !seen[need] {
			return t, fmt.Errorf("target %q is missing", need)
		}
	}
	return t, nil
}
