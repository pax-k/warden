package uaclass

import (
	"fmt"
	"reflect"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/packs/section"
)

// Limits on a pack's ua_classes (operator packs may carry them since G6a).
const (
	maxPackClasses = 100
	maxMarkers     = 200
	minMarkerLen   = 3
)

var classNameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)

// packClasses is a pack's `ua_classes:` section: data for the classifier
// parser.nginx and the access-log parsers use, not a detector.
type packClasses []Class

func (c packClasses) Len() int                             { return len(c) }
func (c packClasses) RuleIDs(string) []string              { return nil }
func (c packClasses) Units(string) ([]section.Unit, error) { return nil, nil }

// reserved names: the built-in classes and the classifier's own answers.
func reserved(name string) bool {
	if name == Empty || name == Other {
		return true
	}
	for _, c := range Default {
		if c.Name == name {
			return true
		}
	}
	return false
}

func decodePack(n *yaml.Node) (section.Rules, error) {
	var cs []Class
	if err := section.Strict(n, &cs); err != nil {
		return nil, err
	}
	// An operator pack may add classes but not take over the built-in ones:
	// shipped rules match on them (http-scanner-ua on scanner), and a pack
	// in monitor mode must not change what enforced rules see.
	if !reflect.DeepEqual(cs, Default) {
		for _, c := range cs {
			if reserved(c.Name) {
				return nil, fmt.Errorf("ua_classes: %q is a built-in class; give yours another name", c.Name)
			}
		}
	}
	if len(cs) > maxPackClasses {
		return nil, fmt.Errorf("ua_classes: at most %d classes", maxPackClasses)
	}
	for i, c := range cs {
		if !classNameRE.MatchString(c.Name) {
			return nil, fmt.Errorf("ua_classes %d: name %q is lower-case letters, digits and '-'", i, c.Name)
		}
		if len(c.Markers) == 0 || len(c.Markers) > maxMarkers {
			return nil, fmt.Errorf("ua_classes %s: 1 to %d markers", c.Name, maxMarkers)
		}
		for _, m := range c.Markers {
			if len(strings.TrimSpace(m)) < minMarkerLen {
				return nil, fmt.Errorf("ua_classes %s: marker %q is shorter than %d characters (it would match too much)", c.Name, m, minMarkerLen)
			}
		}
	}
	return packClasses(cs), nil
}

func init() {
	section.Register(section.Section{
		Name: "ua_classes", Decode: decodePack,
		Builtin: PackYAML, UsedBy: "parser.nginx",
		// Operator packs' classes go first in the shared classifier; the
		// built-in pack is the Default table already.
		Install: func(all []section.Installed) error {
			var cs []Class
			for _, in := range all {
				cs = append(cs, in.Rules.(packClasses)...)
			}
			SetPackClasses(cs)
			return nil
		},
	})
}
