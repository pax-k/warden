package threshold

import (
	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/packs/section"
	"github.com/pax-k/warden/pkg/module"
)

// packRules is a pack's `threshold:` section (G6a).
type packRules []Rule

func (r packRules) Len() int { return len(r) }

func (r packRules) RuleIDs(string) []string {
	ids := make([]string, 0, len(r))
	for _, x := range r {
		ids = append(ids, x.ID)
	}
	return ids
}

// Units compiles one detector per rule, so a reload keeps the state of
// unchanged rules. A correlation rule carries the match-only rules it
// references, so editing one of those also changes its definition.
func (r packRules) Units(string) ([]section.Unit, error) {
	byID := map[string]Rule{}
	for _, x := range r {
		byID[x.ID] = x
	}
	out := make([]section.Unit, 0, len(r))
	for _, x := range r {
		set := []Rule{x}
		for _, ref := range x.Rules {
			set = append(set, byID[ref])
		}
		id := x.ID
		out = append(out, section.Unit{Name: id, Def: set, Build: func() (module.Detector, error) {
			d, err := NewDetector(set, 0)
			if err != nil {
				return nil, err
			}
			return d.ListOnly(id), nil
		}})
	}
	return out, nil
}

// DecodeSection reads a list of rules (a pack's threshold: section, or a
// rule file's rules:) and validates them.
func DecodeSection(n *yaml.Node) (section.Rules, error) {
	var rs []Rule
	if err := section.Strict(n, &rs); err != nil {
		return nil, err
	}
	if err := ValidateRules(rs); err != nil {
		return nil, err
	}
	return packRules(rs), nil
}

func init() {
	section.Register(section.Section{Name: "threshold", Decode: DecodeSection})
}
