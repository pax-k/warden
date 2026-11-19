package pathprobe

import (
	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/packs/section"
	"github.com/pax-k/warden/pkg/module"
)

// PackRuleID is the rule id of a pack's pathprobe section.
func PackRuleID(packID string) string { return packID + "-path-probe" }

// packPatterns is a pack's `pathprobe:` section (G6a): its patterns are
// scored per pack, by one detector.
type packPatterns []Pattern

func (p packPatterns) Len() int { return len(p) }

func (p packPatterns) RuleIDs(packID string) []string {
	ids := []string{PackRuleID(packID)}
	for _, x := range p {
		if len(x.CVE) > 0 {
			return append(ids, AnsweredRuleID(PackRuleID(packID)))
		}
	}
	return ids
}

func (p packPatterns) Units(packID string) ([]section.Unit, error) {
	return []section.Unit{{Name: "path-probe", Def: []Pattern(p), Build: func() (module.Detector, error) {
		return New(PackRuleID(packID), p, Options{})
	}}}, nil
}

func init() {
	section.Register(section.Section{
		Name: "pathprobe",
		Decode: func(n *yaml.Node) (section.Rules, error) {
			var ps []Pattern
			if err := section.Strict(n, &ps); err != nil {
				return nil, err
			}
			if err := ValidatePatterns(ps); err != nil {
				return nil, err
			}
			return packPatterns(ps), nil
		},
		// The built-in pack holds the patterns detector.pathprobe uses when
		// its config sets none; its fixtures run as that detector.
		Builtin: PackYAML,
		UsedBy:  "detector.pathprobe",
		BuiltinUnits: func(r section.Rules) ([]section.Unit, error) {
			p := r.(packPatterns)
			return []section.Unit{{Name: "path-probe", Def: []Pattern(p), Build: func() (module.Detector, error) {
				return New(RuleID, p, Options{})
			}}}, nil
		},
	})
}
