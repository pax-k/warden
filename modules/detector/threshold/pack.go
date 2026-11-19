package threshold

import (
	"errors"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/packs/section"
	"github.com/pax-k/warden/pkg/model"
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
	section.Register(section.Section{Name: "threshold", Decode: DecodeSection, Draft: &section.Draft{
		Validate: validateDraft,
		// A bare rule, as drafts have always been stored.
		Canonical: func(r section.Rules) ([]byte, error) { return yaml.Marshal(r.(packRules)[0]) },
		ProposesKind: func(r section.Rules) string {
			if p := r.(packRules)[0].Propose; p != nil {
				return string(p.Kind)
			}
			return ""
		},
	}})
}

// validateDraft: what a drafted threshold rule may not do.
func validateDraft(rs section.Rules) error {
	r := rs.(packRules)[0]
	if len(r.Match) == 0 {
		return errors.New("match is required (a rule that matches every event is almost always a mistake)")
	}
	if r.Propose != nil && r.Propose.Kind != model.ActBlockIP {
		return errors.New("propose.kind must be block_ip")
	}
	// Labels (confidence, spoofable) steer policy, so a draft must not
	// choose its own; and a ban must target the event's source, not a field
	// the attacker writes (a user name, a header) that happens to hold
	// someone else's address.
	if r.Labels != nil {
		return errors.New("labels are set by the operator after review, not in a draft")
	}
	if r.Propose != nil {
		if r.Propose.Target != "" && r.Propose.Target != "src_ip" {
			return errors.New("propose.target must be src_ip")
		}
		if r.Propose.Target == "" && (len(r.GroupBy) == 0 || r.GroupBy[0] != "src_ip") {
			return errors.New("a draft that proposes a ban must group by src_ip first (or set propose.target: src_ip)")
		}
	}
	return nil
}
