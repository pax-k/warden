// Package drafts manages proposed detection rules: validate a draft, simulate
// it against the events already stored, queue it for the operator, and attach
// it to the running pipeline once approved. A draft is one entry of any pack
// section that allows drafting (G6b); the section decodes, checks and
// compiles it, so this package imports no concrete detector.
package drafts

import (
	"context"
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/packs/section"
	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/internal/simulate"
	"github.com/pax-k/warden/pkg/module"
)

// The simulation itself lives in internal/simulate; these names stay for
// drafts' callers.
type (
	Result   = simulate.Result
	Outcome  = simulate.Outcome
	KeyCount = simulate.KeyCount
)

// SimulateDetectors is simulate.Detectors.
func SimulateDetectors(ctx context.Context, st EventSource, pol policy.Config, dets []module.Detector, proposesKind string, since, until time.Time) (*Result, error) {
	return simulate.Detectors(ctx, st, pol, dets, proposesKind, since, until)
}

// defaultSection is the section of a draft written as a bare rule, the
// form drafts had before G6b.
const defaultSection = "threshold"

// draft is one parsed, validated draft.
type draft struct {
	section string
	id      string
	unit    section.Unit
	canon   []byte
	kind    string // the action kind it proposes
	data    bool   // a data section's entry (yara): no detector
	body    *yaml.Node
}

// parseDraft reads a draft: `<section>: [entry]` for a section that allows
// drafting, or a bare threshold rule (also `rules: [rule]` or `[rule]`).
func parseDraft(text string) (*draft, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, fmt.Errorf("the draft is empty")
	}
	root := doc.Content[0]
	name, body := defaultSection, root
	if root.Kind == yaml.MappingNode && len(root.Content) == 2 {
		switch key := root.Content[0].Value; {
		case key == "rules":
			body = root.Content[1]
		case section.Known(key):
			name, body = key, root.Content[1]
		}
	}
	sec, ok := section.Lookup(name)
	if !ok {
		return nil, fmt.Errorf("no %s section is registered", name)
	}
	if sec.Draft == nil {
		return nil, fmt.Errorf("%s entries can't be drafted", name)
	}
	if body.Kind == yaml.MappingNode && !sec.Draft.Data {
		body = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{body}}
	}
	rules, err := sec.Decode(body)
	if err != nil {
		return nil, err
	}
	if rules.Len() != 1 {
		return nil, fmt.Errorf("a draft holds exactly one rule, found %d", rules.Len())
	}
	ids := rules.RuleIDs("")
	if len(ids) != 1 {
		return nil, fmt.Errorf("a draft holds exactly one rule id, found %d", len(ids))
	}
	if sec.Draft.Validate != nil {
		if err := sec.Draft.Validate(rules); err != nil {
			return nil, err
		}
	}
	if sec.Draft.Data {
		// Its pack is named after the rule, so the rule id is the pack id.
		d := &draft{section: name, id: strings.TrimPrefix(ids[0], "-"), data: true, body: body}
		d.canon, err = yaml.Marshal(map[string]*yaml.Node{name: body})
		return d, err
	}
	units, err := rules.Units("")
	if err != nil {
		return nil, err
	}
	if len(units) != 1 {
		return nil, fmt.Errorf("a draft compiles to exactly one detector, this one to %d", len(units))
	}
	d := &draft{section: name, id: ids[0], unit: units[0]}
	if sec.Draft.ProposesKind != nil {
		d.kind = sec.Draft.ProposesKind(rules)
	}
	if sec.Draft.Canonical != nil {
		d.canon, err = sec.Draft.Canonical(rules)
	} else {
		d.canon, err = yaml.Marshal(map[string]*yaml.Node{name: body})
	}
	return d, err
}

// simulate replays stored events in [since, until) through a fresh
// detector for the draft and reports what would have fired and what policy
// would have decided. It changes nothing. Rule windows follow event
// timestamps, so the result is the same as if the rule had been live at the
// time.
func (d *draft) simulate(ctx context.Context, st EventSource, pol policy.Config, since, until time.Time) (*Result, error) {
	if d.data {
		// The daemon never scans files: warden-scan.service runs a YARA
		// draft over scan.roots on its next run and fills this in.
		return &Result{Scope: "files", Pending: true, PolicyMode: pol.Mode, TopKeys: []KeyCount{}, Outcomes: []Outcome{}}, nil
	}
	det, err := d.unit.Build()
	if err != nil {
		return nil, err
	}
	return SimulateDetectors(ctx, st, pol, []module.Detector{det}, d.kind, since, until)
}
