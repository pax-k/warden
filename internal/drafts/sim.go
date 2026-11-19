// Package drafts manages proposed detection rules: validate a draft, simulate
// it against the events already stored, queue it for the operator, and attach
// it to the running pipeline once approved.
package drafts

import (
	"context"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/internal/simulate"
	"github.com/pax-k/warden/modules/detector/threshold"
	"github.com/pax-k/warden/pkg/clock"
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

// newDetector provisions a threshold detector holding exactly these rules.
func newDetector(ctx context.Context, rules []threshold.Rule) (*threshold.Detector, error) {
	b, err := yaml.Marshal(map[string]any{"rules": rules})
	if err != nil {
		return nil, err
	}
	var n yaml.Node
	if err := yaml.Unmarshal(b, &n); err != nil {
		return nil, err
	}
	d := &threshold.Detector{}
	if err := d.Provision(ctx, module.Deps{Clock: clock.Real{}}, n.Content[0]); err != nil {
		return nil, err
	}
	return d, nil
}

// Simulate replays stored events in [since, until) through the rules and
// reports what would have fired and what policy would have decided. It
// changes nothing. Rule windows follow event timestamps, so the result is the
// same as if the rule had been live at the time.
func Simulate(ctx context.Context, st EventSource, pol policy.Config, rules []threshold.Rule, since, until time.Time) (*Result, error) {
	d, err := newDetector(ctx, rules)
	if err != nil {
		return nil, err
	}
	kind := ""
	for _, r := range rules {
		if r.Propose != nil {
			kind = string(r.Propose.Kind)
		}
	}
	return SimulateDetectors(ctx, st, pol, []module.Detector{d}, kind, since, until)
}
