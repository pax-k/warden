// Package drafts manages proposed detection rules: validate a draft, simulate
// it against the events already stored, queue it for the operator, and attach
// it to the running pipeline once approved.
package drafts

import (
	"context"
	"fmt"
	"sort"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/modules/detector/threshold"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

const (
	maxSimEvents = 2_000_000
	maxSimTime   = 20 * time.Second
	maxListed    = 25
)

// Outcome is what policy would do with one proposal the rule made.
type Outcome struct {
	Target  string        `json:"target"`
	Time    time.Time     `json:"time"`
	Verdict model.Verdict `json:"verdict"` // auto | ask | deny, as if policy were in enforce mode
	TTL     time.Duration `json:"ttl"`
	Reason  string        `json:"reason"`
}

// KeyCount is how often the rule fired for one key.
type KeyCount struct {
	Key   string `json:"key"`
	Fires int    `json:"fires"`
}

// Result is the outcome of replaying stored events through a draft rule.
type Result struct {
	Since     time.Time  `json:"since"`
	Until     time.Time  `json:"until"`
	Events    int        `json:"events_scanned"`
	Truncated bool       `json:"truncated,omitempty"` // hit the event or time limit
	Fires     int        `json:"fires"`
	Keys      int        `json:"distinct_keys"`
	TopKeys   []KeyCount `json:"top_keys"`
	FirstFire *time.Time `json:"first_fire,omitempty"`
	LastFire  *time.Time `json:"last_fire,omitempty"`
	// Proposals, bucketed by what policy would decide.
	WouldBlock   int       `json:"would_block"` // auto: banned without asking
	WouldAsk     int       `json:"would_ask"`   // queued for approval
	WouldDeny    int       `json:"would_deny"`  // refused, e.g. never_touch
	Outcomes     []Outcome `json:"outcomes"`    // first few, in time order
	PolicyMode   string    `json:"policy_mode"` // the daemon's actual mode
	ProposesKind string    `json:"proposes,omitempty"`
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

// EventSource is what a simulation reads: stored events in time order.
type EventSource interface {
	ScanEvents(ctx context.Context, q module.EventQuery, fn func(model.Event) bool) error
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

// SimulateDetectors is Simulate for fresh, already-built detectors (e.g. a
// whole rule pack, including its path-probe patterns). The detectors must not
// be the ones running in the engine: replaying would change their state.
func SimulateDetectors(ctx context.Context, st EventSource, pol policy.Config, dets []module.Detector, proposesKind string, since, until time.Time) (*Result, error) {
	res := &Result{Since: since, Until: until, PolicyMode: pol.Mode, TopKeys: []KeyCount{}, Outcomes: []Outcome{}, ProposesKind: proposesKind}
	// Judge proposals as enforce mode would; the daemon's real mode is
	// reported separately.
	pol.Mode = policy.ModeEnforce
	if err := pol.Validate(); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, maxSimTime)
	defer cancel()
	fires := map[string]int{}
	activeUntil := map[string]time.Time{} // target -> simulated ban expiry
	offenses := map[string]int{}
	err := st.ScanEvents(ctx, module.EventQuery{Since: since, Until: until}, func(ev model.Event) bool {
		res.Events++
		if res.Events > maxSimEvents || ctx.Err() != nil {
			res.Truncated = true
			return false
		}
		var sigs []model.Signal
		for _, d := range dets {
			sigs = append(sigs, d.Observe(&ev)...)
		}
		for _, sig := range sigs {
			res.Fires++
			fires[sig.Key]++
			t := sig.Time
			if res.FirstFire == nil {
				res.FirstFire = &t
			}
			res.LastFire = &t
			for _, p := range sig.Proposes {
				if until, ok := activeUntil[p.Target]; ok && until.After(sig.Time) {
					continue // already banned at that point
				}
				dec := pol.Decide(p, policy.State{Offenses: offenses[p.Target]})
				switch dec.Verdict {
				case model.VerdictAuto:
					res.WouldBlock++
					offenses[p.Target]++
					activeUntil[p.Target] = sig.Time.Add(dec.TTL)
				case model.VerdictAsk:
					res.WouldAsk++
					activeUntil[p.Target] = sig.Time.Add(24 * time.Hour) // one question per target per day
				default:
					res.WouldDeny++
					activeUntil[p.Target] = sig.Time.Add(10 * time.Minute)
				}
				if len(res.Outcomes) < maxListed {
					res.Outcomes = append(res.Outcomes, Outcome{Target: p.Target, Time: sig.Time, Verdict: dec.Verdict, TTL: dec.TTL, Reason: dec.Reason})
				}
			}
		}
		return true
	})
	if err != nil && ctx.Err() == nil {
		return nil, fmt.Errorf("simulate: %w", err)
	}
	if ctx.Err() != nil {
		res.Truncated = true
	}
	res.Keys = len(fires)
	for k, n := range fires {
		res.TopKeys = append(res.TopKeys, KeyCount{k, n})
	}
	sort.Slice(res.TopKeys, func(i, j int) bool {
		if res.TopKeys[i].Fires != res.TopKeys[j].Fires {
			return res.TopKeys[i].Fires > res.TopKeys[j].Fires
		}
		return res.TopKeys[i].Key < res.TopKeys[j].Key
	})
	if len(res.TopKeys) > maxListed {
		res.TopKeys = res.TopKeys[:maxListed]
	}
	return res, nil
}
