// Package simulate replays stored events through fresh detectors and
// reports what would have fired and what policy would have decided (rule
// drafts, rule pack backtests). It knows no concrete detector. The dashboard
// types (web/src/api/gen/drafts.ts) are generated from this file.
package simulate

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/pax-k/warden/internal/policy"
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
	// Scope "files" is a YARA draft's clean scan (I8c): Events are the
	// files read under scan.roots, Fires and TopKeys the files it matched.
	// Pending: warden-scan.service has not run it yet.
	Scope   string `json:"scope,omitempty" tstype:"'files'"`
	Pending bool   `json:"pending,omitempty"`
}

// Detectors replays stored events in [since, until) through fresh,
// already-built detectors (a draft rule, a whole rule pack) and reports what
// would have fired and what policy would have decided. It changes nothing. The detectors must not
// be the ones running in the engine: replaying would change their state.
func Detectors(ctx context.Context, st EventSource, pol policy.Config, dets []module.Detector, proposesKind string, since, until time.Time) (*Result, error) {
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
