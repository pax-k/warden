package core

import (
	"context"
	"hash/fnv"
	"net/netip"
	"sort"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// Decision is one ban in force, in the shape proxy bouncers read (CrowdSec
// LAPI v1 decisions): an address ("Ip") or a prefix ("Range").
type Decision struct {
	ID       int64  `json:"id"`
	UUID     string `json:"uuid"`
	Origin   string `json:"origin"`
	Scenario string `json:"scenario"`
	Scope    string `json:"scope"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	Duration string `json:"duration"` // time left, Go duration syntax
	Until    string `json:"until"`    // RFC3339
}

// decisionID is a stable positive id for a value within an action.
func decisionID(actionID, value string) int64 {
	h := fnv.New64a()
	h.Write([]byte(actionID + "|" + value))
	return int64(h.Sum64() >> 11) // 53 bits: exact in JSON numbers everywhere
}

// Decisions returns what is enforced now: applied IP bans and promoted feed
// sets (one Range decision per prefix), never pending or dry-run actions,
// and never feeds whose terms forbid passing them on (ADR 0007, 0008).
func (e *Engine) Decisions(ctx context.Context) ([]Decision, error) {
	now := e.clock.Now()
	rs, err := e.store.ActiveReceipts(ctx, now)
	if err != nil {
		return nil, err
	}
	var out []Decision
	add := func(r model.Receipt, scope, value, scenario string) {
		left := r.Expires.Sub(now).Truncate(time.Second)
		if left <= 0 {
			return
		}
		out = append(out, Decision{ID: decisionID(r.ActionID, value), UUID: r.ActionID, Origin: "warden", Scenario: scenario,
			Scope: scope, Type: "ban", Value: value, Duration: left.String(), Until: r.Expires.UTC().Format(time.RFC3339)})
	}
	for _, r := range rs {
		switch r.Kind {
		case model.ActBlockIP:
			if a, err := netip.ParseAddr(r.Target); err == nil {
				add(r, "Ip", a.Unmap().String(), "warden/block_ip")
			}
		case model.ActBlockSet:
			if r.Set == nil {
				continue
			}
			if _, l, err := e.feedList(r.Target); err == nil && l.NoRedistribute {
				continue
			}
			ps, err := e.store.FeedSet(ctx, r.Target, r.Set.Hash)
			if err != nil {
				continue
			}
			for _, p := range ps {
				add(r, "Range", p, "warden/feed:"+r.Target)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
