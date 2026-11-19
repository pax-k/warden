package core

import (
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/pax-k/warden/internal/intel"
)

// IntelExplainer is implemented by enrichers that can say which of their
// lists contain an address and how old each copy is (enricher.iplist).
type IntelExplainer interface {
	ExplainAddr(netip.Addr) []intel.ListHit
}

// IntelList is one configured IP list as the dashboard shows it: where it
// comes from, its licence and how fresh the copy in use is.
type IntelList struct {
	Name       string `json:"name"`
	Provider   string `json:"provider"`
	URL        string `json:"url"`
	Licence    string `json:"licence,omitempty"`
	Confidence int    `json:"confidence"`         // 0-3
	Anon       string `json:"anon,omitempty"`     // anonymiser label (net.anon), e.g. "tor"
	BlockSet   bool   `json:"block_set,omitempty"` // also a feed set (Rules → Feeds)
	// State is ok, missing, expired, broken or kept (intel.State*).
	State    string        `json:"state"`
	Problem  string        `json:"problem,omitempty"`
	Prefixes int           `json:"prefixes"`
	Updated  time.Time     `json:"updated"` // zero when never downloaded
	Refresh  time.Duration `json:"refresh"`
	MaxAge   time.Duration `json:"max_age"`
	// Late is true when the copy is older than two refresh intervals plus an
	// hour, the same test as the intel health item.
	Late bool `json:"late,omitempty"`
}

// IntelHit is one list that contains an address now, with the download
// time of the copy that says so.
type IntelHit struct {
	List       string    `json:"list"`
	Provider   string    `json:"provider"`
	Confidence int       `json:"confidence"`
	Anon       string    `json:"anon,omitempty"`
	Updated    time.Time `json:"updated"`
}

// IntelCheck is what the configured intel says about one address right now.
// Events keep the list names they matched when they were stored; this says
// whether the address is still listed, and as of when.
type IntelCheck struct {
	Addr      string     `json:"addr"`
	Lists     []IntelHit `json:"lists"`
	Benign    []string   `json:"benign,omitempty"` // warninglists (intel.benign)
	CheckedAt time.Time  `json:"checked_at"`
}

// IntelLists reports every configured IP list, sorted by name. It is empty
// when no enricher keeps lists.
func (e *Engine) IntelLists() []IntelList {
	il := e.pipe.intelLists()
	if il == nil {
		return []IntelList{}
	}
	now := e.clock.Now()
	sts := il.ListStatuses()
	out := make([]IntelList, 0, len(sts))
	for _, s := range sts {
		v := IntelList{
			Name: s.Name, Provider: s.Provider, URL: s.URL, Licence: s.Licence,
			Confidence: s.Confidence, Anon: s.Anon, BlockSet: s.BlockSet,
			State: s.State, Problem: s.Problem, Prefixes: s.Prefixes,
			Updated: s.Updated, Refresh: s.Refresh, MaxAge: s.MaxAge,
		}
		if v.State == "" {
			v.State = intel.StateOK
		}
		if s.Refresh > 0 && !s.Updated.IsZero() && now.Sub(s.Updated) > 2*s.Refresh+intelLate {
			v.Late = true
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// IntelCheck reports the lists and warninglists that contain addr now.
func (e *Engine) IntelCheck(addr netip.Addr) IntelCheck {
	out := IntelCheck{Addr: addr.String(), Lists: []IntelHit{}, CheckedAt: e.clock.Now()}
	if x := e.pipe.intelExplainer(); x != nil {
		for _, h := range x.ExplainAddr(addr) {
			out.Lists = append(out.Lists, IntelHit{List: h.List, Provider: h.Provider, Confidence: h.Confidence, Anon: h.Anon, Updated: h.Updated})
		}
	}
	if b := e.pipe.Benign(addr); b != "" {
		out.Benign = strings.Split(b, ",")
	}
	return out
}

func (p *Pipeline) intelExplainer() IntelExplainer {
	if p == nil {
		return nil
	}
	for _, en := range p.enrichers {
		if x, ok := en.e.(IntelExplainer); ok {
			return x
		}
	}
	return nil
}
