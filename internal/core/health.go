package core

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Health statuses, from good to bad.
const (
	HealthOK   = "ok"
	HealthOff  = "off" // not configured
	HealthWarn = "warn"
	HealthFail = "fail"
)

var healthRank = map[string]int{HealthOK: 0, HealthOff: 0, HealthWarn: 1, HealthFail: 2}

// HealthItem is one component's state.
type HealthItem struct {
	Component string     `json:"component"`
	Status    string     `json:"status"`
	Reason    string     `json:"reason,omitempty"`
	Since     *time.Time `json:"since,omitempty"`
}

// Health is the daemon's overall state: the worst component wins.
type Health struct {
	Status string       `json:"status"`
	Time   time.Time    `json:"time"`
	Items  []HealthItem `json:"items"`
}

func (h Health) signature() string {
	var b strings.Builder
	b.WriteString(h.Status)
	for _, it := range h.Items {
		fmt.Fprintf(&b, "|%s=%s:%s", it.Component, it.Status, it.Reason)
	}
	return b.String()
}

// RegisterHealth adds a component whose state is computed elsewhere (e.g.
// rule packs).
func (e *Engine) RegisterHealth(component string, fn func() HealthItem) {
	e.healthMu.Lock()
	defer e.healthMu.Unlock()
	e.healthFns[component] = fn
}

// Health reports every component's state.
func (e *Engine) Health() Health {
	items := []HealthItem{e.enforcerHealth(), e.eventsHealth(), e.analystHealth(), e.sourcesHealth(), e.detectorsHealth()}
	e.healthMu.Lock()
	names := make([]string, 0, len(e.healthFns))
	for n := range e.healthFns {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		it := e.healthFns[n]()
		it.Component = n
		items = append(items, it)
	}
	e.healthMu.Unlock()
	h := Health{Status: HealthOK, Time: e.clock.Now(), Items: items}
	for _, it := range items {
		if healthRank[it.Status] > healthRank[h.Status] {
			h.Status = it.Status
		}
	}
	return h
}

// shedWarnFor is how long the detectors item stays warn after a key was shed.
const shedWarnFor = 10 * time.Minute

// detectorsHealth warns while rules are shedding keys at their cap: a flood
// of distinct sources has filled them and new sources go undetected.
func (e *Engine) detectorsHealth() HealthItem {
	it := HealthItem{Component: "detectors", Status: HealthOK}
	var total uint64
	var rules []string
	for k, v := range e.Metrics.Snapshot() {
		if strings.HasPrefix(k, "warden_detector_keys_shed_total") && v > 0 {
			total += v
			rules = append(rules, strings.TrimSuffix(strings.TrimPrefix(k, `warden_detector_keys_shed_total{rule="`), `"}`))
		}
	}
	now := e.clock.Now()
	e.healthMu.Lock()
	if total > e.shedSeen {
		e.shedSeen, e.shedAt = total, now
	}
	at := e.shedAt
	e.healthMu.Unlock()
	if !at.IsZero() && now.Sub(at) < shedWarnFor {
		sort.Strings(rules)
		it.Status, it.Since = HealthWarn, &at
		it.Reason = "rules at their key cap are ignoring new sources: " + strings.Join(rules, ", ")
	}
	return it
}

// sourcesHealth warns when a log source stopped while the daemon runs: its
// logs are no longer read, so detection for them is blind.
func (e *Engine) sourcesHealth() HealthItem {
	it := HealthItem{Component: "sources", Status: HealthOK}
	var names []string
	var first time.Time
	e.stoppedSources.Range(func(k, v any) bool {
		names = append(names, k.(string))
		if t := v.(time.Time); first.IsZero() || t.Before(first) {
			first = t
		}
		return true
	})
	if len(names) > 0 {
		sort.Strings(names)
		it.Status, it.Since = HealthWarn, &first
		it.Reason = "stopped: " + strings.Join(names, ", ")
	}
	return it
}

func (e *Engine) enforcerHealth() HealthItem {
	it := HealthItem{Component: "enforcer", Status: HealthOK}
	if since := e.enfTrack.downSince.Load(); since != nil {
		it.Status, it.Since = HealthFail, since
		it.Reason = "unreachable"
		if msg := e.enfTrack.lastErr.Load(); msg != nil {
			it.Reason = *msg
		}
		if n := e.queue.len(); n > 0 {
			it.Reason += fmt.Sprintf("; %d automatic actions queued", n)
		}
	}
	return it
}

func (e *Engine) eventsHealth() HealthItem {
	it := HealthItem{Component: "events", Status: HealthOK}
	e.dropMu.Lock()
	recent := e.dropRecent
	e.dropMu.Unlock()
	switch {
	case e.cfg.Store.DropAlert > 0 && recent >= uint64(e.cfg.Store.DropAlert):
		it.Status = HealthWarn
		it.Reason = fmt.Sprintf("%d events dropped in the last %s", recent, e.cfg.Store.DropWindow)
	case recent > 0:
		it.Reason = fmt.Sprintf("%d events dropped in the last %s (below the alert threshold)", recent, e.cfg.Store.DropWindow)
	}
	return it
}

func (e *Engine) analystHealth() HealthItem {
	it := HealthItem{Component: "analyst", Status: HealthOff, Reason: "disabled"}
	if e.analystIdle != "" {
		it.Reason = e.analystIdle // information, not a warning
	}
	if e.analyst == nil {
		return it
	}
	return e.analyst.health()
}

// Behind a CDN: most web requests come from CDN/WAF edges, so bans hit the
// edge (and are denied by policy), never the attacker. Judged over 24 hours,
// once there are enough requests to say.
const (
	edgeShareWarn = 0.5
	edgeMinTotal  = 100
)

func edgeHealth(st EdgeStats, trusted bool) HealthItem {
	share, provider, total := st.EdgeShare()
	it := HealthItem{Component: "cdn", Status: HealthOK}
	switch {
	case total < edgeMinTotal || share <= edgeShareWarn:
	case trusted:
		it.Reason = fmt.Sprintf("%.0f%% of web requests in 24h came through %s; trusted_proxies is set", share*100, provider)
	default:
		it.Status = HealthWarn
		it.Reason = fmt.Sprintf("%.0f%% of web requests in 24h came through %s edges and trusted_proxies is unset: bans cannot reach attackers behind %s", share*100, provider, provider)
	}
	return it
}
