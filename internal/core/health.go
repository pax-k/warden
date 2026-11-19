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
	// volatile marks a reason that changes all the time while ok (sizes):
	// only status changes republish health.
	volatile bool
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
		reason := it.Reason
		if it.volatile && it.Status == HealthOK {
			reason = ""
		}
		fmt.Fprintf(&b, "|%s=%s:%s", it.Component, it.Status, reason)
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
	items := []HealthItem{e.enforcerHealth(), e.eventsHealth(), e.storeHealth(), e.analystHealth(), e.scorerHealth(), e.sourcesHealth(), e.detectorsHealth()}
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
	var total, stateErrs uint64
	var rules []string
	for k, v := range e.Metrics.Snapshot() {
		if strings.HasPrefix(k, "warden_detector_keys_shed_total") && v > 0 {
			total += v
			rules = append(rules, strings.TrimSuffix(strings.TrimPrefix(k, `warden_detector_keys_shed_total{rule="`), `"}`))
		}
		if strings.HasPrefix(k, "warden_detector_state_errors_total") {
			stateErrs += v
		}
	}
	now := e.clock.Now()
	e.healthMu.Lock()
	if total > e.shedSeen {
		e.shedSeen, e.shedAt = total, now
	}
	if stateErrs > e.stateErrSeen {
		e.stateErrSeen, e.stateErrAt = stateErrs, now
	}
	at, stateAt := e.shedAt, e.stateErrAt
	e.healthMu.Unlock()
	if !stateAt.IsZero() && now.Sub(stateAt) < shedWarnFor {
		it.Status, it.Since = HealthWarn, &stateAt
		it.Reason = "a detector could not save or load its state (detector.baseline); a restart starts its warm-up again"
	}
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

// Free space in data_dir below which the store item warns and fails. SQLite
// stops writing when the disk is full, and every event after that is lost.
const (
	storeFreeWarn = 1 << 30   // 1 GiB
	storeFreeFail = 100 << 20 // 100 MiB
)

// storeHealth reports the store's size and the free space left for it.
func (e *Engine) storeHealth() HealthItem {
	return storeItem(e.store.Size(), e.cfg.Store.WarnBytes, func() (uint64, bool) { return diskFree(e.store.Dir()) })
}

// storeItem: warnBytes (store.warn_bytes) warns once the store is that big;
// 0 never warns on size.
func storeItem(size, warnBytes int64, free func() (uint64, bool)) HealthItem {
	it := HealthItem{Component: "store", Status: HealthOK, volatile: true}
	avail, ok := free()
	it.Reason = bytesText(uint64(max(size, 0))) + " on disk"
	if ok {
		it.Reason += ", " + bytesText(avail) + " free"
	} else {
		it.Reason += "; free space unknown"
	}
	switch {
	case ok && avail < storeFreeFail:
		it.Status = HealthFail
		it.Reason += ": the disk is nearly full and the store will stop writing"
	case ok && avail < storeFreeWarn:
		it.Status = HealthWarn
		it.Reason += ": less than 1 GiB left in data_dir"
	case warnBytes > 0 && size >= warnBytes:
		it.Status = HealthWarn
		it.Reason += fmt.Sprintf(": past store.warn_bytes (%s); set store.retention or raise the limit", bytesText(uint64(warnBytes)))
	}
	return it
}

func bytesText(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%d KiB", n>>10)
	}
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
