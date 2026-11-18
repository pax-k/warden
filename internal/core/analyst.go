package core

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/pax-k/warden/internal/evidence"
	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/internal/report"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

const maxAnalystProposals = 3

// analystRunner queues incidents for LLM assessment with dedup, bounded
// concurrency and a daily call budget.
type analystRunner struct {
	e    *Engine
	name string
	a    module.Analyst

	ch chan string
	wg sync.WaitGroup

	mu       sync.Mutex
	lastErr  string          // last failed call, cleared by a success
	errSince time.Time       // when calls started failing
	queued   map[string]bool // incident IDs queued or in flight
	day      string
	used     int
	lastSeen map[string]time.Time // key -> last assessment
}

func newAnalystRunner(e *Engine, name string, a module.Analyst) *analystRunner {
	return &analystRunner{e: e, name: name, a: a, ch: make(chan string, 256), queued: map[string]bool{}, lastSeen: map[string]time.Time{}}
}

func (r *analystRunner) start(ctx context.Context) {
	for range r.e.cfg.Analyst.MaxConcurrent {
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			for id := range r.ch {
				r.handle(ctx, id)
				r.mu.Lock()
				delete(r.queued, id)
				r.mu.Unlock()
			}
		}()
	}
}

// drain waits for queued work (replay).
func (r *analystRunner) drain() {
	for {
		r.mu.Lock()
		n := len(r.queued)
		r.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (r *analystRunner) stop() {
	close(r.ch)
	r.wg.Wait()
}

func (r *analystRunner) enqueue(id, key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.queued[id] {
		return
	}
	// Don't re-assess the same key more than once per correlation window.
	if t, ok := r.lastSeen[key]; ok && time.Since(t) < r.e.cfg.Correlation.Window && !r.e.replay {
		return
	}
	day := time.Now().UTC().Format("2006-01-02")
	if day != r.day {
		r.day, r.used = day, 0
		// A new day: forget keys older than the window, so the map does
		// not keep every key assessed since start.
		for k, t := range r.lastSeen {
			if time.Since(t) >= r.e.cfg.Correlation.Window {
				delete(r.lastSeen, k)
			}
		}
	}
	if r.used >= r.e.cfg.Analyst.DailyBudget {
		r.e.Metrics.Inc("warden_analyst_budget_exhausted_total")
		return
	}
	select {
	case r.ch <- id:
		r.used++
		r.queued[id] = true
		r.lastSeen[key] = time.Now()
	default:
		r.e.Metrics.Inc("warden_analyst_dropped_total")
	}
}

func (r *analystRunner) handle(ctx context.Context, id string) {
	e := r.e
	inc, err := e.store.GetIncident(ctx, id)
	if err != nil {
		e.log.Error("analyst: load incident", "id", id, "err", err)
		return
	}
	// Events are written in batches; make sure the ones that triggered this
	// incident are in the store before computing evidence from it.
	e.store.Flush()
	ev, err := evidence.Build(ctx, e.store, inc, e.clock.Now(), e.protected, e.pipe.CVEFacts)
	if err != nil {
		e.log.Error("analyst: evidence", "id", id, "err", err)
		return
	}
	if inc.Assessment != nil && inc.Assessment.EvidenceHash == ev.Hash {
		e.Metrics.Inc("warden_analyst_skipped_unchanged_total")
		e.log.Info("analyst skipped: evidence unchanged since the last assessment", "incident", id)
		return
	}
	actx, cancel := context.WithTimeout(ctx, e.cfg.Analyst.Timeout)
	defer cancel()
	start := time.Now()
	as, err := r.a.Assess(actx, inc, &toolbox{e: e, ev: ev})
	e.Metrics.Inc(fmt.Sprintf(`warden_analyst_calls_total{ok="%t"}`, err == nil))
	r.mu.Lock()
	if err != nil {
		if r.lastErr == "" {
			r.errSince = time.Now()
		}
		r.lastErr = err.Error()
	} else {
		r.lastErr = ""
	}
	r.mu.Unlock()
	if err != nil {
		e.log.Error("analyst failed", "incident", id, "err", err)
		return
	}
	sanitizeAssessment(as, "analyst:"+r.name, e.clock.Now())
	as.EvidenceHash = ev.Hash
	e.log.Info("analyst assessed", "incident", id, "verdict", as.Verdict, "confidence", as.Confidence, "took", time.Since(start))

	e.mu.Lock()
	inc.Assessment = as
	if live := e.corr.Get(inc.Key); live != nil && live.ID == inc.ID {
		live.Assessment = as
		inc = live
	}
	var acts []model.Action
	var autos []*autoApply
	for _, p := range as.Proposals {
		if !proposalOnIncident(p, inc) {
			e.log.Warn("analyst proposed an address outside the incident; dropped", "incident", inc.ID, "target", p.Target)
			e.Metrics.Inc(`warden_proposals_dropped_total{reason="off_incident"}`)
			continue
		}
		if a, auto, ok := e.proposeLocked(ctx, inc, p); ok {
			acts = append(acts, a)
			if auto != nil {
				autos = append(autos, auto)
			}
		}
	}
	if err := e.store.SaveIncident(ctx, inc); err != nil {
		e.log.Error("save incident", "err", err)
	}
	snap := cloneIncident(inc)
	e.mu.Unlock()
	// Analyst proposals are always "ask", so this is empty unless policy
	// changes; kept so an automatic decision is never left unapplied.
	acts = e.applyAll(ctx, acts, autos)
	e.publish(UpdateIncident, snap)
	e.rep.Send(report.Incident(e.cfg.Host, &snap, acts))
}

var validVerdicts = map[string]bool{"malicious": true, "suspicious": true, "benign": true, "unknown": true}

// incidentAddrs are the source addresses an incident is about: the src_ip
// of its key and of its signals' keys. Only a key's first part counts: a
// later part may follow an attacker-written field (a user name holding
// "x|src_ip:203.0.113.7").
func incidentAddrs(inc *model.Incident) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	add := func(key string) {
		first, _, _ := strings.Cut(key, "|")
		if v, ok := strings.CutPrefix(first, "src_ip:"); ok {
			if a, err := netip.ParseAddr(v); err == nil {
				out[a.Unmap()] = true
			}
		}
	}
	if inc == nil {
		return out
	}
	add(inc.Key)
	for _, s := range inc.Signals {
		add(s.Key)
	}
	return out
}

// proposalOnIncident reports whether a model-written block_ip proposal
// targets one of the incident's own sources. Text in a log line can steer a
// model into proposing any address (the operator's DNS, a partner); that
// proposal is dropped before it reaches the approval queue.
func proposalOnIncident(p model.Proposal, inc *model.Incident) bool {
	a, err := netip.ParseAddr(p.Target)
	if err != nil {
		return false
	}
	return incidentAddrs(inc)[a.WithZone("").Unmap()]
}

// truncRunes cuts s to at most n bytes without splitting a UTF-8 rune.
func truncRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// sanitizeAssessment enforces the output contract regardless of what the model
// returned: known verdict, bounded confidence and text, at most a few
// block_ip proposals, all attributed to the analyst (so policy forces "ask").
func sanitizeAssessment(a *model.Assessment, by string, now time.Time) {
	a.By, a.Time = by, now
	a.Verdict = strings.ToLower(strings.TrimSpace(a.Verdict))
	if !validVerdicts[a.Verdict] {
		a.Verdict = "unknown"
	}
	if math.IsNaN(a.Confidence) {
		a.Confidence = 0
	}
	a.Confidence = math.Max(0, math.Min(1, a.Confidence))
	a.Summary = truncRunes(a.Summary, 4000)
	var ps []model.Proposal
	for _, p := range a.Proposals {
		if p.Kind != model.ActBlockIP || len(ps) >= maxAnalystProposals {
			continue
		}
		p.By = by
		p.Reason = truncRunes(p.Reason, 500)
		ps = append(ps, p)
	}
	a.Proposals = ps
}

// toolbox is the read-only view handed to the analyst.
type toolbox struct {
	e  *Engine
	ev *evidence.Evidence // precomputed for the incident being assessed
}

// Evidence implements module.Toolbox.
func (t *toolbox) Evidence(ctx context.Context, inc *model.Incident) (string, error) {
	if t.ev != nil && t.ev.Incident.Key == inc.Key {
		return t.ev.JSON(), nil
	}
	t.e.store.Flush()
	ev, err := evidence.Build(ctx, t.e.store, inc, t.e.clock.Now(), t.e.protected, t.e.pipe.CVEFacts)
	if err != nil {
		return "", err
	}
	return ev.JSON(), nil
}

// protected reports whether addr is in never_touch.
func (e *Engine) protected(addr netip.Addr) bool {
	e.mu.Lock()
	pol := e.pol
	e.mu.Unlock()
	return policy.Protected(addr, pol.Prefixes())
}

// Now is the engine's clock (simulated in replay), for tools that take
// relative times.
func (t *toolbox) Now() time.Time { return t.e.clock.Now() }

func (t *toolbox) QueryEvents(ctx context.Context, q module.EventQuery) ([]model.Event, error) {
	if q.Limit <= 0 || q.Limit > 200 {
		q.Limit = 50
	}
	return t.e.store.QueryEvents(ctx, q)
}

func (t *toolbox) ActiveBans(ctx context.Context) ([]model.Receipt, error) {
	return t.e.store.ActiveReceipts(ctx, t.e.clock.Now())
}

func (t *toolbox) PastIncidents(ctx context.Context, key string, limit int) ([]model.Incident, error) {
	if limit <= 0 || limit > 20 {
		limit = 10
	}
	return t.e.store.PastIncidents(ctx, key, limit)
}

// CVEInfo implements module.Toolbox.
func (t *toolbox) CVEInfo(_ context.Context, ids []string) ([]model.CVEFact, error) {
	return t.e.pipe.CVEFacts(ids), nil
}

func (t *toolbox) HostFacts(context.Context) (map[string]string, error) {
	f := map[string]string{"hostname": t.e.cfg.Host, "os": runtime.GOOS, "arch": runtime.GOARCH, "policy_mode": t.e.Policy().Mode}
	if b, err := os.Open("/etc/os-release"); err == nil {
		defer b.Close()
		sc := bufio.NewScanner(b)
		for sc.Scan() {
			if v, ok := strings.CutPrefix(sc.Text(), "PRETTY_NAME="); ok {
				f["distro"] = strings.Trim(v, `"`)
			}
		}
	}
	var srcs []string
	for _, s := range t.e.sources {
		srcs = append(srcs, s.Name)
	}
	f["sources"] = strings.Join(srcs, ",")
	return f, nil
}

// health reports the analyst's state: over budget or failing is a warning
// (incidents are still detected and handled; they just lack an assessment).
func (r *analystRunner) health() HealthItem {
	r.mu.Lock()
	defer r.mu.Unlock()
	it := HealthItem{Component: "analyst", Status: HealthOK}
	switch {
	case r.lastErr != "":
		since := r.errSince
		it.Status, it.Reason, it.Since = HealthWarn, "calls failing: "+r.lastErr, &since
	case r.day == time.Now().UTC().Format("2006-01-02") && r.used >= r.e.cfg.Analyst.DailyBudget:
		it.Status, it.Reason = HealthWarn, fmt.Sprintf("daily budget of %d calls used up; incidents are not assessed until tomorrow (UTC)", r.e.cfg.Analyst.DailyBudget)
	}
	return it
}
