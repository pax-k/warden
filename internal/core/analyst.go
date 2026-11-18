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
	for _, p := range as.Proposals {
		if a, ok := e.proposeLocked(ctx, inc, p); ok {
			acts = append(acts, a)
		}
	}
	if err := e.store.SaveIncident(ctx, inc); err != nil {
		e.log.Error("save incident", "err", err)
	}
	snap := cloneIncident(inc)
	e.mu.Unlock()
	e.publish(UpdateIncident, snap)
	e.rep.Send(report.Incident(e.cfg.Host, &snap, acts))
}

var validVerdicts = map[string]bool{"malicious": true, "suspicious": true, "benign": true, "unknown": true}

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
	if len(a.Summary) > 4000 {
		a.Summary = a.Summary[:4000]
	}
	var ps []model.Proposal
	for _, p := range a.Proposals {
		if p.Kind != model.ActBlockIP || len(ps) >= maxAnalystProposals {
			continue
		}
		p.By = by
		if len(p.Reason) > 500 {
			p.Reason = p.Reason[:500]
		}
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
