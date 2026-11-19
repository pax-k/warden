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
	"github.com/pax-k/warden/internal/ledger"
	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/internal/report"
	"github.com/pax-k/warden/internal/store"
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
	logErr   string          // last failed decision-log write, cleared by a success
	logSince time.Time       // when decision-log writes started failing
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
	if r.e.ledger.Allow() != nil {
		r.e.Metrics.Inc(`warden_llm_budget_exhausted_total{consumer="analyst"}`)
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
	inc, ev, err := e.IncidentEvidence(ctx, id)
	if err != nil {
		e.log.Error("analyst: load incident and evidence", "id", id, "err", err)
		return
	}
	if inc.Assessment != nil && inc.Assessment.EvidenceHash == ev.Hash {
		e.Metrics.Inc("warden_analyst_skipped_unchanged_total")
		e.log.Info("analyst skipped: evidence unchanged since the last assessment", "incident", id)
		return
	}
	if e.Cascade(ctx, inc, ev) {
		return // the scores were confident and agreed with the rules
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
	e.ChargeLLM(ledger.Analyst, as.TokensIn+as.TokensOut)
	as.LatencyMS = time.Since(start).Milliseconds()
	logErr := e.ApplyAssessment(ctx, inc, as, "analyst:"+r.name, ev.Hash)
	e.log.Info("analyst assessed", "incident", id, "verdict", as.Verdict, "confidence", as.Confidence, "took", time.Since(start))
	r.mu.Lock()
	defer r.mu.Unlock()
	if logErr != nil {
		if r.logErr == "" {
			r.logSince = time.Now()
		}
		r.logErr = logErr.Error()
		return
	}
	r.logErr = ""
}

// IncidentEvidence loads an incident and computes its evidence, as the
// analyst sees them, for another model consumer (the agent's Investigate
// job).
func (e *Engine) IncidentEvidence(ctx context.Context, id string) (*model.Incident, *evidence.Evidence, error) {
	inc, err := e.store.GetIncident(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	// Events are written in batches; make sure the ones that triggered this
	// incident are in the store before computing evidence from it.
	e.store.Flush()
	ev, err := evidence.Build(ctx, e.store, inc, e.clock.Now(), e.protected, e.pipe.CVEFacts)
	if err != nil {
		return nil, nil, err
	}
	return inc, ev, nil
}

// ApplyAssessment records a model's assessment on an incident, the way the
// analyst's are: sanitized and attributed to by ("analyst:x", "agent:x"),
// its block proposals kept only for the incident's own sources and passed
// through policy (which forces model proposals to ask), the incident saved
// and published, the report sent, and a decision-log row written. The
// returned error is the decision-log write's: the assessment stands
// either way.
func (e *Engine) ApplyAssessment(ctx context.Context, inc *model.Incident, as *model.Assessment, by, evidenceHash string) error {
	sanitizeAssessment(as, by, e.clock.Now())
	as.EvidenceHash = evidenceHash

	e.mu.Lock()
	if live := e.corr.Get(inc.Key); live != nil && live.ID == inc.ID {
		inc = live
	} else if fresh, err := e.store.GetIncident(ctx, inc.ID); err == nil {
		// Not live: the scorer may have saved it since it was loaded.
		inc = fresh
	}
	inc.Assessment = as
	var acts []model.Action
	var autos []*autoApply
	for _, p := range as.Proposals {
		if !proposalOnIncident(p, inc) {
			e.log.Warn("model proposed an address outside the incident; dropped", "incident", inc.ID, "target", p.Target, "by", by)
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
	// Model proposals are always "ask", so autos is empty unless policy
	// changes; kept so an automatic decision is never left unapplied.
	logErr := e.logDecision(ctx, inc.ID, as, acts)
	acts = e.applyAll(ctx, acts, autos)
	e.publish(UpdateIncident, snap)
	e.rep.Send(report.Incident(e.cfg.Host, &snap, acts))
	return logErr
}

// logDecision writes the assessment to the decision log. A failed write is
// logged and counted; the caller shows it in health.
func (e *Engine) logDecision(ctx context.Context, incidentID string, as *model.Assessment, acts []model.Action) error {
	d := store.DecisionRecord{ID: model.NewID(as.Time), IncidentID: incidentID, Time: as.Time, By: as.By,
		Model: as.Model, ModelVersion: as.ModelVersion, EvidenceHash: as.EvidenceHash,
		Verdict: as.Verdict, Confidence: as.Confidence, Answers: as.Answers, ActionIDs: []string{},
		TokensIn: as.TokensIn, TokensOut: as.TokensOut, LatencyMS: as.LatencyMS}
	for _, a := range acts {
		d.ActionIDs = append(d.ActionIDs, a.ID)
	}
	if err := e.store.SaveDecision(ctx, d); err != nil {
		e.log.Error("decision log: write failed", "incident", incidentID, "err", err)
		e.Metrics.Inc("warden_decision_log_errors_total")
		return err
	}
	return nil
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

// maxAnswers bounds the typed answers kept from one assessment.
const maxAnswers = 10

// clamp01 bounds a model-written probability to [0, 1]; NaN becomes 0.
func clamp01(p float64) float64 {
	if math.IsNaN(p) {
		return 0
	}
	return math.Max(0, math.Min(1, p))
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
	a.Confidence = clamp01(a.Confidence)
	a.Summary = truncRunes(a.Summary, 4000)
	a.Model, a.ModelVersion = truncRunes(a.Model, 200), truncRunes(a.ModelVersion, 200)
	a.TokensIn, a.TokensOut = max(a.TokensIn, 0), max(a.TokensOut, 0)
	var answers []model.Answer
	for _, ans := range a.Answers {
		if len(answers) >= maxAnswers || ans.Question == "" {
			continue
		}
		ans.Question, ans.Answer = truncRunes(ans.Question, 100), truncRunes(ans.Answer, 200)
		ans.Probability = clamp01(ans.Probability)
		answers = append(answers, ans)
	}
	if len(answers) == 0 {
		// Until typed questions exist (decision-models Phase 3), the verdict
		// and its confidence are the one answer.
		answers = []model.Answer{{Question: "verdict", Answer: a.Verdict, Probability: a.Confidence}}
	}
	a.Answers = answers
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
	case r.e.ledger.Allow() != nil:
		it.Status, it.Reason = HealthWarn, r.e.ledger.Allow().Error()+"; incidents are not assessed until tomorrow (UTC)"
	case r.logErr != "":
		since := r.logSince
		it.Status, it.Reason, it.Since = HealthWarn, "decision log writes failing: "+r.logErr, &since
	}
	return it
}
