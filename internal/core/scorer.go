package core

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/pax-k/warden/internal/evidence"
	"github.com/pax-k/warden/internal/ledger"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/internal/thresholds"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// scorerCacheMax bounds the answer cache; past it the cache starts over.
const scorerCacheMax = 4096

// scorerRunner scores incidents with the configured scorer (J1) in shadow
// mode: it records the answers in the decision log and on the incident,
// and changes nothing else. No decision, proposal, notification or analyst
// call depends on it.
type scorerRunner struct {
	e    *Engine
	name string
	s    module.Scorer

	ch chan string
	wg sync.WaitGroup

	mu       sync.Mutex
	queued   map[string]bool
	day      string
	used     int
	lastErr  string
	errSince time.Time
	logErr   string
	// cache holds answers by state hash. The questions and the model are
	// fixed for a running config, so equal states get equal answers.
	cache map[string]model.Scores
	// inflight serializes the work on one incident, so the queue and a
	// caller of ScoreNow (the cascade) never score it twice at once.
	inflight map[string]*incidentLock
}

type incidentLock struct {
	sync.Mutex
	users int
}

// lockIncident holds the incident's lock until the returned func runs.
func (r *scorerRunner) lockIncident(id string) func() {
	r.mu.Lock()
	l := r.inflight[id]
	if l == nil {
		l = &incidentLock{}
		r.inflight[id] = l
	}
	l.users++
	r.mu.Unlock()
	l.Lock()
	return func() {
		l.Unlock()
		r.mu.Lock()
		if l.users--; l.users == 0 {
			delete(r.inflight, id)
		}
		r.mu.Unlock()
	}
}

func newScorerRunner(e *Engine, name string, s module.Scorer) *scorerRunner {
	return &scorerRunner{e: e, name: name, s: s, ch: make(chan string, 256), queued: map[string]bool{}, cache: map[string]model.Scores{}, inflight: map[string]*incidentLock{}}
}

func (r *scorerRunner) start(ctx context.Context) {
	for range 2 {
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
func (r *scorerRunner) drain() {
	for {
		r.mu.Lock()
		n := len(r.queued)
		r.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (r *scorerRunner) stop() {
	close(r.ch)
	r.wg.Wait()
}

func (r *scorerRunner) enqueue(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.queued[id] {
		return
	}
	select {
	case r.ch <- id:
		r.queued[id] = true
	default:
		r.e.Metrics.Inc("warden_scorer_dropped_total")
	}
}

// spend takes one call from today's budget, or reports that none is left.
func (r *scorerRunner) spend() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	day := r.e.clock.Now().UTC().Format("2006-01-02")
	if day != r.day {
		r.day, r.used = day, 0
	}
	if r.used >= r.e.cfg.Scorer.DailyBudget {
		return false
	}
	r.used++
	return true
}

func (r *scorerRunner) handle(ctx context.Context, id string) {
	defer r.lockIncident(id)()
	e := r.e
	inc, err := e.store.GetIncident(ctx, id)
	if err != nil {
		e.log.Error("scorer: load incident", "id", id, "err", err)
		return
	}
	e.store.Flush()
	ev, err := evidence.Build(ctx, e.store, inc, e.clock.Now(), e.protected, e.pipe.CVEFacts)
	if err != nil {
		e.log.Error("scorer: evidence", "id", id, "err", err)
		return
	}
	st := evidence.Scorer(ev, e.hostFacts(), e.clock.Now())
	if inc.Scores != nil && inc.Scores.StateHash == st.Hash() {
		e.Metrics.Inc("warden_scorer_skipped_unchanged_total")
		return
	}
	r.mu.Lock()
	cached, hit := r.cache[st.Hash()]
	r.mu.Unlock()
	if hit {
		// A row for the incident's judgement, with no latency or tokens:
		// no call was made.
		e.Metrics.Inc("warden_scorer_cache_hits_total")
		cached.Time = e.clock.Now()
		r.logDecision(ctx, store.DecisionRecord{ID: model.NewID(e.clock.Now()), IncidentID: inc.ID, Time: e.clock.Now(), By: cached.By,
			Model: cached.Model, ModelVersion: cached.ModelVersion, EvidenceHash: ev.Hash, StateHash: st.Hash(), QuestionsVersion: cached.QuestionsVersion,
			Verdict: cached.Verdict, Confidence: cached.Confidence, Answers: cached.Answers, ActionIDs: []string{}})
		cached.TokensIn, cached.TokensOut = 0, 0
		r.attach(ctx, inc, &cached)
		return
	}
	if e.ledger.Allow() != nil || !r.spend() {
		e.Metrics.Inc("warden_scorer_budget_exhausted_total")
		return
	}
	cctx, cancel := context.WithTimeout(ctx, e.cfg.Scorer.Timeout)
	defer cancel()
	start := time.Now()
	sc, err := r.s.Score(cctx, module.ScorerState{State: st.JSON(), Hash: st.Hash()})
	latency := time.Since(start).Milliseconds()
	e.Metrics.Inc(fmt.Sprintf(`warden_scorer_calls_total{ok="%t"}`, err == nil))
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
	rec := store.DecisionRecord{ID: model.NewID(e.clock.Now()), IncidentID: inc.ID, Time: e.clock.Now(), By: "scorer:" + r.name,
		EvidenceHash: ev.Hash, StateHash: st.Hash(), Verdict: "unknown", ActionIDs: []string{}, LatencyMS: latency}
	if err != nil {
		e.log.Error("scorer failed", "incident", inc.ID, "err", err)
		rec.Error = err.Error()
		r.logDecision(ctx, rec)
		return
	}
	sc.By, sc.StateHash, sc.Shadow = "scorer:"+r.name, st.Hash(), true
	e.ChargeLLM(ledger.Scorer, sc.TokensIn+sc.TokensOut)
	rec.Model, rec.ModelVersion, rec.QuestionsVersion = sc.Model, sc.ModelVersion, sc.QuestionsVersion
	rec.Verdict, rec.Confidence, rec.Answers = sc.Verdict, sc.Confidence, sc.Answers
	rec.TokensIn, rec.TokensOut = sc.TokensIn, sc.TokensOut
	r.logDecision(ctx, rec)
	e.log.Info("scorer scored", "incident", inc.ID, "verdict", sc.Verdict, "confidence", sc.Confidence, "model", sc.ModelVersion, "took_ms", latency)
	r.mu.Lock()
	if len(r.cache) >= scorerCacheMax {
		r.cache = map[string]model.Scores{}
	}
	r.cache[st.Hash()] = *sc
	r.mu.Unlock()
	r.attach(ctx, inc, sc)
}

// attach puts the scores on the incident and tells the dashboard. Shadow
// mode: nothing else reads them.
func (r *scorerRunner) attach(ctx context.Context, inc *model.Incident, sc *model.Scores) {
	e := r.e
	e.mu.Lock()
	if live := e.corr.Get(inc.Key); live != nil && live.ID == inc.ID {
		inc = live
	} else if fresh, err := e.store.GetIncident(ctx, inc.ID); err == nil {
		// Not live: the copy loaded before the call may be older than one
		// the analyst saved since.
		inc = fresh
	}
	inc.Scores = sc
	if err := e.store.SaveIncident(ctx, inc); err != nil {
		e.log.Error("save incident", "err", err)
	}
	snap := cloneIncident(inc)
	e.mu.Unlock()
	e.publish(UpdateIncident, snap)
	e.cascadeUrgency(snap)
}

func (r *scorerRunner) logDecision(ctx context.Context, d store.DecisionRecord) {
	err := r.e.store.SaveDecision(ctx, d)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.e.log.Error("decision log: write failed", "incident", d.IncidentID, "err", err)
		r.e.Metrics.Inc("warden_decision_log_errors_total")
		r.logErr = err.Error()
		return
	}
	r.logErr = ""
}

func (r *scorerRunner) health() HealthItem {
	r.mu.Lock()
	defer r.mu.Unlock()
	it := HealthItem{Component: "scorer", Status: HealthOK, Reason: "shadow mode: answers are recorded, nothing acts on them"}
	if c := r.e.casc; c != nil {
		if c.loadErr != "" {
			it.Status, it.Reason = HealthWarn, "cascade: thresholds file not loaded, the LLM decides every incident: "+c.loadErr
			return it
		}
		cut := c.th.Intent()
		it.Reason = fmt.Sprintf("cascade on: the LLM is skipped at or above %.2f (%s, %d labels)", cut.Act, c.th.ModelVersion(), c.th.Labels)
		if cut.Act >= thresholds.Never {
			it.Reason = fmt.Sprintf("cascade on, act never (%s): the LLM decides every incident", c.th.ModelVersion())
		}
	}
	switch {
	case r.lastErr != "":
		since := r.errSince
		it.Status, it.Reason, it.Since = HealthWarn, "calls failing: "+r.lastErr, &since
	case r.e.ledger.Allow() != nil:
		it.Status, it.Reason = HealthWarn, r.e.ledger.Allow().Error()+"; incidents are not scored until tomorrow (UTC)"
	case r.day == r.e.clock.Now().UTC().Format("2006-01-02") && r.used >= r.e.cfg.Scorer.DailyBudget:
		it.Status, it.Reason = HealthWarn, fmt.Sprintf("daily budget of %d calls used up; incidents are not scored until tomorrow (UTC)", r.e.cfg.Scorer.DailyBudget)
	case r.logErr != "":
		it.Status, it.Reason = HealthWarn, "decision log writes failing: "+r.logErr
	}
	return it
}

func (e *Engine) scorerHealth() HealthItem {
	it := HealthItem{Component: "scorer", Status: HealthOff, Reason: "disabled"}
	if e.scorerIdle != "" {
		it.Reason = e.scorerIdle // information, not a warning
	}
	if e.scorer == nil {
		return it
	}
	return e.scorer.health()
}

// hostFacts are what the config says about this host, for the scorer
// state: the services warden reads logs for, and whether a CDN or proxy is
// in front.
func (e *Engine) hostFacts() evidence.HostFacts {
	var hf evidence.HostFacts
	add := func(s string) {
		if !slices.Contains(hf.Services, s) {
			hf.Services = append(hf.Services, s)
		}
	}
	for _, s := range e.cfg.Sources {
		var j struct {
			Identifiers []string `yaml:"identifiers"`
		}
		if s.Module == "source.journald" {
			_ = s.Cfg().Decode(&j)
		}
		switch {
		case s.Tag == "sshd" || slices.Contains(j.Identifiers, "sshd"):
			add("ssh")
		case s.Tag == "nginx" || s.Tag == "caddy" || s.Tag == "traefik":
			add("http")
		}
	}
	slices.Sort(hf.Services)
	hf.BehindCDN = len(e.cfg.TrustedProxies) > 0
	return hf
}

// ScoreNow scores one incident now, on the caller's goroutine, as the
// scorer runner would (warden eval judges each incident once its replay is
// complete). It reports false when no scorer runs.
func (e *Engine) ScoreNow(ctx context.Context, id string) bool {
	if e.scorer == nil {
		return false
	}
	e.scorer.handle(ctx, id)
	return true
}

// AssessNow does the same with the analyst.
func (e *Engine) AssessNow(ctx context.Context, id string) bool {
	if e.analyst == nil {
		return false
	}
	e.analyst.handle(ctx, id)
	return true
}
