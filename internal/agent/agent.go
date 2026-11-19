// Package agent is warden's proactive agent (A1a, ADR 0010): code decides
// when a job runs, each job has a fixed tool allowlist, output contract and
// budget, and everything it produces is a record (an inbox item, an
// assessment, a proposal that policy forces to ask). It runs on the chat
// tool loop (internal/chat) with the provider named in agent:.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pax-k/warden/internal/chat"
	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/drafts"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// Jobs in A1a. A1b adds the briefing, A2b the Compromise follow-up, A3a the
// review; A4's (health, retrohunt, posture) are in a4.go.
const (
	JobInvestigate = "investigate"
	JobBriefing    = "briefing"
	JobCompromise  = "compromise"
	JobReview      = "review" // false-positive review (A3a)
)

// job describes one kind of work: its priority (higher runs first) and its
// share of agent.daily_token_budget.
type job struct {
	name     string
	priority int
	share    float64
	run      func(ctx context.Context, a *Agent, t task, r *store.AgentRun) error
}

var jobs = map[string]job{
	// Shares overlap on purpose: each caps one job; the sum is not a split.
	// Compromise follow-up runs first and keeps a reserve of its own.
	JobCompromise:  {name: JobCompromise, priority: 90, share: 0.3, run: compromise},
	JobInvestigate: {name: JobInvestigate, priority: 50, share: 0.8, run: investigate},
	JobRetroHunt:   {name: JobRetroHunt, priority: 70, share: 0.2, run: retroHunt},
	JobHealth:      {name: JobHealth, priority: 40, share: 0.1, run: healthTriage},
	JobPosture:     {name: JobPosture, priority: 35, share: 0.2, run: posture},
	JobReview:      {name: JobReview, priority: 30, share: 0.2, run: review},
	JobBriefing:    {name: JobBriefing, priority: 20, share: 0.2, run: brief},
}

// queueCap bounds the queue; past it a task is dropped and counted.
const queueCap = 256

// pausedKey is where pause survives a restart (the state table).
const pausedKey = "agent.paused"

type task struct {
	job, ref, trigger string
	priority          int
	depth             int // 0 for a triggered run, 1+ for follow-ups
	// briefing input (the Briefing job only)
	digest     *model.Report
	since, now time.Time
	out        *model.Report // the briefing to send, set by the job
	// findings an audit run added (the Posture job only)
	findings []model.Finding
}

// Agent runs jobs. Methods are safe for concurrent use.
type Agent struct {
	e   *core.Engine
	cfg config.Agent
	svc *chat.Service // nil when not configured
	log *slog.Logger

	// idle says why the agent cannot run (no provider key); "" when it can.
	idle   string
	paused atomic.Bool

	mu       sync.Mutex
	pending  []task
	queued   map[string]bool // job|ref waiting or running
	errLast  string
	errSince time.Time
	skipped  map[string]time.Time // job → last time the budget stopped it
	sig      chan struct{}
	lim      limits
	watch    watchState // the pollers' memory; only poll touches it
	wg       sync.WaitGroup
}

// New builds the agent over a provisioned chat service (nil with idle set
// when the provider has no key). It hands new incidents to the Investigate
// job only at level proactive with a usable provider; otherwise the
// analyst keeps them.
func New(ctx context.Context, e *core.Engine, cfg config.Agent, svc *chat.Service, idle string, log *slog.Logger) *Agent {
	if log == nil {
		log = slog.Default()
	}
	a := &Agent{e: e, cfg: cfg, svc: svc, idle: idle, log: log, queued: map[string]bool{}, skipped: map[string]time.Time{}, sig: make(chan struct{}, 1),
		lim: limits{audits: map[string]time.Time{}}, watch: watchState{health: map[string]string{}}}
	if svc == nil && a.idle == "" {
		a.idle = "no provider"
	}
	a.paused.Store(cfg.Paused)
	if v, ok, _ := e.Store().GetState(ctx, pausedKey); ok {
		a.paused.Store(v == "true")
	}
	e.RegisterHealth("agent", a.health)
	if a.active() {
		e.SetBriefer(a.briefer)
		e.SetFeedbackHook(func(_ model.ReportKind, acts []model.Action) {
			for _, act := range acts {
				if reviewable(act) {
					a.enqueue(task{job: JobReview, ref: act.ID, trigger: "feedback"})
					return // one review per decision
				}
			}
		})
		if svc != nil {
			// The review queues rule drafts; the agent has its own drafts
			// service over the same store (no Load: approved drafts are
			// the dashboard's).
			svc.SetDrafts(drafts.New(e, "", log))
		}
		e.SetAuditHook(func(res *core.AuditResult) {
			a.enqueue(task{job: JobPosture, ref: res.RunID, trigger: "audit", findings: slices.Clone(res.Added)})
		})
		e.SetSignalHook(func(id, _ string, sig model.Signal) {
			if compromiseSignal(sig) {
				a.enqueue(task{job: JobCompromise, ref: id, trigger: "signal:" + sig.RuleID})
			}
		})
		min := model.SevHigh
		if cfg.Investigate.MinSeverity != nil {
			min = *cfg.Investigate.MinSeverity
		}
		e.SetInvestigator(func(id, key string, sev model.Severity) {
			if sev >= min {
				a.enqueue(task{job: JobInvestigate, ref: id, trigger: "incident"})
			}
		})
	}
	return a
}

// active reports whether jobs can run at all (level and provider).
func (a *Agent) active() bool { return a.cfg.Proactive() && a.idle == "" && a.svc != nil }

// Start runs the workers until ctx ends.
func (a *Agent) Start(ctx context.Context) {
	if !a.active() {
		return
	}
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		a.followups(ctx)
	}()
	for range a.cfg.MaxConcurrent {
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			for {
				t, ok := a.next(ctx)
				if !ok {
					return
				}
				_, _ = a.execute(ctx, t)
				a.mu.Lock()
				delete(a.queued, t.job+"|"+t.ref)
				a.mu.Unlock()
			}
		}()
	}
}

// followups hands due follow-ups to the queue, once a minute.
func (a *Agent) followups(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		a.dueFollowups(ctx)
		a.poll(ctx)
	}
}

func (a *Agent) dueFollowups(ctx context.Context) {
	st := a.e.Store()
	due, err := st.DueFollowups(ctx, a.e.Now(), 50)
	if err != nil {
		a.log.Error("agent: follow-ups", "err", err)
		return
	}
	for _, f := range due {
		if err := st.MarkFollowupDone(ctx, f.ID); err != nil {
			continue
		}
		a.enqueue(task{job: f.Job, ref: f.Ref, trigger: "followup", depth: f.Depth})
	}
}

// Wait waits for the workers after ctx ended.
func (a *Agent) Wait() { a.wg.Wait() }

// enqueue adds a task without blocking: dedup by job and reference, and a
// full queue drops and counts.
func (a *Agent) enqueue(t task) {
	j, ok := jobs[t.job]
	if !ok {
		return
	}
	t.priority = j.priority
	a.mu.Lock()
	defer a.mu.Unlock()
	key := t.job + "|" + t.ref
	switch {
	case a.queued[key]:
		return
	case len(a.pending) >= queueCap:
		a.e.Metrics.Inc(`warden_agent_dropped_total{job="` + t.job + `"}`)
		return
	}
	a.queued[key] = true
	a.pending = append(a.pending, t)
	// Highest priority first, then oldest first (stable).
	sort.SliceStable(a.pending, func(i, k int) bool { return a.pending[i].priority > a.pending[k].priority })
	select {
	case a.sig <- struct{}{}:
	default:
	}
}

// next takes the highest-priority task, waiting until there is one.
func (a *Agent) next(ctx context.Context) (task, bool) {
	for {
		a.mu.Lock()
		if len(a.pending) > 0 {
			t := a.pending[0]
			a.pending = a.pending[1:]
			more := len(a.pending) > 0
			a.mu.Unlock()
			if more {
				select {
				case a.sig <- struct{}{}:
				default:
				}
			}
			return t, true
		}
		a.mu.Unlock()
		select {
		case <-ctx.Done():
			return task{}, false
		case <-a.sig:
		}
	}
}

// Errors a run can be skipped with.
var (
	ErrPaused        = errors.New("the agent is paused")
	ErrNotConfigured = errors.New("the agent is not configured")
	ErrBudget        = errors.New("the agent's daily token budget is used up")
	ErrUnknownJob    = errors.New("unknown job")
	// errUnchanged: nothing new to look at (the evidence is the same as at
	// the last assessment). The run is stored as skipped.
	errUnchanged = errors.New("evidence unchanged since the last assessment")
)

// RunNow runs a job for ref at once and returns its run (warden ctl agent
// run). It follows the same rules as a triggered run.
func (a *Agent) RunNow(ctx context.Context, jobName, ref string) (store.AgentRun, error) {
	if _, ok := jobs[jobName]; !ok {
		return store.AgentRun{}, fmt.Errorf("%w %q", ErrUnknownJob, jobName)
	}
	if !a.active() {
		return store.AgentRun{}, fmt.Errorf("%w: %s", ErrNotConfigured, a.why())
	}
	return a.execute(ctx, task{job: jobName, ref: ref, trigger: "manual"})
}

// execute runs one task and stores its run.
func (a *Agent) execute(ctx context.Context, t task) (store.AgentRun, error) {
	j := jobs[t.job]
	now := a.e.Now()
	r := store.AgentRun{ID: model.NewID(now), Job: t.job, Ref: t.ref, Trigger: t.trigger, Model: a.cfg.Module, Status: store.RunRunning, Started: now}
	st := a.e.Store()
	skip := func(err error, reason string) (store.AgentRun, error) {
		fin := a.e.Now()
		r.Status, r.Error, r.Finished = store.RunSkipped, err.Error(), &fin
		a.e.Metrics.Inc(`warden_agent_runs_total{job="` + t.job + `",status="skipped_` + reason + `"}`)
		_ = st.SaveRun(context.WithoutCancel(ctx), r)
		return r, err
	}
	if a.paused.Load() {
		return skip(ErrPaused, "paused")
	}
	if err := a.budget(t.job); err != nil {
		a.mu.Lock()
		a.skipped[t.job] = now
		a.mu.Unlock()
		return skip(err, "budget")
	}
	if err := st.SaveRun(ctx, r); err != nil {
		return r, err
	}
	rctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	err := j.run(rctx, a, t, &r)
	if errors.Is(err, errUnchanged) {
		return skip(err, "unchanged")
	}

	fin := a.e.Now()
	r.Finished = &fin
	status := store.RunDone
	a.mu.Lock()
	if err != nil {
		status, r.Error = store.RunFailed, err.Error()
		if a.errLast == "" {
			a.errSince = fin
		}
		a.errLast = t.job + ": " + err.Error()
		a.log.Error("agent run failed", "job", t.job, "ref", t.ref, "err", err)
	} else {
		a.errLast = ""
	}
	a.mu.Unlock()
	r.Status = status
	a.e.Metrics.Inc(`warden_agent_runs_total{job="` + t.job + `",status="` + status + `"}`)
	if serr := st.SaveRun(context.WithoutCancel(ctx), r); serr != nil && err == nil {
		err = serr
	}
	return r, err
}

// consumer is the ledger consumer for a job.
func consumer(jobName string) string { return "agent:" + jobName }

// budget checks the shared cap (llm.daily_tokens) and the job's share of
// agent.daily_token_budget.
func (a *Agent) budget(jobName string) error {
	l := a.e.Ledger()
	if err := l.Allow(); err != nil {
		return err
	}
	if a.cfg.DailyTokenBudget <= 0 {
		return nil
	}
	_, by := l.Used()
	used := by[consumer(jobName)]
	if limit := int(float64(a.cfg.DailyTokenBudget) * jobs[jobName].share); used >= limit {
		return fmt.Errorf("%w: %s used %d of its %d tokens today", ErrBudget, jobName, used, limit)
	}
	return nil
}

// Pause stops every job until Resume; it survives a restart. Chat is not
// affected.
func (a *Agent) Pause(ctx context.Context) error {
	a.paused.Store(true)
	return a.e.Store().SetState(ctx, pausedKey, "true")
}

// Resume undoes Pause.
func (a *Agent) Resume(ctx context.Context) error {
	a.paused.Store(false)
	return a.e.Store().SetState(ctx, pausedKey, "false")
}

// Paused reports whether jobs are paused.
func (a *Agent) Paused() bool { return a.paused.Load() }

// Dismiss reasons the dashboard offers. Two of them are feedback on the
// case's assessment and are stored as P0d labels too; any other text is
// kept on the item only.
const (
	ReasonNotRelevant = "not relevant"
	ReasonWrong       = "wrong"           // → reject on the assessment
	ReasonHandled     = "already handled" // → confirm on the assessment
)

// Dismiss closes an inbox item with a reason. For a case, "wrong" and
// "already handled" also label the latest assessment of its incident
// (reject, confirm), so the decision log records the feedback.
func (a *Agent) Dismiss(ctx context.Context, id, reason string) error {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 200 {
		return errors.New("a reason of 1 to 200 characters is required")
	}
	st := a.e.Store()
	it, err := st.Item(ctx, id)
	if err != nil {
		return err
	}
	if err := st.DismissItem(ctx, id, reason, a.e.Now()); err != nil {
		return err
	}
	label := map[string]string{ReasonWrong: "reject", ReasonHandled: "confirm"}[strings.ToLower(reason)]
	if label == "" || it.Kind != store.ItemCase || it.Ref == "" {
		return nil
	}
	ds, err := st.FindDecisions(ctx, store.DecisionFilter{IncidentID: it.Ref, Limit: 1})
	if err != nil || len(ds) == 0 {
		return err
	}
	_, err = a.e.Label(ctx, ds[0].ID, label, "inbox: "+reason)
	return err
}

func (a *Agent) why() string {
	switch {
	case !a.cfg.Proactive():
		return "agent.level is " + a.cfg.Level
	case a.idle != "":
		return a.idle
	}
	return ""
}

// health: off while the level is off or assist, "not configured" without a
// provider, warn when runs fail or a budget stopped a job in the last hour.
func (a *Agent) health() core.HealthItem {
	it := core.HealthItem{Component: "agent", Status: core.HealthOK}
	switch {
	case !a.cfg.Proactive():
		it.Status, it.Reason = core.HealthOff, "agent.level is "+a.cfg.Level
		return it
	case !a.active():
		it.Status, it.Reason = core.HealthOff, "not configured: "+a.why()
		return it
	case a.paused.Load():
		it.Status, it.Reason = core.HealthOff, "paused (warden ctl agent resume)"
		return it
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.e.Now()
	var hit []string
	for j, at := range a.skipped {
		if now.Sub(at) < time.Hour {
			hit = append(hit, j)
		}
	}
	switch {
	case len(hit) > 0:
		sort.Strings(hit)
		it.Status, it.Reason = core.HealthWarn, "token budget used up for: "+strings.Join(hit, ", ")+"; jobs are skipped until tomorrow (UTC)"
	case a.errLast != "":
		since := a.errSince
		it.Status, it.Reason, it.Since = core.HealthWarn, "runs failing: "+a.errLast, &since
	}
	return it
}
