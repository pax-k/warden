// Package core wires modules into the detection pipeline and runs it.
package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/correlate"
	"github.com/pax-k/warden/internal/enforcer"
	"github.com/pax-k/warden/internal/ledger"
	"github.com/pax-k/warden/internal/metrics"
	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/internal/report"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Options control how the engine is assembled.
type Options struct {
	Log      *slog.Logger
	Store    store.Backend
	Enforcer enforcer.Enforcer
	// Replay makes the pipeline lossless, drives a fake clock from event
	// timestamps, disables periodic jobs, and makes Run return once all
	// sources are exhausted.
	Replay bool
	// Sources, if set, replaces the configured sources (used by replay).
	Sources []NamedSource
	// DisableNotifiers skips configured notifiers (replay prints its own summary).
	DisableNotifiers bool
	// ReplayStart sets the simulated clock's initial time (default: now).
	ReplayStart time.Time
	// Version is reported in Status.
	Version string
}

// NamedSource is a provisioned source plus its routing tag.
type NamedSource struct {
	Name string
	Tag  string
	Src  module.Source
}

type namedParser struct {
	name string
	p    module.Parser
}

type namedDetector struct {
	name string
	d    module.Detector
}

type namedAuditor struct {
	name   string
	module string
	a      module.Auditor
}

// Engine is the running pipeline.
type Engine struct {
	cfg     *config.Config
	log     *slog.Logger
	clock   clock.Clock
	fake    *clock.Fake
	store   store.Backend
	enf     enforcer.Enforcer
	pol     *policy.Config
	rep     *report.Reporter
	Metrics *metrics.Registry
	replay  bool
	started time.Time
	version string

	sources  []NamedSource
	pipe     *Pipeline
	auditors []namedAuditor
	analyst  *analystRunner
	// analystIdle says why an enabled analyst is not running ("no API key").
	analystIdle string
	// investigate, when set, receives new and escalated incidents instead
	// of the analyst (the agent's Investigate job). It must not block.
	investigate func(id, key string, sev model.Severity)
	// signalHook, when set, sees every signal outside monitor mode with its
	// incident (the agent's triggers). It must not block.
	signalHook func(incidentID, key string, s model.Signal)
	// feedbackHook, when set, sees an operator's reject or unban (the
	// agent's false-positive review). It must not block.
	feedbackHook func(kind model.ReportKind, acts []model.Action)
	auditHook    func(res *AuditResult)
	scorer       *scorerRunner
	scorerIdle   string
	casc         *cascade // scorer.shadow: false
	// briefer, when set, turns each digest period into a briefing report
	// (the agent's Briefing job). digest is nil when nothing happened.
	briefer func(ctx context.Context, digest *model.Report, since, now time.Time) (*model.Report, error)
	bus     *Bus
	// extra holds detectors added at runtime (approved rule drafts). It is
	// replaced wholesale, never mutated, so the hot path reads it lock-free.
	extra atomic.Pointer[[]namedDetector]
	// packs are the compiled rule packs (swapped as a whole on reload) and
	// ruleModes their rules' modes (rule id -> monitor|enforce).
	packs     atomic.Pointer[[]namedDetector]
	ruleModes atomic.Pointer[map[string]string]
	packInfo  atomic.Pointer[[]PackInfo]
	// configMonitor holds the rule ids of configured detectors that run in
	// monitor mode (RuleInfo.Mode, e.g. detector.baseline); set once in New.
	configMonitor map[string]bool
	// faults tracks service.fault events for the "faults" health item; nil
	// when no configured parser makes them.
	faults *faultLog
	// crashes remembers the pid of recent service.fault events, for the
	// correlator's links (links.go).
	crashes crashPIDs
	// runtime is the last inventory warden-runtime.service submitted; nil
	// without a runtime auditor.
	runtime *runtimeState
	scan    *scanState // nil while scan.roots is empty
	// draftModes: approved draft rule id -> monitor|enforce. Approved drafts
	// start in monitor; only the operator promotes them.
	draftModes sync.Map

	// failure handling (failures.go, health.go)
	enfTrack    *trackedEnforcer
	queue       *retryQueue
	dropMu      sync.Mutex
	dropSamples []dropSample
	dropRecent  uint64
	alertMu     sync.Mutex
	alerted     map[string]time.Time
	healthMu    sync.Mutex
	healthFns   map[string]func() HealthItem
	// unrouted holds the tags of records no parser accepts (a source or a
	// journald containers rule naming a parser that isn't configured).
	unrouted unroutedTags
	// shedSeen/shedAt: the shed-key total last seen and when it grew
	// (detectorsHealth; guarded by healthMu).
	shedSeen uint64
	shedAt   time.Time
	// stateErrSeen/stateErrAt: the same for detectors' state save and load errors.
	stateErrSeen uint64
	stateErrAt   time.Time

	// ledger counts model tokens per consumer per day (G4).
	ledger *ledger.Ledger
	// stoppedSources: source name -> when its Run returned before shutdown.
	stoppedSources sync.Map
	inject         injector // integration findings into the raw queue
	exporters      []*namedExporter
	feedsMu        sync.Mutex
	feeds          map[string]FeedStatus
	feedSyncMu     sync.Mutex                  // one feed sync at a time
	feedCache      map[string]*feedSplitResult // under feedSyncMu

	mu     sync.Mutex // guards corr, active and action decisions
	corr   *correlate.Correlator
	active map[string]time.Time // kind|target -> handled until
	// dirty and savedAt coalesce incident writes (saveIncidentLocked;
	// guarded by mu).
	dirty   map[string]*model.Incident
	savedAt map[string]time.Time
	// metricNames caches labelled metric names (metricName).
	metricNames sync.Map
	// autoTimes: when recent automatic actions were decided, oldest first
	// (the policy rate limit; guarded by mu).
	autoTimes []time.Time
	// opMu serializes operator actions (approve, unban) so they can call the
	// enforcer without holding mu.
	opMu sync.Mutex
}

// Provision instantiates and provisions one module from a spec.
func Provision[T any](ctx context.Context, spec config.ModuleSpec, deps module.Deps) (T, error) {
	var zero T
	m, err := module.New(spec.Module)
	if err != nil {
		return zero, err
	}
	t, ok := m.(T)
	if !ok {
		return zero, fmt.Errorf("module %s does not implement %T", spec.Module, zero)
	}
	deps.Name = spec.DisplayName()
	deps.Log = deps.Log.With("module", spec.Module, "name", deps.Name)
	if err := m.Provision(ctx, deps, spec.Cfg()); err != nil {
		return zero, fmt.Errorf("%s (%s): %w", spec.DisplayName(), spec.Module, err)
	}
	return t, nil
}

// New assembles an engine from config.
func New(ctx context.Context, cfg *config.Config, opt Options) (*Engine, error) {
	if opt.Store == nil || opt.Enforcer == nil {
		return nil, errors.New("core: store and enforcer are required")
	}
	log := opt.Log
	if log == nil {
		log = slog.Default()
	}
	e := &Engine{
		cfg: cfg, log: log, store: opt.Store, pol: &cfg.Policy,
		enfTrack: &trackedEnforcer{inner: opt.Enforcer}, queue: &retryQueue{max: cfg.Enforcer.QueueSize},
		alerted: map[string]time.Time{}, healthFns: map[string]func() HealthItem{},
		Metrics: metrics.New(), replay: opt.Replay, version: opt.Version,
		corr: correlate.New(cfg.Correlation.Window), active: map[string]time.Time{},
		dirty: map[string]*model.Incident{}, savedAt: map[string]time.Time{},
		bus: newBus(),
	}
	e.enf = e.enfTrack
	e.Metrics.Gauge("warden_enforcer_queue_depth", func() float64 { return float64(e.queue.len()) })
	if opt.Replay {
		// Start at wall-clock now (so syslog year inference matches recent
		// logs); process() then follows event timestamps.
		start := opt.ReplayStart
		if start.IsZero() {
			start = time.Now().UTC()
		}
		e.fake = clock.NewFake(start)
		e.clock = e.fake
	} else {
		e.clock = clock.Real{}
	}
	e.started = time.Now()
	e.ledger = ledger.New(e.clock, cfg.LLM.DailyTokens)
	if e.store != nil {
		// The ledger is in memory; every consumer's tokens are also in the
		// store, so a restart does not hand any of them a fresh day: chat
		// messages, the agent's runs (per job, as the agent charges them)
		// and the analyst's and scorer's decision-log rows.
		day := e.clock.Now().UTC().Truncate(24 * time.Hour)
		if n, err := e.store.ChatTokensSince(ctx, day); err == nil {
			e.ledger.Charge(ledger.Chat, n)
		}
		if by, err := e.store.AgentTokensSince(ctx, day); err == nil {
			for job, n := range by {
				e.ledger.Charge("agent:"+job, n)
			}
		}
		if by, err := e.store.DecisionTokensSince(ctx, day); err == nil {
			for who, n := range by {
				switch {
				case strings.HasPrefix(who, "analyst:"):
					e.ledger.Charge(ledger.Analyst, n)
				case strings.HasPrefix(who, "scorer:"):
					e.ledger.Charge(ledger.Scorer, n)
				}
			}
		}
	}
	deps := module.Deps{Log: log, Clock: e.clock, Host: cfg.Host, State: opt.Store, Count: e.Metrics.Add}

	var errs []error
	if opt.Sources != nil {
		e.sources = opt.Sources
	} else {
		for _, s := range cfg.Sources {
			src, err := Provision[module.Source](ctx, s, deps)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			e.sources = append(e.sources, NamedSource{Name: s.DisplayName(), Tag: s.Tag, Src: src})
		}
	}
	if pipe, err := NewPipeline(ctx, cfg, deps); err != nil {
		errs = append(errs, err)
	} else {
		e.pipe = pipe
		e.configMonitor = map[string]bool{}
		for _, r := range pipe.Rules() {
			if r.Mode == "monitor" {
				e.configMonitor[r.ID] = true
			}
		}
		if st := pipe.edgeStats(); st != nil {
			e.RegisterHealth("cdn", func() HealthItem { return edgeHealth(st, len(cfg.TrustedProxies) > 0) })
		}
		if pipe.parsersEmit(model.KindServiceFault) {
			e.faults = &faultLog{}
			e.RegisterHealth("faults", func() HealthItem { return e.faults.health(e.clock.Now()) })
		}
		e.RegisterHealth("parsers", e.unrouted.health)
		if il := pipe.intelLists(); il != nil {
			e.RegisterHealth("intel", func() HealthItem { return intelHealth(il.ListStatuses(), e.clock.Now()) })
		}
	}
	for _, s := range cfg.Auditors {
		a, err := Provision[module.Auditor](ctx, s, deps)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		e.auditors = append(e.auditors, namedAuditor{s.DisplayName(), s.Module, a})
	}
	if e.hasRuntimeAuditor() {
		e.setupRuntime(ctx)
	}
	if cfg.Scan.Enabled() {
		e.setupScan(ctx)
	}
	var notifiers []report.Named
	if !opt.DisableNotifiers {
		for _, s := range cfg.Notifiers {
			n, err := Provision[module.Notifier](ctx, s, deps)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			notifiers = append(notifiers, report.Named{Name: s.DisplayName(), N: n})
		}
	}
	e.rep = report.New(notifiers, log)
	e.Metrics.Gauge("warden_reports_dropped_total", func() float64 { return float64(e.rep.Dropped()) })
	if e.store != nil {
		e.Metrics.Gauge("warden_store_write_errors_total", func() float64 { return float64(e.store.WriteErrors()) })
	}
	for _, s := range cfg.Exporters {
		x, err := Provision[module.Exporter](ctx, s, deps)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		e.exporters = append(e.exporters, &namedExporter{name: s.DisplayName(), x: x})
	}
	if cfg.Analyst.Enabled {
		a, err := Provision[module.Analyst](ctx, cfg.Analyst.ModuleSpec, deps)
		if err != nil {
			errs = append(errs, err)
		} else if i, ok := a.(module.Idler); ok && i.Idle() != "" {
			// Enabled but nothing to call with (no API key): no runner,
			// so nothing is sent; health says why (ADR 0011).
			e.analystIdle = i.Idle()
			e.log.Info("analyst idle", "module", cfg.Analyst.Module, "reason", e.analystIdle)
		} else {
			e.analyst = newAnalystRunner(e, cfg.Analyst.DisplayName(), a)
		}
	}
	if cfg.Scorer.Enabled {
		s, err := Provision[module.Scorer](ctx, cfg.Scorer.ModuleSpec, deps)
		if err != nil {
			errs = append(errs, err)
		} else if i, ok := s.(module.Idler); ok && i.Idle() != "" {
			e.scorerIdle = i.Idle()
			e.log.Info("scorer idle", "module", cfg.Scorer.Module, "reason", e.scorerIdle)
		} else {
			e.scorer = newScorerRunner(e, cfg.Scorer.DisplayName(), s)
			e.loadCascade()
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	e.Metrics.Gauge("warden_incidents_open", func() float64 {
		e.mu.Lock()
		defer e.mu.Unlock()
		return float64(e.corr.Open())
	})
	e.Metrics.Gauge("warden_store_events_dropped_total", func() float64 { return float64(e.store.Dropped()) })
	e.Metrics.Gauge("warden_live_updates_lost_total", func() float64 { return float64(e.bus.Lost()) })
	e.Metrics.Gauge("warden_store_bytes", func() float64 { return float64(e.store.Size()) })
	e.Metrics.Gauge("warden_data_dir_free_bytes", func() float64 {
		free, ok := diskFree(e.store.Dir())
		if !ok {
			return -1
		}
		return float64(free)
	})
	return e, nil
}

// SetInvestigator hands new and escalated incidents to fn instead of the
// analyst (the agent's Investigate job). Call it before Run; fn must not
// block.
func (e *Engine) SetInvestigator(fn func(id, key string, sev model.Severity)) { e.investigate = fn }

// SetSignalHook hands every signal (outside monitor mode) and its incident
// to fn. Call it before Run; fn must not block.
func (e *Engine) SetSignalHook(fn func(incidentID, key string, s model.Signal)) { e.signalHook = fn }

// SetFeedbackHook hands an operator's reject or unban to fn. Call it before
// Run; fn must not block.
func (e *Engine) SetFeedbackHook(fn func(kind model.ReportKind, acts []model.Action)) {
	e.feedbackHook = fn
}

// SetAuditHook hands an audit run that added findings to fn (the agent's
// posture job, A4). Call it before Run; fn must not block.
func (e *Engine) SetAuditHook(fn func(res *AuditResult)) { e.auditHook = fn }

// SendReport sends a report through the configured notifiers (the agent's
// urgent items, A2b).
func (e *Engine) SendReport(r model.Report) { e.rep.Send(r) }

// SetBriefer replaces each digest with fn's briefing; a failed briefing
// falls back to the digest. Call it before Run.
func (e *Engine) SetBriefer(fn func(ctx context.Context, digest *model.Report, since, now time.Time) (*model.Report, error)) {
	e.briefer = fn
}

// Ledger is the daily token ledger shared by every model consumer.
func (e *Engine) Ledger() *ledger.Ledger { return e.ledger }

// ChargeLLM charges tokens to consumer in the ledger and counts them in
// warden_llm_tokens_total.
func (e *Engine) ChargeLLM(consumer string, tokens int) {
	if tokens <= 0 {
		return
	}
	e.ledger.Charge(consumer, tokens)
	e.Metrics.Add(`warden_llm_tokens_total{consumer="`+consumer+`"}`, uint64(tokens))
}

// Now is the engine's clock (simulated in replay).
func (e *Engine) Now() time.Time { return e.clock.Now() }

// Run starts all goroutines and blocks until ctx is cancelled (or, in replay
// mode, until all input is processed).
func (e *Engine) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	e.seedAutoTimes(ctx)
	e.restoreIncidents(ctx)
	if err := e.reconcile(ctx); err != nil {
		if e.replay {
			return err
		}
		e.log.Error("initial reconcile failed; will retry", "err", err)
	}
	if !e.replay {
		e.syncFeeds(ctx)
	}

	g, gctx := errgroup.WithContext(ctx)
	raw := make(chan model.RawRecord, e.cfg.Pipeline.QueueSize)

	var srcWG sync.WaitGroup
	for _, s := range e.sources {
		srcWG.Add(1)
		if !e.replay {
			e.Metrics.Gauge(`warden_source_up{source="`+s.Name+`"}`, func() float64 {
				if _, down := e.stoppedSources.Load(s.Name); down {
					return 0
				}
				return 1
			})
		}
		g.Go(func() error {
			defer srcWG.Done()
			emit := e.emitter(gctx, s, raw)
			err := s.Src.Run(gctx, emit)
			if gctx.Err() == nil && !e.replay {
				// A source that returns before shutdown is down for good: say
				// so on /metrics and in health, not only in the log.
				e.stoppedSources.Store(s.Name, e.clock.Now())
				e.log.Error("source stopped", "source", s.Name, "err", err)
				return nil // keep the rest of the defender running
			}
			return err
		})
	}
	if !e.replay {
		// Integrations (findings:write) feed the same queue as a source that
		// lives until shutdown.
		srcWG.Add(1)
		e.inject.mu.Lock()
		e.inject.emit, e.inject.closed = e.emitter(gctx, NamedSource{Name: "integrations", Tag: integrationTag}, raw), false
		e.inject.mu.Unlock()
		go func() {
			<-gctx.Done()
			e.inject.mu.Lock()
			e.inject.closed = true
			e.inject.mu.Unlock()
			srcWG.Done()
		}()
	}
	go func() { srcWG.Wait(); close(raw) }()

	repCtx, repCancel := context.WithCancel(context.WithoutCancel(ctx))
	repDone := make(chan struct{})
	go func() { _ = e.rep.Run(repCtx); close(repDone) }()

	if e.analyst != nil {
		e.analyst.start(gctx)
	}
	if e.scorer != nil {
		e.scorer.start(gctx)
	}

	g.Go(func() error {
		for r := range raw {
			e.process(gctx, r)
		}
		if e.replay {
			e.store.Flush()
			if e.analyst != nil {
				e.analyst.drain()
			}
			if e.scorer != nil {
				e.scorer.drain()
			}
			cancel()
		}
		return nil
	})

	if !e.replay {
		for name, r := range e.pipe.Runners() {
			g.Go(func() error {
				if err := r.Run(gctx); err != nil && gctx.Err() == nil {
					e.log.Error("module background task stopped", "module", name, "err", err)
				}
				return nil // a module's background task never stops the defender
			})
		}
		g.Go(func() error { e.housekeeping(gctx); return nil })
		g.Go(func() error { e.incidentFlusher(gctx); return nil })
		for _, x := range e.exporters {
			g.Go(func() error { e.exportLoop(gctx, x); return nil })
		}
		if len(e.exporters) > 0 {
			e.RegisterHealth("export", e.exportHealth)
		}
		g.Go(func() error { e.failureLoop(gctx); return nil })
		g.Go(func() error { e.auditLoop(gctx); return nil })
		g.Go(func() error { e.digestLoop(gctx); return nil })
		g.Go(func() error { e.rateLoop(gctx); return nil })
	}

	err := g.Wait()
	if e.analyst != nil {
		e.analyst.stop()
	}
	if e.scorer != nil {
		e.scorer.stop()
	}
	repCancel()
	<-repDone
	if errors.Is(err, context.Canceled) {
		err = nil
	}
	return err
}

func (e *Engine) emitter(ctx context.Context, s NamedSource, raw chan<- model.RawRecord) func(model.RawRecord) bool {
	dropName := fmt.Sprintf(`warden_records_dropped_total{source=%q}`, s.Name)
	inName := fmt.Sprintf(`warden_records_total{source=%q}`, s.Name)
	return func(r model.RawRecord) bool {
		r.Source = s.Name
		if r.Tag == "" {
			r.Tag = s.Tag
		}
		if e.replay {
			select {
			case raw <- r:
				e.Metrics.Inc(inName)
				return true
			case <-ctx.Done():
				return false
			}
		}
		select {
		case raw <- r:
			e.Metrics.Inc(inName)
			return true
		default: // never block a source: drop and count
			e.Metrics.Inc(dropName)
			return false
		}
	}
}

// process is the hot path. It runs on a single goroutine.
func (e *Engine) process(ctx context.Context, r model.RawRecord) {
	var evs []model.Event
	var perrs int
	switch r.Tag {
	case integrationTag:
		if ev, ok := integrationEvent(r, e.clock.Now()); ok {
			evs = []model.Event{ev}
		}
	case scanEventTag:
		if ev, ok := scanEvent(r); ok {
			evs = []model.Event{ev}
		}
	case hardenTag:
		if ev, ok := hardenEvent(r, e.clock.Now()); ok {
			evs = []model.Event{ev}
		}
	default:
		evs, _, perrs = e.pipe.Parse(&r)
	}
	if perrs > 0 {
		e.Metrics.Add("warden_parse_errors_total", uint64(perrs))
	}
	if len(evs) == 0 {
		e.Metrics.Inc("warden_records_unparsed_total")
		if r.Tag != "" && !e.pipe.Routed(&r) && e.unrouted.note(r.Tag) {
			e.log.Warn("records reach no parser", "tag", r.Tag, "source", r.Source)
		}
		return
	}
	for i := range evs {
		ev := &evs[i]
		if ev.Source == "" {
			ev.Source = r.Source
		}
		containerFields(ev, &r)
		if e.fake != nil {
			e.fake.Jump(ev.Time)
		}
		e.pipe.Enrich(ev) // before storing, so stored events carry the facts
		e.store.AppendEvent(*ev)
		e.publish(UpdateEvent, *ev)
		e.Metrics.Inc(e.metricName("warden_events_total", "kind", ev.Kind))
		if ev.Kind == model.KindServiceFault {
			e.crashes.note(ev)
			if e.faults != nil {
				e.faults.note(ev)
			}
		}
		if ev.Kind == model.KindFileCreated && e.scan != nil {
			e.scan.queue.add(ev.Fields[model.FieldFile], e.cfg.Scan.Roots, e.clock.Now(), e.Metrics)
		}
		sigs := e.pipe.Detect(ev)
		if extra := e.extra.Load(); extra != nil {
			for _, d := range *extra {
				sigs = append(sigs, d.d.Observe(ev)...)
			}
		}
		if packs := e.packs.Load(); packs != nil {
			for _, d := range *packs {
				sigs = append(sigs, d.d.Observe(ev)...)
			}
		}
		for _, s := range sigs {
			e.Metrics.Inc(e.metricName("warden_signals_total", "rule", s.RuleID))
			e.onSignal(ctx, s, ev)
		}
	}
}

// containerFields puts the container a record came from (source.journald's
// containers, R7) on its events, so rules, the store and the dashboard see
// it whatever parser read the line.
func containerFields(ev *model.Event, r *model.RawRecord) {
	c := r.Meta[model.FieldContainer]
	if c == "" {
		return
	}
	if ev.Fields == nil {
		ev.Fields = map[string]string{}
	}
	ev.Fields[model.FieldContainer] = c
	if img := r.Meta[model.FieldImage]; img != "" {
		ev.Fields[model.FieldImage] = img
	}
}

// addContainer records the event's container on the incident, at most
// model.MaxIncidentContainers of them.
func addContainer(inc *model.Incident, ev *model.Event) {
	if ev == nil {
		return
	}
	c := ev.Fields[model.FieldContainer]
	if c == "" || slices.Contains(inc.Containers, c) || len(inc.Containers) >= model.MaxIncidentContainers {
		return
	}
	inc.Containers = append(inc.Containers, c)
}

// onSignal handles one signal; ev is the event that raised it (nil when
// none, as for signals replayed in tests).
func (e *Engine) onSignal(ctx context.Context, s model.Signal, ev *model.Event) {
	e.addEntities(&s, ev)
	e.mu.Lock()
	res := e.corr.Add(s)
	inc := res.Incident
	if res.Link != nil {
		e.Metrics.Inc(e.metricName("warden_incident_links_total", "via", res.Link.Via))
		e.log.Info("signal joined an incident through a shared entity", "incident", inc.ID, "rule", s.RuleID, "via", res.Link.Via, "anchor", res.Link.Anchor)
	}
	addContainer(inc, ev)
	var acts []model.Action
	var autos []*autoApply
	for _, p := range s.Proposes {
		if a, auto, ok := e.proposeLocked(ctx, inc, p); ok {
			acts = append(acts, a)
			if auto != nil {
				autos = append(autos, auto)
			}
		}
	}
	if len(autos) > 0 {
		// Apply without holding the lock: the enforcer may take up to its
		// timeout. onSignal runs on the single processing goroutine, so the
		// incident is not changed by another signal meanwhile.
		e.mu.Unlock()
		acts = e.applyAll(ctx, acts, autos)
		e.mu.Lock()
	}
	actioned := false
	for _, a := range acts {
		if a.Status == model.ActionApplied {
			actioned = true
		}
	}
	if actioned {
		inc.State = model.IncidentActioned
	}
	// A signal that joined through a shared entity is news even when the
	// severity stays: it would have opened (and paged for) its own incident.
	linked := res.Link != nil
	e.saveIncidentLocked(ctx, inc, res.New || res.Escalated || actioned || linked)
	// A rule in monitor mode records what it sees but does not page anyone
	// or spend analyst budget until it is promoted (its proposals dry-run).
	quiet := e.ruleInMonitor("rule:" + s.RuleID)
	changed := !quiet && (res.New || res.Escalated || actioned || linked)
	notify := changed && inc.Severity >= e.cfg.Reporting.AlertMinSeverity
	snapshot := cloneIncident(inc)
	e.mu.Unlock()
	e.publish(UpdateIncident, snapshot)

	switch {
	case notify:
		e.rep.Send(report.Incident(e.cfg.Host, &snapshot, acts))
	case changed:
		// Below the alert threshold: only notifiers with their own threshold
		// (sightings) see it.
		e.rep.SendFiltered(report.Incident(e.cfg.Host, &snapshot, acts))
	}
	if e.signalHook != nil && !quiet {
		// The agent's code triggers (A2b: a valid-account login after
		// failures starts the Compromise follow-up). Must not block.
		e.signalHook(snapshot.ID, snapshot.Key, s)
	}
	// A first link brings new evidence, so the scorer and the investigate
	// job look again, as on a new or escalated incident (the analyst keeps
	// its once-per-window limit per key).
	if e.scorer != nil && !quiet && (res.New || res.Escalated || linked) && inc.Severity >= e.cfg.Scorer.MinSeverity {
		e.scorer.enqueue(snapshot.ID)
	}
	switch {
	case quiet || !(res.New || res.Escalated || linked):
	case e.investigate != nil:
		// The agent's Investigate job took over from the analyst (A1a). It
		// queues without blocking and applies its own severity floor.
		e.investigate(snapshot.ID, snapshot.Key, inc.Severity)
	case e.analyst != nil && inc.Severity >= e.cfg.Analyst.MinSeverity:
		e.analyst.enqueue(snapshot.ID, snapshot.Key)
	}
}

// metricName returns `name{label="value"}`, built once per value instead of
// with fmt.Sprintf on every event. Values are event kinds and rule ids: a
// bounded set chosen by warden's own parsers and rules.
func (e *Engine) metricName(name, label, value string) string {
	key := name + "\x00" + value
	if s, ok := e.metricNames.Load(key); ok {
		return s.(string)
	}
	s := fmt.Sprintf(`%s{%s=%q}`, name, label, value)
	e.metricNames.Store(key, s)
	return s
}

// incidentSaveGap is the most often one incident is rewritten on repeat
// signals. Every signal used to rewrite the whole incident (up to 200
// signals of event ids) on the hot path; a scanner firing hundreds of
// signals per minute made that a stream of large writes.
const incidentSaveGap = time.Second

// saveIncidentLocked stores inc now when it is new, escalated or actioned
// (readers such as the API and chat look it up right away), or when it was
// not saved within incidentSaveGap; otherwise it is marked dirty and
// flushDirty writes its latest state. Caller holds e.mu.
func (e *Engine) saveIncidentLocked(ctx context.Context, inc *model.Incident, important bool) {
	now := time.Now()
	if !e.replay && !important && now.Sub(e.savedAt[inc.ID]) < incidentSaveGap {
		e.dirty[inc.ID] = inc
		return
	}
	delete(e.dirty, inc.ID)
	e.savedAt[inc.ID] = now
	if err := e.store.SaveIncident(ctx, inc); err != nil {
		e.log.Error("save incident", "err", err)
	}
}

// flushDirty writes incidents whose save was deferred. It runs every
// incidentSaveGap and once more when the engine stops.
func (e *Engine) flushDirty(ctx context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for id, inc := range e.dirty {
		if err := e.store.SaveIncident(ctx, inc); err != nil {
			e.log.Error("save incident", "err", err)
			continue
		}
		e.savedAt[id] = now
		delete(e.dirty, id)
	}
	// Forget save times of incidents that are no longer open.
	for id, t := range e.savedAt {
		if now.Sub(t) > time.Hour {
			delete(e.savedAt, id)
		}
	}
}

func (e *Engine) incidentFlusher(ctx context.Context) {
	tick := time.NewTicker(incidentSaveGap)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			e.flushDirty(context.WithoutCancel(ctx))
			return
		case <-tick.C:
			e.flushDirty(ctx)
		}
	}
}

func cloneIncident(in *model.Incident) model.Incident {
	out := *in
	out.Signals = append([]model.Signal(nil), in.Signals...)
	out.Containers = slices.Clone(in.Containers)
	if in.Assessment != nil {
		a := *in.Assessment
		out.Assessment = &a
	}
	return out
}

// rateLoop publishes per-second event rates derived from the counters.
func (e *Engine) rateLoop(ctx context.Context) {
	const prefix = `warden_events_total{kind="`
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	prev, last := e.Metrics.Snapshot(), time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if e.bus.Subscribers() == 0 {
			prev, last = e.Metrics.Snapshot(), time.Now()
			continue
		}
		cur, now := e.Metrics.Snapshot(), time.Now()
		r := Rate{Seconds: now.Sub(last).Seconds(), Events: map[string]uint64{}}
		for k, v := range cur {
			if !strings.HasPrefix(k, prefix) {
				continue
			}
			if d := v - prev[k]; d > 0 {
				kind := strings.TrimSuffix(strings.TrimPrefix(k, prefix), `"}`)
				r.Events[kind] = d
				r.Total += d
			}
		}
		prev, last = cur, now
		e.publish(UpdateRate, r)
	}
}

// countShed wires a detector built outside Provision (rule packs, approved
// drafts) to the engine's metrics, so keys it sheds are counted.
func (e *Engine) countShed(d module.Detector) {
	if c, ok := d.(interface{ CountShed(module.Deps) }); ok {
		c.CountShed(module.Deps{Count: e.Metrics.Add})
	}
}

// AddDetector attaches a detector to the running pipeline (used for approved
// rule drafts). It fails if a detector of that name is already attached.
func (e *Engine) AddDetector(name string, d module.Detector) error {
	e.countShed(d)
	e.mu.Lock()
	defer e.mu.Unlock()
	var cur []namedDetector
	if p := e.extra.Load(); p != nil {
		cur = *p
	}
	for _, x := range cur {
		if x.name == name {
			return fmt.Errorf("%w: detector %q is already attached", ErrConflict, name)
		}
	}
	next := append(append([]namedDetector{}, cur...), namedDetector{name, d})
	e.extra.Store(&next)
	e.publish(UpdateRules, nil)
	return nil
}

// RemoveDetector detaches a detector added with AddDetector.
func (e *Engine) RemoveDetector(name string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.extra.Load()
	if p == nil {
		return false
	}
	next := make([]namedDetector, 0, len(*p))
	for _, x := range *p {
		if x.name != name {
			next = append(next, x)
		}
	}
	if len(next) == len(*p) {
		return false
	}
	e.extra.Store(&next)
	e.publish(UpdateRules, nil)
	return true
}

// NotifyRulesChanged tells live subscribers that rules or drafts changed.
func (e *Engine) NotifyRulesChanged() { e.publish(UpdateRules, nil) }
