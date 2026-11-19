package packs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Reload triggers.
const (
	TriggerStartup = "startup"
	TriggerFile    = "file change"
	TriggerSignal  = "SIGHUP"
	TriggerAPI     = "api"
	TriggerExpiry  = "expiry"
)

// BacktestWindow is how far back a new or changed pack is backtested.
var BacktestWindow = 7 * 24 * time.Hour

// Store is what the reloader keeps: pack modes and backtests in the state
// table, and a record of each reload.
type Store interface {
	store.State
	store.RuleReloads
}

// Reloader owns the engine's rule packs: it loads them at startup and reloads
// them when files change, on SIGHUP or on request.
//
// At startup each pack loads or fails on its own, so one bad file cannot
// stop the defender. A reload is all or nothing: the whole new set is built
// and validated first, and if anything fails the running set stays as it is.
// Detectors whose rule definition did not change are reused, so their window
// state survives; changed rules start fresh.
type Reloader struct {
	e    *core.Engine
	dirs []string
	st   Store // may be nil: no records, promotions or backtests
	log  *slog.Logger
	now  func() time.Time

	// Debounce is how long the watcher waits for a burst of file events to
	// settle before reloading.
	Debounce time.Duration

	mu      sync.Mutex
	cache   map[string]module.Detector
	current *Result
	last    *store.RuleReload

	btOnce  sync.Once
	btJobs  chan *Pack
	btWG    sync.WaitGroup
	btQueue map[string]bool // id@hash queued or running
}

// NewReloader builds a Reloader. st may be nil (no records, promotions or
// backtests).
func NewReloader(e *core.Engine, dirs []string, st Store, log *slog.Logger) *Reloader {
	if log == nil {
		log = slog.Default()
	}
	r := &Reloader{e: e, dirs: dirs, st: st, log: log, now: time.Now, Debounce: time.Second, btQueue: map[string]bool{}}
	e.RegisterHealth("rules", r.health)
	return r
}

// health: a failed reload (old set still active) or packs that failed to load
// at startup are warnings; detection keeps running either way.
func (r *Reloader) health() core.HealthItem {
	r.mu.Lock()
	defer r.mu.Unlock()
	it := core.HealthItem{Status: core.HealthOK}
	if r.last == nil {
		return it
	}
	failed := 0
	if r.current != nil {
		for _, in := range r.current.Info {
			if in.Error != "" {
				failed++
			}
		}
	}
	switch {
	case !r.last.OK:
		t := r.last.Time
		it.Status, it.Since = core.HealthWarn, &t
		it.Reason = "last reload failed (" + r.last.Trigger + "); the previous rules are still active: " + r.last.Error
	case failed > 0:
		it.Status = core.HealthWarn
		it.Reason = fmt.Sprintf("%d rule pack(s) failed to load", failed)
	}
	return it
}

// install applies operator mode changes and known backtests to a built set,
// puts it in the engine, and queues backtests for new or changed packs.
// Caller holds r.mu.
func (r *Reloader) install(ctx context.Context, res *Result) {
	r.applyOverrides(ctx, res)
	r.attachBacktests(ctx, res)
	r.e.SetPacks(res.Detectors, res.Modes, res.Info)
	res.InstallData()
	r.cache, r.current = res.Cache, res
	r.scheduleBacktests(res)
}

// Load installs the packs at startup (each pack on its own) and records it.
func (r *Reloader) Load(ctx context.Context) *Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	res := BuildReusing(r.dirs, r.e.NonPackRuleIDs(), r.now(), nil)
	r.install(ctx, res)
	r.record(ctx, TriggerStartup, true, errors.Join(res.Errors...), res.Info)
	return res
}

// Reload rebuilds the whole pack set and swaps it in only if every pack is
// valid. It returns the reload record; err is non-nil when the old set was kept.
func (r *Reloader) Reload(ctx context.Context, trigger string) (store.RuleReload, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	res := BuildReusing(r.dirs, r.e.NonPackRuleIDs(), r.now(), r.cache)
	if err := errors.Join(res.Errors...); err != nil {
		rec := r.record(ctx, trigger, false, err, res.Info)
		r.log.Error("rule packs not reloaded; keeping the current set", "trigger", trigger, "err", err)
		r.e.NotifyRulesChanged() // so the dashboard shows the failed reload
		return rec, fmt.Errorf("rule packs not reloaded (current set kept): %w", err)
	}
	r.install(ctx, res)
	rec := r.record(ctx, trigger, true, nil, res.Info)
	r.log.Info("rule packs reloaded", "trigger", trigger, "detectors", len(res.Detectors))
	return rec, nil
}

// Last is the most recent load or reload.
func (r *Reloader) Last() *store.RuleReload {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil {
		return nil
	}
	l := *r.last
	return &l
}

func (r *Reloader) record(ctx context.Context, trigger string, ok bool, err error, info []core.PackInfo) store.RuleReload {
	now := r.now()
	packs, _ := json.Marshal(info)
	rec := store.RuleReload{ID: model.NewID(now), Time: now, Trigger: trigger, OK: ok, Packs: packs}
	if err != nil {
		rec.Error = err.Error()
	}
	r.last = &rec
	if r.st != nil {
		if serr := r.st.SaveRuleReload(context.WithoutCancel(ctx), rec); serr != nil {
			r.log.Warn("could not record rule reload", "err", serr)
		}
	}
	return rec
}

// Watch reloads when *.yaml files in the rule dirs change (debounced), and
// hourly when a pack's expiry date has passed. It returns when ctx is done.
func (r *Reloader) Watch(ctx context.Context) error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer w.Close()
	watched := map[string]bool{}
	addDirs := func() {
		for _, d := range r.dirs {
			if watched[d] {
				continue
			}
			if st, err := os.Stat(d); err != nil || !st.IsDir() {
				continue // created later: retried on the hourly tick
			}
			if err := w.Add(d); err != nil {
				r.log.Warn("cannot watch rules dir", "dir", d, "err", err)
				continue
			}
			watched[d] = true
		}
	}
	addDirs()

	var pending <-chan time.Time
	hourly := time.NewTicker(time.Hour)
	defer hourly.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-w.Events:
			if !ok {
				return nil
			}
			if !strings.HasSuffix(ev.Name, ".yaml") || strings.HasPrefix(filepath.Base(ev.Name), ".") {
				continue // editors' temp files and other noise
			}
			if ev.Op&(fsnotify.Create|fsnotify.Write|fsnotify.Remove|fsnotify.Rename) != 0 {
				pending = time.After(r.Debounce)
			}
		case err, ok := <-w.Errors:
			if !ok {
				return nil
			}
			r.log.Warn("rules dir watcher", "err", err)
		case <-pending:
			pending = nil
			_, _ = r.Reload(ctx, TriggerFile)
		case <-hourly.C:
			addDirs()
			if r.anyExpired() {
				_, _ = r.Reload(ctx, TriggerExpiry)
			}
		}
	}
}

// anyExpired reports whether a loaded pack's expiry date has passed.
func (r *Reloader) anyExpired() bool {
	now := r.now()
	for _, p := range r.e.Packs() {
		if p.Expires == "" || p.Inactive != "" || p.Error != "" || p.Builtin {
			continue
		}
		if t, err := time.Parse("2006-01-02", p.Expires); err == nil && !now.Before(t.AddDate(0, 0, 1)) {
			return true
		}
	}
	return false
}

// Register adds POST /v1/rules/reload and GET /v1/rules/reloads to the
// control API.
func (r *Reloader) Register(st store.RuleReloads) func(*http.ServeMux) {
	return func(mux *http.ServeMux) {
		mux.HandleFunc("POST /v1/rules/reload", func(w http.ResponseWriter, req *http.Request) {
			rec, err := r.Reload(req.Context(), TriggerAPI)
			w.Header().Set("Content-Type", "application/json")
			if err != nil {
				w.WriteHeader(http.StatusUnprocessableEntity)
			}
			_ = json.NewEncoder(w).Encode(rec)
		})
		writeJSON := func(w http.ResponseWriter, code int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(v)
		}
		setMode := func(mode string) http.HandlerFunc {
			return func(w http.ResponseWriter, req *http.Request) {
				info, err := r.SetMode(req.Context(), req.PathValue("id"), mode)
				switch {
				case errors.Is(err, ErrNoPack):
					writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
				case err != nil:
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				default:
					writeJSON(w, http.StatusOK, info)
				}
			}
		}
		// Promote and demote are operator actions: the chat agent has no tool
		// for them (ADR 0005).
		mux.HandleFunc("POST /v1/packs/{id}/promote", setMode(ModeEnforce))
		mux.HandleFunc("POST /v1/packs/{id}/demote", setMode(ModeMonitor))
		mux.HandleFunc("GET /v1/packs/{id}/backtest", func(w http.ResponseWriter, req *http.Request) {
			if st == nil {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "no store"})
				return
			}
			bt, ok := r.loadBacktest(req.Context(), req.PathValue("id"))
			if !ok {
				// A YARA pack's backtest is the scan job's (I7b); the
				// engine keeps it.
				for _, in := range r.e.Packs() {
					if in.ID == req.PathValue("id") && in.Backtest != nil && in.Backtest.Kind == "yara" {
						writeJSON(w, http.StatusOK, storedBacktest{Summary: *in.Backtest})
						return
					}
				}
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "no backtest for this pack yet"})
				return
			}
			writeJSON(w, http.StatusOK, bt)
		})
		// Backtest a pack file that is not loaded (warden rules test --pack).
		mux.HandleFunc("POST /v1/packs/backtest", func(w http.ResponseWriter, req *http.Request) {
			b, err := io.ReadAll(io.LimitReader(req.Body, 1<<20))
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			p, err := Parse(b, "request", false)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			lookback := BacktestWindow
			if v := req.URL.Query().Get("since"); v != "" {
				d, err := parseLookback(v)
				if err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
				lookback = d
			}
			now := r.now()
			res, err := Backtest(req.Context(), r.e, p, now.Add(-lookback), now)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"pack": p.info(), "result": res})
		})
		mux.HandleFunc("GET /v1/rules/reloads", func(w http.ResponseWriter, req *http.Request) {
			n, _ := strconv.Atoi(req.URL.Query().Get("limit"))
			v, err := st.RuleReloads(req.Context(), n)
			w.Header().Set("Content-Type", "application/json")
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			if v == nil {
				v = []store.RuleReload{}
			}
			_ = json.NewEncoder(w).Encode(v)
		})
	}
}

// parseLookback accepts Go durations and day counts such as "7d".
func parseLookback(v string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(v, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days <= 0 || days > 90 {
			return 0, fmt.Errorf("since: use e.g. 7d or 36h (at most 90d)")
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 || d > 90*24*time.Hour {
		return 0, fmt.Errorf("since: use e.g. 7d or 36h (at most 90d)")
	}
	return d, nil
}
