package packs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// Recorder stores reload records (the store implements it).
type Recorder interface {
	SaveRuleReload(ctx context.Context, r store.RuleReload) error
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
	rec  Recorder
	log  *slog.Logger
	now  func() time.Time

	// Debounce is how long the watcher waits for a burst of file events to
	// settle before reloading.
	Debounce time.Duration

	mu    sync.Mutex
	cache map[string]module.Detector
	last  *store.RuleReload
}

// NewReloader builds a Reloader; rec may be nil.
func NewReloader(e *core.Engine, dirs []string, rec Recorder, log *slog.Logger) *Reloader {
	if log == nil {
		log = slog.Default()
	}
	return &Reloader{e: e, dirs: dirs, rec: rec, log: log, now: time.Now, Debounce: time.Second}
}

// Load installs the packs at startup (each pack on its own) and records it.
func (r *Reloader) Load(ctx context.Context) *Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	res := BuildReusing(r.dirs, r.e.NonPackRuleIDs(), r.now(), nil)
	r.e.SetPacks(res.Detectors, res.Modes, res.Info)
	r.cache = res.Cache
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
	r.e.SetPacks(res.Detectors, res.Modes, res.Info)
	r.cache = res.Cache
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
	if r.rec != nil {
		if serr := r.rec.SaveRuleReload(context.WithoutCancel(ctx), rec); serr != nil {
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
func (r *Reloader) Register(st *store.Store) func(*http.ServeMux) {
	return func(mux *http.ServeMux) {
		mux.HandleFunc("POST /v1/rules/reload", func(w http.ResponseWriter, req *http.Request) {
			rec, err := r.Reload(req.Context(), TriggerAPI)
			w.Header().Set("Content-Type", "application/json")
			if err != nil {
				w.WriteHeader(http.StatusUnprocessableEntity)
			}
			_ = json.NewEncoder(w).Encode(rec)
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
