package core

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// restorePage and restorePages bound the start-up reload: at most
// restorePage live incidents per state are restored, and stale ones are
// closed a page at a time. Past restorePage live ones, a page holds no stale
// incident, so the rest stay open until a later start; signals for them
// open new incidents, as before T4.
const (
	restorePage  = 1000
	restorePages = 100
)

// restoreIncidents reloads the incidents that were open when the daemon
// stopped (T4). Those updated within the correlation window go back into the
// correlator, so signals after a restart join them (same id, signals and
// severity) instead of opening new ones. Older ones are closed, as Expire
// would have done had the daemon kept running, and so are older duplicates
// for one key (left by restarts before T4): only the newest continues. A
// failure is logged, counted and shown as the "incidents" health item;
// detection goes on, and signals for those keys open new incidents, as
// before T4. The store work runs without e.mu, since the control API is
// already serving.
func (e *Engine) restoreIncidents(ctx context.Context) {
	now := e.clock.Now()
	live := map[string]*model.Incident{} // by id: pages can repeat live ones
	closed := 0
	var failed error
	closeInc := func(inc *model.Incident) error {
		inc.State = model.IncidentClosed
		if err := e.store.SaveIncident(ctx, inc); err != nil {
			return err
		}
		closed++
		return nil
	}
	for _, st := range []model.IncidentState{model.IncidentOpen, model.IncidentActioned} {
		for range restorePages {
			incs, err := e.store.FindIncidents(ctx, store.IncidentFilter{State: st, Limit: restorePage})
			if err != nil {
				failed = err
				break
			}
			stale := 0
			for i := range incs {
				inc := &incs[i]
				if now.Sub(inc.Updated) <= e.cfg.Correlation.Window {
					live[inc.ID] = inc
					continue
				}
				if failed = closeInc(inc); failed != nil {
					break
				}
				stale++
			}
			// Live incidents stay open, so a full page with nothing to close
			// would only return them again.
			if failed != nil || stale == 0 || len(incs) < restorePage {
				break
			}
		}
		if failed != nil {
			break
		}
	}
	// One incident per key: the newest continues, older ones are closed.
	keep := map[string]*model.Incident{}
	for _, inc := range live {
		if cur, ok := keep[inc.Key]; ok {
			older := inc
			if inc.Updated.After(cur.Updated) || (inc.Updated.Equal(cur.Updated) && inc.ID > cur.ID) {
				keep[inc.Key], older = inc, cur
			}
			if failed == nil {
				failed = closeInc(older)
			}
			continue
		}
		keep[inc.Key] = inc
	}
	// Oldest first, as they opened, so entity holds that tie (requests for
	// a flagged file, pids) are rebuilt in the order they first came.
	order := slices.SortedFunc(maps.Values(keep), func(a, b *model.Incident) int {
		if c := a.Opened.Compare(b.Opened); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	e.mu.Lock()
	for _, inc := range order {
		e.corr.Restore(inc)
	}
	e.mu.Unlock()
	if failed != nil {
		e.Metrics.Inc("warden_incident_restore_errors_total")
		e.log.Error("restoring open incidents failed; signals for them open new incidents", "err", failed)
		at, reason := now, "open incidents were not restored at start ("+failed.Error()+"); signals for them open new incidents"
		e.RegisterHealth("incidents", func() HealthItem {
			return HealthItem{Status: HealthWarn, Since: &at, Reason: reason}
		})
	}
	if len(keep) > 0 || closed > 0 {
		e.log.Info("open incidents restored", "restored", len(keep), "closed", closed, "window", e.cfg.Correlation.Window.String())
	}
}
