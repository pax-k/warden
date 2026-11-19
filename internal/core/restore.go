package core

import (
	"context"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// restorePage and restorePages bound the start-up reload: at most
// restorePage live incidents per state are restored, and stale ones are
// closed a page at a time.
const (
	restorePage  = 1000
	restorePages = 100
)

// restoreIncidents reloads the incidents that were open when the daemon
// stopped (T4). Those updated within the correlation window go back into the
// correlator, so signals after a restart join them (same id, signals and
// severity) instead of opening new ones. Older ones are closed, as Expire
// would have done had the daemon kept running. A failure is logged, counted
// and shown as the "incidents" health item; detection goes on, and signals
// for those keys open new incidents, as before T4.
func (e *Engine) restoreIncidents(ctx context.Context) {
	now := e.clock.Now()
	restored, closed := 0, 0
	var failed error
	e.mu.Lock()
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
				if now.Sub(inc.Updated) > e.cfg.Correlation.Window {
					inc.State = model.IncidentClosed
					if err := e.store.SaveIncident(ctx, inc); err != nil {
						failed = err
						break
					}
					stale++
					continue
				}
				if e.corr.Get(inc.Key) == nil {
					restored++
				}
				e.corr.Restore(inc)
			}
			closed += stale
			// Restored incidents stay open, so a full page with nothing to
			// close would only return them again.
			if failed != nil || stale == 0 || len(incs) < restorePage {
				break
			}
		}
		if failed != nil {
			break
		}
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
	if restored > 0 || closed > 0 {
		e.log.Info("open incidents restored", "restored", restored, "closed", closed, "window", e.cfg.Correlation.Window.String())
	}
}
