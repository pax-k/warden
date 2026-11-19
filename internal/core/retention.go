package core

import (
	"context"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/store"
)

// retentionCutoffs turns store.retention's windows into cutoffs; a zero
// window stays a zero time (keep everything).
func retentionCutoffs(now time.Time, r config.StoreRetention) store.Retention {
	at := func(d time.Duration) time.Time {
		if d <= 0 {
			return time.Time{}
		}
		return now.Add(-d)
	}
	return store.Retention{Incidents: at(r.Incidents), Actions: at(r.Actions), Findings: at(r.Findings),
		Chat: at(r.Chat), Drafts: at(r.Drafts), Decisions: at(r.Decisions)}
}

// pruneHistory applies store.retention, then, when anything went (events
// included), gives the space back: a WAL checkpoint, and an incremental
// vacuum on stores created with it. Runs hourly after the event prune.
func (e *Engine) pruneHistory(ctx context.Context, now time.Time, eventsDeleted int64) {
	got, err := e.store.PruneHistory(ctx, retentionCutoffs(now, e.cfg.Store.Retention))
	total := eventsDeleted
	for table, n := range got {
		total += n
		e.Metrics.Add(`warden_store_pruned_total{table="`+table+`"}`, uint64(n))
	}
	if err != nil {
		e.Metrics.Inc("warden_store_prune_errors_total")
		e.log.Error("prune history", "err", err, "deleted", got)
	} else if total > 0 {
		e.log.Info("pruned history past store.retention", "deleted", got)
	}
	if total == 0 {
		return
	}
	if err := e.store.Checkpoint(ctx); err != nil {
		e.Metrics.Inc("warden_store_vacuum_errors_total")
		e.log.Warn("wal checkpoint after prune", "err", err)
	}
	if err := e.store.IncrementalVacuum(ctx); err != nil {
		e.Metrics.Inc("warden_store_vacuum_errors_total")
		e.log.Warn("incremental vacuum after prune", "err", err)
	}
}
