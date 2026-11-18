package core

import (
	"context"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// rebuildActiveLocked resets the "already handled" map to the targets that are
// actually blocked or awaiting approval. Caller holds e.mu.
func (e *Engine) rebuildActiveLocked(ctx context.Context) error {
	now := e.clock.Now()
	rs, err := e.store.ActiveReceipts(ctx, now)
	if err != nil {
		return err
	}
	pending, err := e.store.ActionsSince(ctx, model.ActionPending, now.Add(-pendingHold))
	if err != nil {
		return err
	}
	active := make(map[string]time.Time, len(rs)+len(pending))
	for _, r := range rs {
		active[activeKey(r.Kind, r.Target)] = r.Expires
	}
	for _, p := range pending {
		active[activeKey(p.Kind, p.Target)] = p.Created.Add(pendingHold)
	}
	e.active = active
	return nil
}
