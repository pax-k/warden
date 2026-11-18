package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pax-k/warden/internal/enforcer"
	"github.com/pax-k/warden/pkg/model"
)

// trackedEnforcer records whether the enforcer answers, for health and the
// retry queue. A refusal is an answer; only ErrUnreachable marks it down.
type trackedEnforcer struct {
	inner     enforcer.Enforcer
	downSince atomic.Pointer[time.Time]
	lastErr   atomic.Pointer[string]
	epoch     atomic.Pointer[string]
}

func (t *trackedEnforcer) note(err error) {
	if err != nil && errors.Is(err, enforcer.ErrUnreachable) {
		now := time.Now()
		t.downSince.CompareAndSwap(nil, &now)
		msg := err.Error()
		t.lastErr.Store(&msg)
		return
	}
	t.downSince.Store(nil)
}

func (t *trackedEnforcer) Apply(ctx context.Context, a model.Action) (model.Receipt, error) {
	r, err := t.inner.Apply(ctx, a)
	t.note(err)
	return r, err
}

func (t *trackedEnforcer) Revert(ctx context.Context, r model.Receipt) error {
	err := t.inner.Revert(ctx, r)
	t.note(err)
	return err
}

func (t *trackedEnforcer) Reconcile(ctx context.Context, active []model.Receipt) error {
	err := t.inner.Reconcile(ctx, active)
	t.note(err)
	return err
}

// ping checks reachability when the enforcer supports it (the socket client).
// It reports true when the enforcer's epoch changed since the last ping: the
// enforcer restarted, flushed its feed sets, and needs a reconcile.
func (t *trackedEnforcer) ping(ctx context.Context) (restarted bool) {
	if p, ok := t.inner.(interface {
		Epoch(context.Context) (string, error)
	}); ok {
		epoch, err := p.Epoch(ctx)
		t.note(err)
		if err != nil || epoch == "" {
			return false
		}
		prev := t.epoch.Swap(&epoch)
		return prev != nil && *prev != epoch
	}
	if p, ok := t.inner.(interface{ Ping(context.Context) error }); ok {
		t.note(p.Ping(ctx))
	}
	return false
}

// queuedAction is an automatic action waiting for the enforcer to come back.
type queuedAction struct {
	a        model.Action
	reason   string
	deadline time.Time
	next     time.Time
	tries    int
}

// retryQueue holds automatic actions while the enforcer is unreachable.
type retryQueue struct {
	mu    sync.Mutex
	items []*queuedAction
	max   int
}

func (q *retryQueue) add(it *queuedAction) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) >= q.max {
		return false
	}
	q.items = append(q.items, it)
	return true
}

func (q *retryQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// due removes and returns the items whose next attempt is due.
func (q *retryQueue) due(now time.Time) []*queuedAction {
	q.mu.Lock()
	defer q.mu.Unlock()
	var due, keep []*queuedAction
	for _, it := range q.items {
		if !it.next.After(now) {
			due = append(due, it)
		} else {
			keep = append(keep, it)
		}
	}
	q.items = keep
	return due
}

// handleApplyError decides what an automatic action whose Apply failed
// becomes. Caller holds e.mu. It returns the new status and a reason suffix.
func (e *Engine) handleApplyError(a model.Action, reason string, err error, now time.Time) (model.ActionStatus, string) {
	key := activeKey(a.Kind, a.Target)
	if !errors.Is(err, enforcer.ErrUnreachable) {
		e.active[key] = now.Add(denyHold)
		return model.ActionFailed, "; apply failed: " + err.Error()
	}
	e.Metrics.Inc("warden_enforcer_unreachable_total")
	if e.cfg.Enforcer.OnUnreachable == "queue" {
		deadline := now.Add(e.cfg.Enforcer.QueueTimeout)
		if e.queue.add(&queuedAction{a: a, reason: reason, deadline: deadline, next: now.Add(2 * time.Second)}) {
			e.active[key] = deadline
			e.alertOnce("enforcer-down", model.SevHigh, "enforcer unreachable: automatic actions are queued",
				fmt.Sprintf("The enforcer did not answer (%v). Automatic actions are queued and retried for up to %s; check `systemctl status warden-enforcer`.", err, e.cfg.Enforcer.QueueTimeout))
			return model.ActionQueued, "; enforcer unreachable, queued for retry"
		}
		e.Metrics.Inc("warden_enforcer_queue_dropped_total")
	}
	e.active[key] = now.Add(denyHold)
	e.alertOnce("enforcer-down", model.SevHigh, "enforcer unreachable: automatic actions failed",
		fmt.Sprintf("The enforcer did not answer (%v), so an automatic %s on %s was not applied. Check `systemctl status warden-enforcer`.", err, a.Kind, a.Target))
	return model.ActionFailed, "; enforcer unreachable: " + err.Error()
}

// retryQueued tries queued actions that are due. It is called periodically.
func (e *Engine) retryQueued(ctx context.Context) {
	now := e.clock.Now()
	for _, it := range e.queue.due(now) {
		r, err := e.enf.Apply(ctx, it.a)
		e.mu.Lock()
		a := it.a
		key := activeKey(a.Kind, a.Target)
		switch {
		case err == nil:
			a.Status = model.ActionApplied
			e.active[key] = r.Expires
			e.Metrics.Inc("warden_enforcer_retries_total")
			_ = e.store.SaveAction(ctx, a, it.reason+"; applied after the enforcer came back", &r)
			e.log.Info("queued action applied", "target", a.Target, "tries", it.tries+1)
		case errors.Is(err, enforcer.ErrUnreachable) && now.Before(it.deadline):
			it.tries++
			it.next = now.Add(min(time.Duration(1<<min(it.tries, 6))*time.Second, time.Minute))
			if !e.queue.add(it) {
				a.Status = model.ActionFailed
				_ = e.store.SaveAction(ctx, a, it.reason+"; retry queue full", nil)
			}
			e.mu.Unlock()
			continue
		case errors.Is(err, enforcer.ErrUnreachable):
			a.Status = model.ActionFailed
			e.active[key] = now.Add(denyHold)
			e.Metrics.Inc("warden_enforcer_queue_expired_total")
			_ = e.store.SaveAction(ctx, a, it.reason+"; enforcer unreachable for "+e.cfg.Enforcer.QueueTimeout.String()+", gave up", nil)
			e.alertOnce("enforcer-gave-up", model.SevHigh, "enforcer unreachable: queued actions expired",
				fmt.Sprintf("The enforcer stayed unreachable for %s; queued automatic actions were dropped (e.g. %s %s).", e.cfg.Enforcer.QueueTimeout, a.Kind, a.Target))
		default:
			a.Status = model.ActionFailed
			e.active[key] = now.Add(denyHold)
			_ = e.store.SaveAction(ctx, a, it.reason+"; apply failed: "+err.Error(), nil)
		}
		e.mu.Unlock()
		e.publish(UpdateAction, a)
	}
}

// failureLoop retries queued actions, pings the enforcer, watches for event
// drops and publishes health changes.
func (e *Engine) failureLoop(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	var lastHealth string
	n := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		n++
		e.retryQueued(ctx)
		if n%15 == 0 { // every 30s
			if e.enfTrack.ping(ctx) {
				e.log.Warn("enforcer restarted; reconciling bans and feed sets")
				e.Metrics.Inc("warden_enforcer_restarts_total")
				if err := e.reconcile(ctx); err != nil {
					e.log.Error("reconcile after enforcer restart", "err", err)
				}
			}
			e.checkDrops(e.clock.Now())
		}
		h := e.Health()
		sig := h.signature()
		if sig != lastHealth {
			lastHealth = sig
			e.publish(UpdateHealth, h)
		}
	}
}

// dropTotal is everything dropped so far: store writes and source records.
func (e *Engine) dropTotal() uint64 {
	total := e.store.Dropped()
	for k, v := range e.Metrics.Snapshot() {
		if strings.HasPrefix(k, "warden_records_dropped_total") {
			total += v
		}
	}
	return total
}

// checkDrops raises an alert when drops within the window reach the
// configured threshold.
func (e *Engine) checkDrops(now time.Time) {
	total := e.dropTotal()
	e.dropMu.Lock()
	defer e.dropMu.Unlock()
	e.dropSamples = append(e.dropSamples, dropSample{now, total})
	cut := now.Add(-e.cfg.Store.DropWindow)
	for len(e.dropSamples) > 1 && e.dropSamples[1].t.Before(cut) {
		e.dropSamples = e.dropSamples[1:]
	}
	recent := total - e.dropSamples[0].total
	e.dropRecent = recent
	if e.cfg.Store.DropAlert > 0 && recent >= uint64(e.cfg.Store.DropAlert) {
		e.Metrics.Inc("warden_drop_alerts_total")
		e.alertOnce("drops", model.SevHigh, "events are being dropped",
			fmt.Sprintf("%d events were dropped in the last %s (store or source queues full). Detection may be missing attacks; check disk and CPU.", recent, e.cfg.Store.DropWindow))
	}
}

type dropSample struct {
	t     time.Time
	total uint64
}

// alertOnce sends an alert report at most once per 15 minutes per key.
func (e *Engine) alertOnce(key string, sev model.Severity, title, body string) {
	e.alertMu.Lock()
	last := e.alerted[key]
	now := time.Now()
	if now.Sub(last) < 15*time.Minute {
		e.alertMu.Unlock()
		return
	}
	e.alerted[key] = now
	e.alertMu.Unlock()
	e.rep.Send(model.Report{Kind: model.ReportIncident, Time: now, Host: e.cfg.Host, Severity: sev,
		Title: fmt.Sprintf("[%s] %s", e.cfg.Host, title), Body: body})
}
