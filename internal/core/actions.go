package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/internal/report"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

const (
	pendingHold = 24 * time.Hour   // don't re-ask about the same target while an approval is pending
	denyHold    = 10 * time.Minute // don't re-evaluate a denied target on every signal

	// digestMaxActions bounds how many actions a digest lists one by one; its
	// counts always cover every action in the period.
	digestMaxActions = 100
)

func normTarget(kind model.ActionKind, t string) string {
	if kind == model.ActBlockIP {
		if a, err := netip.ParseAddr(t); err == nil {
			return a.Unmap().String()
		}
	}
	return t
}

func activeKey(kind model.ActionKind, target string) string { return string(kind) + "|" + target }

// proposeLocked runs a proposal through policy and executes the decision.
// Caller holds e.mu. Returns false if the proposal was a duplicate.
func (e *Engine) proposeLocked(ctx context.Context, inc *model.Incident, p model.Proposal) (model.Action, bool) {
	now := e.clock.Now()
	p.Target = normTarget(p.Kind, p.Target)
	key := activeKey(p.Kind, p.Target)
	if until, ok := e.active[key]; ok && until.After(now) {
		return model.Action{}, false
	}
	// Dry-run decisions only escalate while still in dry-run, so switching to
	// enforce starts every attacker at the first ban step.
	offenses, err := e.store.Offenses(ctx, p.Kind, p.Target, e.pol.Mode == policy.ModeDryRun)
	if err != nil {
		e.log.Error("offenses lookup", "err", err)
	}
	recent, err := e.store.RecentAutoActions(ctx, now.Add(-e.pol.RateLimit.Per))
	if err != nil {
		e.log.Error("rate lookup", "err", err)
	}
	st := policy.State{Offenses: offenses, RecentActions: recent, Monitor: e.ruleInMonitor(p.By)}
	if p.Kind == model.ActBlockIP {
		if addr, err := netip.ParseAddr(p.Target); err == nil {
			st.Benign = e.pipe.Benign(addr)
			st.Edge = e.pipe.Edge(addr)
		}
	}
	if p.Labels != nil {
		for _, f := range e.pipe.CVEFacts(p.Labels.CVE) {
			st.KEV = st.KEV || f.KEV
		}
	}
	d := e.pol.Decide(p, st)
	if policy.EdgeDenied(d) {
		e.Metrics.Inc("warden_policy_edge_deny_total")
		e.log.Info("block of a CDN/WAF edge denied", "target", p.Target, "edge", st.Edge, "by", p.By)
	}
	if strings.Contains(d.Reason, policy.BenignReason) {
		e.Metrics.Inc("warden_policy_benign_ask_total")
		e.log.Info("block of a warninglisted address needs approval", "target", p.Target, "lists", st.Benign, "by", p.By)
	}
	a := model.Action{
		ID: model.NewID(now), Kind: p.Kind, Target: d.Proposal.Target, TTL: d.TTL,
		Reason: p.Reason, By: p.By, Created: now,
	}
	if inc != nil {
		a.IncidentID = inc.ID
	}
	var rec *model.Receipt
	switch d.Verdict {
	case model.VerdictAuto:
		r, err := e.enf.Apply(ctx, a)
		if err != nil {
			var suffix string
			a.Status, suffix = e.handleApplyError(a, d.Reason, err, now)
			d.Reason += suffix
			e.log.Error("apply failed", "target", a.Target, "status", a.Status, "err", err)
		} else {
			a.Status, rec = model.ActionApplied, &r
			e.active[key] = r.Expires
		}
	case model.VerdictAsk:
		a.Status = model.ActionPending
		e.active[key] = now.Add(pendingHold)
	case model.VerdictDryRun:
		a.Status = model.ActionDryRun
		rec = &model.Receipt{ActionID: a.ID, Kind: a.Kind, Target: a.Target, Applied: now, Expires: now.Add(a.TTL)}
		e.active[key] = rec.Expires
	default:
		a.Status = model.ActionDenied
		e.active[key] = now.Add(denyHold)
	}
	if err := e.store.SaveAction(ctx, a, d.Reason, rec); err != nil {
		e.log.Error("save action", "err", err)
	}
	e.Metrics.Inc(fmt.Sprintf(`warden_actions_total{kind=%q,status=%q}`, a.Kind, a.Status))
	e.publish(UpdateAction, a)
	e.log.Info("decision", "verdict", d.Verdict, "kind", a.Kind, "target", a.Target, "ttl", a.TTL, "by", a.By, "reason", d.Reason)
	if a.Status == model.ActionPending {
		var incCopy *model.Incident
		if inc != nil {
			c := cloneIncident(inc)
			incCopy = &c
		}
		e.rep.Send(report.Approval(e.cfg.Host, a, incCopy))
	}
	return a, true
}

// ErrNotPending is returned when approving/rejecting a non-pending action.
var ErrNotPending = errors.New("action is not pending")

// Approve applies a pending action (subject to dry-run mode and enforcer checks).
func (e *Engine) Approve(ctx context.Context, id string) (model.Action, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	a, _, err := e.store.GetAction(ctx, id)
	if err != nil {
		return a, err
	}
	if a.Status != model.ActionPending {
		return a, ErrNotPending
	}
	now := e.clock.Now()
	// The action was judged when it was proposed. Judge its target again
	// against the policy in force now: never_touch may have grown since.
	if why := e.refusedNow(a); why != "" {
		a.Status = model.ActionFailed
		if err := e.store.SaveAction(ctx, a, "approval refused: "+why, nil); err != nil {
			return a, err
		}
		e.publish(UpdateAction, a)
		return a, fmt.Errorf("%w: %s", ErrRefusedNow, why)
	}
	key := activeKey(a.Kind, a.Target)
	reason := "approved by operator"
	var rec *model.Receipt
	if e.pol.Mode == policy.ModeDryRun {
		a.Status = model.ActionDryRun
		reason += "; mode=dryrun"
		rec = &model.Receipt{ActionID: a.ID, Kind: a.Kind, Target: a.Target, Applied: now, Expires: now.Add(a.TTL)}
		e.active[key] = rec.Expires
	} else {
		r, err := e.enf.Apply(ctx, a)
		if err != nil {
			return a, err
		}
		a.Status, rec = model.ActionApplied, &r
		e.active[key] = r.Expires
	}
	if err := e.store.SaveAction(ctx, a, reason, rec); err != nil {
		return a, err
	}
	e.publish(UpdateAction, a)
	return a, nil
}

// refusedNow re-checks a pending block_ip against the current policy (the
// caller holds e.mu). It returns why it is refused, or "".
func (e *Engine) refusedNow(a model.Action) string {
	if a.Kind != model.ActBlockIP {
		return ""
	}
	addr, err := netip.ParseAddr(a.Target)
	if err != nil {
		return "invalid IP target"
	}
	if err := policy.CheckBanAddr(addr); err != nil {
		return err.Error()
	}
	if policy.Protected(addr, e.pol.Prefixes()) {
		return "target is in never_touch"
	}
	return ""
}

// Reject discards a pending action.
func (e *Engine) Reject(ctx context.Context, id string) (model.Action, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	a, _, err := e.store.GetAction(ctx, id)
	if err != nil {
		return a, err
	}
	if a.Status != model.ActionPending {
		return a, ErrNotPending
	}
	a.Status = model.ActionRejected
	// keep the hold so the same proposal is not re-asked immediately
	if err := e.store.SaveAction(ctx, a, "rejected by operator", nil); err != nil {
		return a, err
	}
	e.publish(UpdateAction, a)
	e.rep.Send(report.Feedback(e.cfg.Host, model.ReportRejected, []model.Action{a}, e.clock.Now()))
	return a, nil
}

// Unban reverts all active blocks of target.
func (e *Engine) Unban(ctx context.Context, target string) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	target = normTarget(model.ActBlockIP, target)
	rows, err := e.store.ActionsFor(ctx, model.ActBlockIP, target, model.ActionApplied)
	if err != nil {
		return 0, err
	}
	n := 0
	var reverted []model.Action
	for _, r := range rows {
		if r.Receipt == nil {
			continue
		}
		if err := e.enf.Revert(ctx, *r.Receipt); err != nil {
			return n, err
		}
		r.Action.Status = model.ActionReverted
		if err := e.store.SaveAction(ctx, r.Action, "reverted by operator", nil); err != nil {
			return n, err
		}
		e.publish(UpdateAction, r.Action)
		reverted = append(reverted, r.Action)
		n++
	}
	if len(reverted) > 0 {
		e.rep.Send(report.Feedback(e.cfg.Host, model.ReportUnbanned, reverted, e.clock.Now()))
	}
	delete(e.active, activeKey(model.ActBlockIP, target))
	if n == 0 {
		return 0, store.ErrNotFound
	}
	return n, nil
}

// reconcile pushes the DB's active bans to the enforcer and rebuilds the
// in-memory dedupe map.
func (e *Engine) reconcile(ctx context.Context) error {
	now := e.clock.Now()
	rs, err := e.store.ActiveReceipts(ctx, now)
	if err != nil {
		return err
	}
	// Only pending actions younger than pendingHold still hold their target.
	pending, err := e.store.ActionsSince(ctx, model.ActionPending, now.Add(-pendingHold))
	if err != nil {
		return err
	}
	e.mu.Lock()
	for _, r := range rs {
		e.active[activeKey(r.Kind, r.Target)] = r.Expires
	}
	for _, p := range pending {
		e.active[activeKey(p.Kind, p.Target)] = p.Created.Add(pendingHold)
	}
	e.mu.Unlock()
	return e.enf.Reconcile(ctx, e.fillFeedReceipts(ctx, rs))
}

// housekeeping runs periodic maintenance.
func (e *Engine) housekeeping(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	lastPrune, lastReconcile, lastFeeds := time.Time{}, time.Now(), time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := e.clock.Now()
		if n, err := e.store.ExpireActions(ctx, now); err != nil {
			e.log.Error("expire actions", "err", err)
		} else if n > 0 {
			e.log.Info("bans expired", "count", n)
			e.publish(UpdateBansChanged, nil)
		}
		e.mu.Lock()
		for k, until := range e.active {
			if !until.After(now) {
				delete(e.active, k)
			}
		}
		closed := e.corr.Expire(now)
		for _, inc := range closed {
			inc.State = model.IncidentClosed
			if err := e.store.SaveIncident(ctx, inc); err != nil {
				e.log.Error("close incident", "err", err)
			}
			e.publish(UpdateIncident, cloneIncident(inc))
		}
		e.mu.Unlock()
		e.evalWatches(ctx, now)
		if now.Sub(lastPrune) > time.Hour {
			if n, err := e.store.Prune(ctx, now.Add(-e.cfg.Pipeline.Retention)); err == nil && n > 0 {
				e.log.Info("pruned events", "count", n)
			}
			e.pruneFeedSets(ctx, now)
			e.pruneOutbox(ctx, now)
			lastPrune = now
		}
		if time.Since(lastFeeds) > 5*time.Minute {
			e.syncFeeds(ctx)
			lastFeeds = time.Now()
		}
		// Periodically re-push state in case the enforcer restarted or rules were flushed.
		if time.Since(lastReconcile) > 15*time.Minute {
			if err := e.reconcile(ctx); err != nil {
				e.log.Error("reconcile", "err", err)
			}
			lastReconcile = time.Now()
		}
	}
}

func (e *Engine) digestLoop(ctx context.Context) {
	tick := time.NewTicker(e.cfg.Reporting.DigestEvery)
	defer tick.Stop()
	since := e.clock.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := e.clock.Now()
		rep, err := e.buildDigest(ctx, since, now)
		if err != nil {
			e.log.Error("digest", "err", err)
			continue
		}
		if rep != nil {
			e.rep.Send(*rep)
		}
		since = now
	}
}

// buildDigest summarizes incidents and actions in [since, now]. It returns nil
// when nothing happened.
func (e *Engine) buildDigest(ctx context.Context, since, now time.Time) (*model.Report, error) {
	bySev, err := e.store.IncidentSeverities(ctx, since)
	if err != nil {
		return nil, err
	}
	rows, total, err := e.store.ActionsBetween(ctx, since, now, digestMaxActions)
	if err != nil {
		return nil, err
	}
	if len(bySev) == 0 && total == 0 {
		return nil, nil
	}
	acts := make([]model.Action, len(rows))
	for i, r := range rows {
		acts[i] = r.Action
	}
	rep := report.Digest(e.cfg.Host, now, since, report.DigestInput{IncidentsBySeverity: bySev, ActionTotal: total, Actions: acts})
	return &rep, nil
}

// ErrDuplicate is returned by Propose when the target is already blocked,
// pending approval, or was decided moments ago.
var ErrDuplicate = errors.New("target already handled")

// ErrOffIncident is returned by Propose when a proposal cites an incident
// but targets an address that is not one of its sources.
var ErrOffIncident = errors.New("target is not a source of the incident")

// ErrRefusedNow is returned by Approve when the current policy refuses a
// pending action (for example, its target was added to never_touch since it
// was proposed). The action is marked failed.
var ErrRefusedNow = errors.New("refused by the current policy")

// Propose submits a proposal from outside the detection pipeline (the chat
// agent). It takes exactly the same path as rule and analyst proposals:
// policy decides, and anything attributed to a language model waits for the
// operator. incidentID is optional.
func (e *Engine) Propose(ctx context.Context, p model.Proposal, incidentID string) (store.ActionRow, error) {
	var inc *model.Incident
	if incidentID != "" {
		got, err := e.store.GetIncident(ctx, incidentID)
		if err != nil {
			return store.ActionRow{}, fmt.Errorf("incident %q: %w", incidentID, err)
		}
		inc = got
		// A model may be steered by text in the incident's own logs; when it
		// cites an incident, the ban must be on that incident's source.
		if p.Kind == model.ActBlockIP && !proposalOnIncident(p, inc) {
			return store.ActionRow{}, fmt.Errorf("%w: %s is not a source of incident %s", ErrOffIncident, p.Target, incidentID)
		}
	}
	e.mu.Lock()
	a, ok := e.proposeLocked(ctx, inc, p)
	e.mu.Unlock()
	if !ok {
		return store.ActionRow{}, ErrDuplicate
	}
	return e.store.GetActionRow(ctx, a.ID)
}
