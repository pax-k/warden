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

// applyHold reserves a target while its automatic action is being applied
// outside the lock, so a second proposal for it is a duplicate meanwhile.
const applyHold = 2 * time.Minute

// autoApply is an automatic action decided under e.mu and applied after it
// is released: an enforcer call (up to its timeout) must not stall event
// processing, approvals, status and /metrics.
type autoApply struct {
	a      model.Action
	reason string
	key    string
	inc    *model.Incident
}

// proposeLocked runs a proposal through policy and records the decision.
// Caller holds e.mu. Returns false if the proposal was a duplicate. An
// automatic decision is returned as an autoApply for the caller to pass to
// applyAuto once e.mu is released; the returned action then has no status yet.
func (e *Engine) proposeLocked(ctx context.Context, inc *model.Incident, p model.Proposal) (model.Action, *autoApply, bool) {
	now := e.clock.Now()
	p.Target = normTarget(p.Kind, p.Target)
	key := activeKey(p.Kind, p.Target)
	if until, ok := e.active[key]; ok && until.After(now) {
		return model.Action{}, nil, false
	}
	// Dry-run decisions only escalate while still in dry-run, so switching to
	// enforce starts every attacker at the first ban step.
	offenses, err := e.store.Offenses(ctx, p.Kind, p.Target, e.pol.Mode == policy.ModeDryRun)
	if err != nil {
		e.log.Error("offenses lookup", "err", err)
	}
	st := policy.State{Offenses: offenses, RecentActions: e.recentAutoLocked(now), Monitor: e.ruleInMonitor(p.By)}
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
	// A ban shared through the hub (W2) never holds the target: if the
	// address attacks this host too, its own rules still decide at once.
	// The hub client dedups its proposals against the store instead.
	hold := func(until time.Time) {
		if !strings.HasPrefix(p.By, "hub:") {
			e.active[key] = until
		}
	}
	switch d.Verdict {
	case model.VerdictAuto:
		// Reserve the target and count it against the rate limit now, so
		// proposals decided while this one is applied see it.
		e.active[key] = now.Add(applyHold)
		e.noteAutoLocked(now)
		return a, &autoApply{a: a, reason: d.Reason, key: key, inc: inc}, true
	case model.VerdictAsk:
		a.Status = model.ActionPending
		hold(now.Add(pendingHold))
	case model.VerdictDryRun:
		a.Status = model.ActionDryRun
		rec = &model.Receipt{ActionID: a.ID, Kind: a.Kind, Target: a.Target, Applied: now, Expires: now.Add(a.TTL)}
		hold(rec.Expires)
	default:
		a.Status = model.ActionDenied
		hold(now.Add(denyHold))
	}
	e.recordDecision(ctx, a, string(d.Verdict), d.Reason, rec)
	if a.Status == model.ActionPending {
		var incCopy *model.Incident
		if inc != nil {
			c := cloneIncident(inc)
			incCopy = &c
		}
		e.rep.Send(report.Approval(e.cfg.Host, a, incCopy))
	}
	return a, nil, true
}

// recordDecision stores, counts, publishes and logs a decided action.
func (e *Engine) recordDecision(ctx context.Context, a model.Action, verdict, reason string, rec *model.Receipt) {
	if err := e.store.SaveAction(ctx, a, reason, rec); err != nil {
		e.log.Error("save action", "err", err)
	}
	e.Metrics.Inc(fmt.Sprintf(`warden_actions_total{kind=%q,status=%q}`, a.Kind, a.Status))
	e.publish(UpdateAction, a)
	e.log.Info("decision", "verdict", verdict, "kind", a.Kind, "target", a.Target, "ttl", a.TTL, "by", a.By, "reason", reason)
}

// applyAuto applies an automatic action decided by proposeLocked. The caller
// must not hold e.mu: the enforcer call happens without it, and only the
// bookkeeping afterwards takes the lock.
func (e *Engine) applyAuto(ctx context.Context, p *autoApply) model.Action {
	a, reason := p.a, p.reason
	r, err := e.enf.Apply(ctx, a)
	now := e.clock.Now()
	var rec *model.Receipt
	e.mu.Lock()
	if err != nil {
		var suffix string
		a.Status, suffix = e.handleApplyError(a, reason, err, now)
		reason += suffix
		e.log.Error("apply failed", "target", a.Target, "status", a.Status, "err", err)
	} else {
		a.Status, rec = model.ActionApplied, &r
		e.active[p.key] = r.Expires
	}
	e.mu.Unlock()
	e.recordDecision(ctx, a, string(model.VerdictAuto), reason, rec)
	return a
}

// applyAll applies every pending automatic action (e.mu not held) and
// returns the decided actions in order.
func (e *Engine) applyAll(ctx context.Context, acts []model.Action, autos []*autoApply) []model.Action {
	if len(autos) == 0 {
		return acts
	}
	byID := map[string]model.Action{}
	for _, p := range autos {
		a := e.applyAuto(ctx, p)
		byID[a.ID] = a
	}
	for i, a := range acts {
		if done, ok := byID[a.ID]; ok {
			acts[i] = done
		}
	}
	return acts
}

// The rate limit counts automatic actions in memory: the store query behind
// it scanned all action history on every proposal, under e.mu.

// noteAutoLocked records an automatic action at now. Caller holds e.mu.
func (e *Engine) noteAutoLocked(now time.Time) {
	e.autoTimes = append(e.autoTimes, now)
}

// recentAutoLocked counts automatic actions within the rate-limit period and
// drops older ones. Caller holds e.mu.
func (e *Engine) recentAutoLocked(now time.Time) int {
	cut := now.Add(-e.pol.RateLimit.Per)
	i := 0
	for i < len(e.autoTimes) && e.autoTimes[i].Before(cut) {
		i++
	}
	e.autoTimes = e.autoTimes[i:]
	return len(e.autoTimes)
}

// seedAutoTimes loads the rate-limit window from the store at startup, so a
// restart does not reset the limit.
func (e *Engine) seedAutoTimes(ctx context.Context) {
	now := e.clock.Now()
	n, err := e.store.RecentAutoActions(ctx, now.Add(-e.pol.RateLimit.Per))
	if err != nil {
		e.log.Error("rate lookup", "err", err)
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for range n {
		e.autoTimes = append(e.autoTimes, now) // conservative: they expire one period from now
	}
}

// ErrNotPending is returned when approving/rejecting a non-pending action.
var ErrNotPending = errors.New("action is not pending")

// Approve applies a pending action (subject to dry-run mode and enforcer checks).
func (e *Engine) Approve(ctx context.Context, id string) (model.Action, error) {
	// opMu, not mu, is held across the enforcer call: approving must not
	// stall event processing while the enforcer answers.
	e.opMu.Lock()
	defer e.opMu.Unlock()
	a, _, err := e.store.GetAction(ctx, id)
	if err != nil {
		return a, err
	}
	if a.Status != model.ActionPending {
		return a, ErrNotPending
	}
	now := e.clock.Now()
	e.mu.Lock()
	// The action was judged when it was proposed. Judge its target again
	// against the policy in force now: never_touch may have grown since.
	why := e.refusedNow(a)
	dryrun := e.pol.Mode == policy.ModeDryRun
	e.mu.Unlock()
	if why != "" {
		a.Status = model.ActionFailed
		if err := e.store.SaveAction(ctx, a, "approval refused: "+why, nil); err != nil {
			return a, err
		}
		e.publish(UpdateAction, a)
		return a, fmt.Errorf("%w: %s", ErrRefusedNow, why)
	}
	key := activeKey(a.Kind, a.Target)
	reason := "approved by " + Actor(ctx)
	a.ApprovedBy, a.ApprovedAt = Actor(ctx), &now
	var rec *model.Receipt
	if dryrun {
		a.Status = model.ActionDryRun
		reason += "; mode=dryrun"
		rec = &model.Receipt{ActionID: a.ID, Kind: a.Kind, Target: a.Target, Applied: now, Expires: now.Add(a.TTL)}
	} else {
		r, err := e.enf.Apply(ctx, a)
		if err != nil {
			return a, err
		}
		a.Status, rec = model.ActionApplied, &r
	}
	e.mu.Lock()
	e.active[key] = rec.Expires
	if a.Status == model.ActionApplied {
		e.noteAutoLocked(now) // approved bans count toward the rate limit, as before
	}
	e.mu.Unlock()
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
	e.opMu.Lock() // not while an Approve of the same action is applying
	defer e.opMu.Unlock()
	a, _, err := e.store.GetAction(ctx, id)
	if err != nil {
		return a, err
	}
	if a.Status != model.ActionPending {
		return a, ErrNotPending
	}
	a.Status = model.ActionRejected
	// keep the hold so the same proposal is not re-asked immediately
	if err := e.store.SaveAction(ctx, a, "rejected by "+Actor(ctx), nil); err != nil {
		return a, err
	}
	e.publish(UpdateAction, a)
	e.rep.Send(report.Feedback(e.cfg.Host, model.ReportRejected, []model.Action{a}, e.clock.Now()))
	if e.feedbackHook != nil {
		e.feedbackHook(model.ReportRejected, []model.Action{a})
	}
	return a, nil
}

// Withdraw discards a pending action because its source took it back (a
// hub ban unbanned or run out at its origin, W2). It is not an operator's
// rejection, so no rejection feedback is sent and nothing is reviewed as a
// false positive.
func (e *Engine) Withdraw(ctx context.Context, id, why string) (model.Action, error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	a, _, err := e.store.GetAction(ctx, id)
	if err != nil {
		return a, err
	}
	if a.Status != model.ActionPending {
		return a, ErrNotPending
	}
	a.Status = model.ActionRejected
	if err := e.store.SaveAction(ctx, a, why, nil); err != nil {
		return a, err
	}
	e.publish(UpdateAction, a)
	return a, nil
}

// Unban reverts all active blocks of target.
func (e *Engine) Unban(ctx context.Context, target string) (int, error) {
	// opMu, not mu: the enforcer calls below must not stall the pipeline.
	e.opMu.Lock()
	defer e.opMu.Unlock()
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
		if err := e.store.SaveAction(ctx, r.Action, "reverted by "+Actor(ctx), nil); err != nil {
			return n, err
		}
		e.publish(UpdateAction, r.Action)
		reverted = append(reverted, r.Action)
		n++
	}
	if len(reverted) > 0 {
		e.rep.Send(report.Feedback(e.cfg.Host, model.ReportUnbanned, reverted, e.clock.Now()))
		if e.feedbackHook != nil {
			e.feedbackHook(model.ReportUnbanned, reverted)
		}
	}
	e.mu.Lock()
	delete(e.active, activeKey(model.ActBlockIP, target))
	e.mu.Unlock()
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
	// The first prune waits ~10 minutes: right after a restart following
	// downtime it may have days of events to delete, and startup is busy.
	lastPrune, lastReconcile, lastFeeds := e.clock.Now().Add(-50*time.Minute), time.Now(), time.Now()
	lastOptimize := time.Now()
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
			delete(e.dirty, inc.ID) // saved now, in its final state
			delete(e.savedAt, inc.ID)
			if err := e.store.SaveIncident(ctx, inc); err != nil {
				e.log.Error("close incident", "err", err)
			}
			e.publish(UpdateIncident, cloneIncident(inc))
		}
		e.mu.Unlock()
		e.evalWatches(ctx, now)
		if now.Sub(lastPrune) > time.Hour {
			evDeleted, err := e.store.Prune(ctx, now.Add(-e.cfg.Pipeline.Retention))
			if err != nil {
				e.Metrics.Inc("warden_store_prune_errors_total")
				e.log.Error("prune events", "err", err, "deleted", evDeleted)
			} else if evDeleted > 0 {
				e.log.Info("pruned events", "count", evDeleted)
			}
			e.pruneHistory(ctx, now, evDeleted)
			e.pruneFeedSets(ctx, now)
			e.pruneOutbox(ctx, now)
			lastPrune = now
		}
		if time.Since(lastOptimize) > 24*time.Hour {
			if err := e.store.Optimize(ctx); err != nil {
				e.log.Warn("sqlite optimize", "err", err)
			}
			lastOptimize = time.Now()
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
		e.sendDigest(ctx, since, now)
		since = now
	}
}

// sendDigest sends the period's digest, or the agent's briefing in its
// place (A1b). A failed briefing falls back to the digest.
func (e *Engine) sendDigest(ctx context.Context, since, now time.Time) {
	rep, err := e.buildDigest(ctx, since, now)
	if err != nil {
		e.log.Error("digest", "err", err)
		return
	}
	if e.briefer != nil {
		b, berr := e.briefer(ctx, rep, since, now)
		switch {
		case berr == nil && b != nil:
			rep = b
		case berr != nil:
			e.Metrics.Inc("warden_briefing_fallback_total")
			e.log.Warn("briefing failed; sending the digest instead", "err", berr)
		}
	}
	if rep != nil {
		e.rep.Send(*rep)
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
	a, auto, ok := e.proposeLocked(ctx, inc, p)
	e.mu.Unlock()
	if !ok {
		return store.ActionRow{}, ErrDuplicate
	}
	if auto != nil {
		a = e.applyAuto(ctx, auto)
	}
	return e.store.GetActionRow(ctx, a.ID)
}
