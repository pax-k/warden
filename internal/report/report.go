// Package report builds human-readable reports and delivers them to notifiers
// asynchronously, so a slow webhook never blocks detection.
package report

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

type Named struct {
	Name string
	N    module.Notifier
}

// Reporter fans reports out to notifiers from a background goroutine.
type Reporter struct {
	notifiers []Named
	log       *slog.Logger
	ch        chan queued
	dropped   atomic.Uint64
	done      chan struct{}
}

func New(ns []Named, log *slog.Logger) *Reporter {
	return &Reporter{notifiers: ns, log: log, ch: make(chan queued, 256), done: make(chan struct{})}
}

type queued struct {
	rep          model.Report
	filteredOnly bool
}

// Send queues a report; it drops (and counts) if the queue is full.
func (r *Reporter) Send(rep model.Report) { r.send(queued{rep: rep}) }

// Dropped counts reports dropped because the delivery queue was full.
func (r *Reporter) Dropped() uint64 { return r.dropped.Load() }

// SendFiltered queues a report only for notifiers that choose their reports
// themselves (module.ReportFilter), e.g. an incident below the alert
// threshold that a sighting notifier may still want.
func (r *Reporter) SendFiltered(rep model.Report) { r.send(queued{rep: rep, filteredOnly: true}) }

func (r *Reporter) send(q queued) {
	if len(r.notifiers) == 0 {
		return
	}
	select {
	case r.ch <- q:
	default:
		r.dropped.Add(1)
	}
}

// Run delivers queued reports until ctx is done, then drains briefly.
func (r *Reporter) Run(ctx context.Context) error {
	defer close(r.done)
	deliver := func(q queued) {
		rep := q.rep
		for _, n := range r.notifiers {
			if f, ok := n.N.(module.ReportFilter); ok {
				if !f.Wants(rep.Kind) {
					continue
				}
			} else if q.filteredOnly || model.FeedbackReport(rep.Kind) {
				continue
			}
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			if err := n.N.Notify(dctx, rep); err != nil {
				r.log.Warn("notify failed", "notifier", n.Name, "err", err)
			}
			cancel()
		}
	}
	for {
		select {
		case q := <-r.ch:
			deliver(q)
		case <-ctx.Done():
			for {
				select {
				case q := <-r.ch:
					deliver(q)
				default:
					return nil
				}
			}
		}
	}
}

// Incident builds an alert for an incident and the actions taken.
func Incident(host string, inc *model.Incident, actions []model.Action) model.Report {
	var b strings.Builder
	fmt.Fprintf(&b, "Incident %s on %s\nKey: %s  Severity: %s  Signals: %d\n", inc.ID, host, inc.Key, inc.Severity, len(inc.Signals))
	rules := map[string]int{}
	for _, s := range inc.Signals {
		rules[s.RuleID]++
	}
	names := make([]string, 0, len(rules))
	for k := range rules {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		fmt.Fprintf(&b, "  - %s ×%d\n", k, rules[k])
	}
	if n := len(inc.Signals); n > 0 {
		fmt.Fprintf(&b, "Latest: %s\n", inc.Signals[n-1].Summary)
	}
	writeActions(&b, actions)
	if a := inc.Assessment; a != nil {
		fmt.Fprintf(&b, "\nAnalyst (%s): %s, confidence %.2f\n%s\n", a.By, a.Verdict, a.Confidence, a.Summary)
	}
	return model.Report{
		Kind: model.ReportIncident, Time: inc.Updated, Host: host, Severity: inc.Severity,
		Title:    fmt.Sprintf("[%s] %s incident: %s", host, inc.Severity, inc.Key),
		Body:     b.String(),
		Incident: inc, Actions: actions,
	}
}

// ModelWritten reports whether a proposal's text came from a language model
// (the analyst or the chat agent).
func ModelWritten(by string) bool {
	return strings.HasPrefix(by, "analyst:") || strings.HasPrefix(by, "chat:")
}

// Approval asks a human to approve a pending action.
func Approval(host string, a model.Action, inc *model.Incident) model.Report {
	reason := a.Reason
	if ModelWritten(a.By) {
		// The model may have been steered by the logs it read (ADR 0005): say
		// so, and quote the reason rather than present it as warden's.
		reason = fmt.Sprintf("model-written, unverified: %q", a.Reason)
	}
	body := fmt.Sprintf("Action %s needs approval on %s\n%s %s ttl=%s\nProposed by %s: %s\n\nApprove: warden ctl approve %s\nReject:  warden ctl reject %s\n",
		a.ID, host, a.Kind, a.Target, a.TTL, a.By, reason, a.ID, a.ID)
	sev := model.SevMedium
	if inc != nil {
		sev = inc.Severity
	}
	return model.Report{Kind: model.ReportApproval, Time: a.Created, Host: host, Severity: sev,
		Title: fmt.Sprintf("[%s] approval needed: %s %s", host, a.Kind, a.Target), Body: body, Incident: inc, Actions: []model.Action{a}}
}

// Audit summarizes an audit run, highlighting changes since the previous run.
func Audit(host string, at time.Time, findings, added, resolved []model.Finding, summary string) model.Report {
	var b strings.Builder
	top := model.SevInfo
	for _, f := range findings {
		top = max(top, f.Severity)
	}
	fmt.Fprintf(&b, "Audit of %s: %d findings (%d new, %d resolved)\n", host, len(findings), len(added), len(resolved))
	if summary != "" {
		fmt.Fprintf(&b, "\n%s\n", strings.TrimSpace(summary))
	}
	if len(added) > 0 {
		b.WriteString("\nNew:\n")
		writeFindings(&b, added)
	}
	if len(resolved) > 0 {
		b.WriteString("\nResolved:\n")
		writeFindings(&b, resolved)
	}
	b.WriteString("\nAll findings:\n")
	writeFindings(&b, findings)
	return model.Report{Kind: model.ReportAudit, Time: at, Host: host, Severity: top,
		Title: fmt.Sprintf("[%s] audit: %d findings, %d new", host, len(findings), len(added)), Body: b.String(), Findings: findings}
}

// Digest summarizes a period.
// DigestInput is what a digest summarizes. Counts are exact; Actions may be a
// sample (the newest ones) when there were more than fit in one report.
type DigestInput struct {
	IncidentsBySeverity map[model.Severity]int
	ActionTotal         int
	Actions             []model.Action
}

func Digest(host string, at time.Time, since time.Time, in DigestInput) model.Report {
	var b strings.Builder
	incidents := 0
	top := model.SevInfo
	for s, n := range in.IncidentsBySeverity {
		if n > 0 {
			incidents += n
			top = max(top, s)
		}
	}
	fmt.Fprintf(&b, "Since %s: %d incidents, %d actions\n", since.Format(time.RFC3339), incidents, in.ActionTotal)
	for s := model.SevCritical; s >= model.SevInfo; s-- {
		if n := in.IncidentsBySeverity[s]; n > 0 {
			fmt.Fprintf(&b, "  %s: %d\n", s, n)
		}
	}
	writeActions(&b, in.Actions)
	if more := in.ActionTotal - len(in.Actions); more > 0 {
		fmt.Fprintf(&b, "  … and %d more (newest %d shown)\n", more, len(in.Actions))
	}
	return model.Report{Kind: model.ReportDigest, Time: at, Host: host, Severity: top,
		Title: fmt.Sprintf("[%s] digest: %d incidents, %d actions", host, incidents, in.ActionTotal), Body: b.String(), Actions: in.Actions}
}

func writeActions(b *strings.Builder, actions []model.Action) {
	if len(actions) == 0 {
		return
	}
	b.WriteString("Actions:\n")
	for _, a := range actions {
		fmt.Fprintf(b, "  - %s %s %s ttl=%s by %s\n", a.Status, a.Kind, a.Target, a.TTL, a.By)
	}
}

func writeFindings(b *strings.Builder, fs []model.Finding) {
	for _, f := range fs {
		fmt.Fprintf(b, "  [%s] %s/%s: %s\n", f.Severity, f.Auditor, f.CheckID, f.Title)
		if f.Remediation != "" {
			fmt.Fprintf(b, "      fix: %s\n", f.Remediation)
		}
	}
}

// DiffFindings returns findings present only in cur (added) and only in prev (resolved).
func DiffFindings(prev, cur []model.Finding) (added, resolved []model.Finding) {
	key := func(f model.Finding) string { return f.Auditor + "/" + f.CheckID + "/" + f.Title }
	p, c := map[string]bool{}, map[string]bool{}
	for _, f := range prev {
		p[key(f)] = true
	}
	for _, f := range cur {
		c[key(f)] = true
		if !p[key(f)] {
			added = append(added, f)
		}
	}
	for _, f := range prev {
		if !c[key(f)] {
			resolved = append(resolved, f)
		}
	}
	return added, resolved
}

// Feedback reports an operator decision against a proposal or a ban
// (rejected, unbanned), for notifiers that send it on (sightings).
func Feedback(host string, kind model.ReportKind, acts []model.Action, at time.Time) model.Report {
	verb := "rejected"
	if kind == model.ReportUnbanned {
		verb = "unbanned"
	}
	title := fmt.Sprintf("[%s] operator %s %d action(s)", host, verb, len(acts))
	if len(acts) == 1 {
		title = fmt.Sprintf("[%s] operator %s %s %s", host, verb, acts[0].Kind, acts[0].Target)
	}
	return model.Report{Kind: kind, Time: at, Host: host, Severity: model.SevInfo, Title: title, Actions: acts}
}
