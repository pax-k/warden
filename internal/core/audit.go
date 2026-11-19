package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/pax-k/warden/internal/report"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// AuditResult is returned by RunAudit.
type AuditResult struct {
	RunID    string          `json:"run_id"`
	Findings []model.Finding `json:"findings"`
	Added    []model.Finding `json:"added"`
	Resolved []model.Finding `json:"resolved"`
	Summary  string          `json:"summary,omitempty"`
	Report   model.Report    `json:"-"`
}

// AuditNote is the analyst's summary of an audit run, kept (in the store's
// state table) so the dashboard can show it with that run's findings.
type AuditNote struct {
	RunID   string    `json:"run_id"`
	Summary string    `json:"summary"`
	By      string    `json:"by"` // analyst module
	Time    time.Time `json:"time"`
}

const auditNoteKey = "core.audit_summary"

// LastAuditNote returns the summary of the most recent audit run that had
// one, or nil.
func (e *Engine) LastAuditNote(ctx context.Context) (*AuditNote, error) {
	v, ok, err := e.store.GetState(ctx, auditNoteKey)
	if err != nil || !ok {
		return nil, err
	}
	var n AuditNote
	if err := json.Unmarshal([]byte(v), &n); err != nil {
		return nil, err
	}
	return &n, nil
}

// ErrNoAuditor is returned by AuditOne for an auditor that isn't configured.
var ErrNoAuditor = errors.New("no such auditor")

// Auditors lists the configured auditors by name.
func (e *Engine) Auditors() []string {
	out := make([]string, len(e.auditors))
	for i, a := range e.auditors {
		out[i] = a.name
	}
	return out
}

// AuditOne runs one configured auditor (read only, as all auditors are) and
// returns its findings without storing them: a partial run would make the
// next full run report every other auditor's findings as resolved.
func (e *Engine) AuditOne(ctx context.Context, name string) ([]model.Finding, error) {
	for _, a := range e.auditors {
		if a.name != name {
			continue
		}
		actx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		fs, err := a.a.Audit(actx)
		for i := range fs {
			if fs[i].Auditor == "" {
				fs[i].Auditor = a.name
			}
		}
		return fs, err
	}
	return nil, fmt.Errorf("%w %q", ErrNoAuditor, name)
}

// RunAudit runs all auditors, stores the findings, diffs against the previous
// run and sends a report. Auditor failures become findings.
func (e *Engine) RunAudit(ctx context.Context) (*AuditResult, error) {
	now := e.clock.Now()
	var all []model.Finding
	for _, a := range e.auditors {
		if _, ok := a.a.(module.RuntimeReporter); ok {
			// Runs in warden-runtime.service, which can see other users'
			// processes; the daemon's sandbox can't. Its last submission
			// stands in for it.
			all = append(all, e.submittedRuntimeFindings(ctx, a.name, now)...)
			continue
		}
		actx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		fs, err := a.a.Audit(actx)
		cancel()
		if err != nil {
			all = append(all, model.Finding{Auditor: a.name, CheckID: "error", Severity: model.SevLow,
				Title: "auditor failed", Detail: err.Error()})
			continue
		}
		for i := range fs {
			if fs[i].Auditor == "" {
				fs[i].Auditor = a.name
			}
		}
		all = append(all, fs...)
	}
	// YARA hits from warden-scan.service's last run (I7a).
	all = append(all, e.submittedScanFindings(now)...)
	sort.SliceStable(all, func(i, j int) bool { return all[i].Severity > all[j].Severity })

	runID := model.NewID(now)
	_, prev, err := e.store.LatestFindings(ctx, runID)
	if err != nil {
		return nil, err
	}
	if err := e.store.SaveFindings(ctx, runID, now, all); err != nil {
		return nil, err
	}
	added, resolved := report.DiffFindings(prev, all)
	for _, f := range added {
		e.outboxFinding(ctx, f, false, now)
	}
	for _, f := range resolved {
		e.outboxFinding(ctx, f, true, now)
	}
	res := &AuditResult{RunID: runID, Findings: all, Added: added, Resolved: resolved}
	if e.auditHook != nil && len(added) > 0 {
		e.auditHook(res)
	}

	if e.analyst != nil && e.cfg.Audit.Summarize && len(all) > 0 {
		sctx, cancel := context.WithTimeout(ctx, e.cfg.Analyst.Timeout)
		s, err := e.analyst.a.Summarize(sctx, all)
		cancel()
		if err != nil {
			e.log.Warn("audit summary failed", "err", err)
		} else {
			res.Summary = s
			b, _ := json.Marshal(AuditNote{RunID: runID, Summary: s, By: e.cfg.Analyst.Module, Time: now})
			if err := e.store.SetState(ctx, auditNoteKey, string(b)); err != nil {
				e.log.Warn("audit summary: save", "err", err)
			}
		}
	}
	res.Report = report.Audit(e.cfg.Host, now, all, added, resolved, res.Summary)
	if len(added) > 0 || len(resolved) > 0 || len(prev) == 0 {
		e.rep.Send(res.Report)
	}
	e.Metrics.Inc("warden_audit_runs_total")
	e.publish(UpdateAudit, AuditSummary{RunID: runID, Findings: len(all), Added: len(added), Resolved: len(resolved)})
	return res, nil
}

// hardenAuditors are the auditors whose findings carry typed fixes (F1).
var hardenAuditors = map[string]bool{"auditor.sshd": true, "auditor.sysctl": true}

// HardenFindings runs the configured sshd and sysctl auditors now and
// returns their findings with the typed fixes the store does not keep, for
// the dashboard's harden plan. They only read files. ok is false when
// neither auditor is configured.
func (e *Engine) HardenFindings(ctx context.Context) (fs []model.Finding, ok bool, err error) {
	for _, a := range e.auditors {
		if !hardenAuditors[a.module] {
			continue
		}
		ok = true
		actx, cancel := context.WithTimeout(ctx, time.Minute)
		got, aerr := a.a.Audit(actx)
		cancel()
		if aerr != nil {
			return nil, true, fmt.Errorf("%s: %w", a.name, aerr)
		}
		for i := range got {
			if got[i].Auditor == "" {
				got[i].Auditor = a.name
			}
		}
		fs = append(fs, got...)
	}
	return fs, ok, nil
}

func (e *Engine) auditLoop(ctx context.Context) {
	if len(e.auditors) == 0 {
		return
	}
	// First run shortly after start, unless a recent run exists.
	first := time.Minute
	if _, prev, err := e.store.LatestFindings(ctx, ""); err == nil && prev != nil {
		first = e.cfg.Audit.Every / 4
	}
	timer := time.NewTimer(first)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if _, err := e.RunAudit(ctx); err != nil {
			e.log.Error("audit", "err", fmt.Sprint(err))
		}
		timer.Reset(e.cfg.Audit.Every)
	}
}
