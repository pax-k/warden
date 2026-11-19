package core

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// The runtime inventory (E1a) is taken by warden-runtime.service, a
// User=warden one-shot unit without the daemon's ProtectProc=invisible, and
// submitted over the ctl socket. The daemon stores it, uses its findings in
// the audit run in place of running the auditor, and shows a "runtime"
// health item that warns when submissions stop.
const (
	runtimeFindingsKey = "runtime:findings"
	runtimeMaxAge      = 26 * time.Hour // the timer runs every 6h; a day without one is a stopped timer
	runtimeFirstGrace  = 2 * time.Hour  // after start, before a missing first run warns
	maxSubmitRuntimes  = 1000
	maxSubmitFindings  = 1000
	maxSubmitField     = 4096
)

type runtimeSubmission struct {
	Time     time.Time       `json:"time"`
	Findings []model.Finding `json:"findings"`
	Count    int             `json:"count"`
}

// runtimeState is the last submission's time and size (for health).
type runtimeState struct {
	last  atomic.Pointer[runtimeSubmission]
	since time.Time
}

// hasRuntimeAuditor reports whether an auditor takes runtime inventories.
func (e *Engine) hasRuntimeAuditor() bool {
	for _, a := range e.auditors {
		if _, ok := a.a.(module.RuntimeReporter); ok {
			return true
		}
	}
	return false
}

// setupRuntime loads the last submission and registers the health item;
// called once from New when a runtime auditor is configured.
func (e *Engine) setupRuntime(ctx context.Context) {
	e.runtime = &runtimeState{since: e.clock.Now()}
	if v, ok, err := e.store.GetState(ctx, runtimeFindingsKey); err == nil && ok {
		var s runtimeSubmission
		if json.Unmarshal([]byte(v), &s) == nil {
			e.runtime.last.Store(&s)
		}
	}
	e.RegisterHealth("runtime", func() HealthItem { return e.runtime.health(e.clock.Now()) })
}

func (r *runtimeState) health(now time.Time) HealthItem {
	last := r.last.Load()
	switch {
	case last == nil && now.Sub(r.since) < runtimeFirstGrace:
		return HealthItem{Status: HealthOK, Reason: "waiting for the first inventory from warden-runtime.service"}
	case last == nil:
		return HealthItem{Status: HealthWarn, Reason: "no runtime inventory yet: is warden-runtime.timer enabled? (systemctl enable --now warden-runtime.timer)"}
	case now.Sub(last.Time) > runtimeMaxAge:
		at := last.Time
		return HealthItem{Status: HealthWarn, Since: &at, Reason: "the runtime inventory is from " + at.Format(time.RFC3339) + ": warden-runtime.timer has stopped or its runs fail (journalctl -u warden-runtime)"}
	}
	return HealthItem{Status: HealthOK, Reason: fmt.Sprintf("%d runtimes, inventory from %s", last.Count, last.Time.Format(time.RFC3339))}
}

// SubmitRuntime stores a runtime inventory and its findings, sent by
// warden-runtime.service (`warden audit runtime --submit`).
func (e *Engine) SubmitRuntime(ctx context.Context, fs []model.Finding, rs []model.Runtime) error {
	if e.runtime == nil {
		return fmt.Errorf("%w: auditor.runtime is not configured in the daemon", ErrInvalid)
	}
	if len(rs) > maxSubmitRuntimes || len(fs) > maxSubmitFindings {
		e.Metrics.Inc("warden_runtime_submit_errors_total")
		return fmt.Errorf("%w: at most %d runtimes and %d findings", ErrInvalid, maxSubmitRuntimes, maxSubmitFindings)
	}
	for _, f := range fs {
		if len(f.CheckID)+len(f.Title)+len(f.Detail)+len(f.Remediation) > maxSubmitField {
			e.Metrics.Inc("warden_runtime_submit_errors_total")
			return fmt.Errorf("%w: a finding is longer than %d bytes", ErrInvalid, maxSubmitField)
		}
	}
	now := e.clock.Now()
	if err := e.store.SaveRuntimes(ctx, now, rs); err != nil {
		e.Metrics.Inc("warden_runtime_submit_errors_total")
		return err
	}
	s := runtimeSubmission{Time: now, Findings: fs, Count: len(rs)}
	b, err := json.Marshal(s)
	if err == nil {
		err = e.store.SetState(ctx, runtimeFindingsKey, string(b))
	}
	if err != nil {
		e.Metrics.Inc("warden_runtime_submit_errors_total")
		return err
	}
	e.runtime.last.Store(&s)
	e.Metrics.Inc("warden_runtime_submissions_total")
	return nil
}

// submittedRuntimeFindings are the last submission's findings, attributed to
// the auditor, when the submission is recent enough to stand for this run.
func (e *Engine) submittedRuntimeFindings(_ context.Context, name string, now time.Time) []model.Finding {
	if e.runtime == nil {
		return nil
	}
	last := e.runtime.last.Load()
	if last == nil || now.Sub(last.Time) > runtimeMaxAge {
		return nil
	}
	out := make([]model.Finding, len(last.Findings))
	for i, f := range last.Findings {
		f.Auditor = name
		out[i] = f
	}
	return out
}
