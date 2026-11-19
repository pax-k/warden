package agent

import (
	"context"
	"time"

	"github.com/pax-k/warden/internal/chat"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// RunNowTrigger is RunNow with the trigger named, for tests of triggered
// runs (a manual run always investigates, even on unchanged evidence).
func (a *Agent) RunNowTrigger(ctx context.Context, jobName, ref, trigger string) (store.AgentRun, error) {
	return a.execute(ctx, task{job: jobName, ref: ref, trigger: trigger})
}

// Briefer exposes the briefing hook for tests.
func (a *Agent) Briefer(ctx context.Context, digest *model.Report, since, now time.Time) (*model.Report, error) {
	return a.briefer(ctx, digest, since, now)
}

// SideEffects exposes a run's side-effect tools and its state for tests.
func (a *Agent) SideEffects(ref string, depth int) ([]chat.Tool, func() (notes []string, urgent bool)) {
	rs := &runState{}
	return a.sideEffectTools(task{job: JobInvestigate, ref: ref, depth: depth}, rs), func() ([]string, bool) { return rs.notes, rs.urgent }
}

// Finish exposes finish for tests of urgent_per_day.
func (a *Agent) Finish(ctx context.Context, item *store.AgentItem, urgent bool, inc *model.Incident) {
	a.finish(ctx, item, &runState{urgent: urgent}, inc)
}

// ReviewTools lists the registry tools the review may call.
func ReviewTools() []string { return reviewTools }

// Poll runs the pollers once (health every time, KEV when due).
func (a *Agent) Poll(ctx context.Context) { a.poll(ctx) }

// Queued lists the waiting tasks as job|ref.
func (a *Agent) Queued() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, t := range a.pending {
		out = append(out, t.job+"|"+t.ref)
	}
	return out
}

// RunPosture runs the Posture job on findings an audit added.
func (a *Agent) RunPosture(ctx context.Context, runID string, added []model.Finding) (store.AgentRun, error) {
	return a.execute(ctx, task{job: JobPosture, ref: runID, trigger: "audit", findings: added})
}

// A4Tools lists the registry tools each A4 job may call.
func A4Tools() map[string][]string {
	return map[string][]string{JobHealth: healthTools, JobRetroHunt: retroHuntTools, JobPosture: postureTools}
}
