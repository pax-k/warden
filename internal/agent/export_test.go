package agent

import (
	"context"
	"time"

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
