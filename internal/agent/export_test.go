package agent

import (
	"context"

	"github.com/pax-k/warden/internal/store"
)

// RunNowTrigger is RunNow with the trigger named, for tests of triggered
// runs (a manual run always investigates, even on unchanged evidence).
func (a *Agent) RunNowTrigger(ctx context.Context, jobName, ref, trigger string) (store.AgentRun, error) {
	return a.execute(ctx, task{job: jobName, ref: ref, trigger: trigger})
}
