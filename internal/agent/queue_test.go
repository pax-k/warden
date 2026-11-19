package agent

import (
	"context"
	"testing"

	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/metrics"
)

func TestQueueOrderDedupAndCap(t *testing.T) {
	jobs["test-low"] = job{name: "test-low", priority: 10}
	t.Cleanup(func() { delete(jobs, "test-low") })
	a := &Agent{e: &core.Engine{Metrics: metrics.New()}, queued: map[string]bool{}, sig: make(chan struct{}, 1)}
	a.enqueue(task{job: "test-low", ref: "a"})
	a.enqueue(task{job: JobInvestigate, ref: "b"})
	a.enqueue(task{job: JobInvestigate, ref: "b"}) // duplicate
	a.enqueue(task{job: "nope", ref: "c"})         // unknown job
	ctx := context.Background()
	first, _ := a.next(ctx)
	second, _ := a.next(ctx)
	if first.job != JobInvestigate || second.job != "test-low" || len(a.pending) != 0 {
		t.Fatalf("order: %+v %+v, left %d", first, second, len(a.pending))
	}
	for i := range queueCap + 5 {
		a.enqueue(task{job: "test-low", ref: string(rune('A'+i%26)) + string(rune(i))})
	}
	if len(a.pending) != queueCap || a.e.Metrics.Get(`warden_agent_dropped_total{job="test-low"}`) != 5 {
		t.Fatalf("cap: %d pending, %d dropped", len(a.pending), a.e.Metrics.Get(`warden_agent_dropped_total{job="test-low"}`))
	}
}
