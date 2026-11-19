package core

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// inventoryAuditor stands for auditor.runtime. The daemon must never run it
// (its sandbox hides other users' processes); Audit records it if it does.
type inventoryAuditor struct{}

var inventoryRan bool

func (inventoryAuditor) Provision(context.Context, module.Deps, module.Config) error { return nil }
func (inventoryAuditor) Audit(context.Context) ([]model.Finding, error) {
	inventoryRan = true
	return nil, nil
}
func (inventoryAuditor) Runtimes() []model.Runtime { return nil }

func init() { module.Register("auditor.inventory", func() module.Module { return inventoryAuditor{} }) }

func TestRuntimeSubmissions(t *testing.T) {
	ctx := context.Background()
	inventoryRan = false
	e, st, _ := newTestEngine(t, cfgYAML+"auditors: [{module: auditor.inventory, name: runtime}]\n")
	health := func() HealthItem {
		for _, it := range e.Health().Items {
			if it.Component == "runtime" {
				return it
			}
		}
		t.Fatal("no runtime health item")
		return HealthItem{}
	}
	if it := health(); it.Status != HealthOK || !strings.Contains(it.Reason, "waiting for the first inventory") {
		t.Fatalf("before any submission: %+v", it)
	}
	stale := model.Finding{CheckID: "runtime-stale:nginx.service", Severity: model.SevHigh, Title: "nginx.service runs code its package (nginx) has since replaced; restart it"}
	if err := e.SubmitRuntime(ctx, []model.Finding{stale}, []model.Runtime{{Kind: "nginx", PID: 100, Unit: "nginx.service", Stale: true}}); err != nil {
		t.Fatal(err)
	}
	at, rs, err := st.LatestRuntimes(ctx)
	if err != nil || at.IsZero() || len(rs) != 1 || !rs[0].Stale {
		t.Fatalf("stored inventory: %v %+v %v", at, rs, err)
	}
	if it := health(); it.Status != HealthOK || !strings.HasPrefix(it.Reason, "1 runtimes") {
		t.Fatalf("after a submission: %+v", it)
	}
	res, err := e.RunAudit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if inventoryRan {
		t.Fatal("the daemon ran the runtime auditor itself")
	}
	if len(res.Findings) != 1 || res.Findings[0].CheckID != stale.CheckID || res.Findings[0].Auditor != "runtime" {
		t.Fatalf("audit findings: %+v", res.Findings)
	}

	// Bounds, and an engine without a runtime auditor refuses submissions.
	if err := e.SubmitRuntime(ctx, nil, make([]model.Runtime, maxSubmitRuntimes+1)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("too many runtimes: %v", err)
	}
	if err := e.SubmitRuntime(ctx, []model.Finding{{Detail: strings.Repeat("x", maxSubmitField+1)}}, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("huge finding: %v", err)
	}
	if e.Metrics.Snapshot()["warden_runtime_submit_errors_total"] != 2 || e.Metrics.Snapshot()["warden_runtime_submissions_total"] != 1 {
		t.Fatalf("metrics: %v", e.Metrics.Snapshot())
	}
	e2, _, _ := newTestEngine(t, cfgYAML)
	if err := e2.SubmitRuntime(ctx, nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("without auditor.runtime: %v", err)
	}
	for _, it := range e2.Health().Items {
		if it.Component == "runtime" {
			t.Fatal("runtime health item without a runtime auditor")
		}
	}
}

func TestRuntimeHealthStale(t *testing.T) {
	r := &runtimeState{since: time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)}
	if it := r.health(r.since.Add(3 * time.Hour)); it.Status != HealthWarn || !strings.Contains(it.Reason, "warden-runtime.timer") {
		t.Fatalf("no first run after the grace: %+v", it)
	}
	r.last.Store(&runtimeSubmission{Time: r.since, Count: 3})
	if it := r.health(r.since.Add(27 * time.Hour)); it.Status != HealthWarn || it.Since == nil {
		t.Fatalf("a day-old inventory: %+v", it)
	}
	if it := r.health(r.since.Add(time.Hour)); it.Status != HealthOK {
		t.Fatalf("a fresh inventory: %+v", it)
	}
}
