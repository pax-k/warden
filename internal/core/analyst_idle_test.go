package core

import (
	"context"
	"testing"

	"github.com/pax-k/warden/pkg/module"
)

// idleAnalyst is enabled but has no API key.
type idleAnalyst struct{ countingAnalyst }

func (idleAnalyst) Idle() string { return "no API key (TEST_KEY is not set)" }

func init() { module.Register("analyst.idle", func() module.Module { return idleAnalyst{} }) }

// An enabled analyst without a key sends nothing, raises no error, and
// health shows it as information (ADR 0011).
func TestIdleAnalystSendsNothing(t *testing.T) {
	ctx := context.Background()
	analystCalls = nil
	e, _, _ := newTestEngine(t, cfgYAML+"analyst: {enabled: true, module: analyst.idle, min_severity: info}\n")
	if e.analyst != nil {
		t.Fatal("an idle analyst got a runner")
	}
	bruteforce(ctx, e, "198.51.100.71", 4)
	if len(analystCalls) != 0 {
		t.Fatalf("idle analyst was called: %v", analystCalls)
	}
	h := healthOf(e, "analyst")
	if h.Status != HealthOff || h.Reason != "no API key (TEST_KEY is not set)" {
		t.Fatalf("health %+v", h)
	}
	if e.Health().Status != HealthOK {
		t.Fatalf("an idle analyst must not degrade health: %+v", e.Health())
	}
}
