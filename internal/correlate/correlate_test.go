package correlate

import (
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

func TestCorrelate(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := New(time.Hour)
	sig := func(rule string, sev model.Severity, at time.Duration) model.Signal {
		return model.Signal{RuleID: rule, Severity: sev, Key: "ip:1.2.3.4", Time: t0.Add(at)}
	}

	r1 := c.Add(sig("ssh", model.SevMedium, 0))
	if !r1.New {
		t.Fatal("first signal should open an incident")
	}
	r2 := c.Add(sig("ssh", model.SevMedium, 10*time.Minute))
	if r2.New || r2.Incident.ID != r1.Incident.ID || r2.Escalated {
		t.Fatal("same rule within window should join without escalation")
	}
	r3 := c.Add(sig("probe", model.SevMedium, 20*time.Minute))
	if !r3.Escalated || r3.Incident.Severity != model.SevHigh {
		t.Fatalf("two distinct rules should escalate to high, got %s", r3.Incident.Severity)
	}
	r4 := c.Add(sig("ssh", model.SevLow, 2*time.Hour))
	if !r4.New || r4.Incident.ID == r1.Incident.ID {
		t.Fatal("signal after window should open a new incident")
	}
	if n := len(c.Expire(t0.Add(5 * time.Hour))); n != 1 || c.Open() != 0 {
		t.Fatalf("expected 1 expired incident, got %d (open %d)", n, c.Open())
	}
}
