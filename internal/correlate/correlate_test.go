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

func TestRestore(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	stored := func(id string, updated time.Duration, nsig int) *model.Incident {
		inc := &model.Incident{ID: id, Key: "ip:1.2.3.4", Opened: t0, Updated: t0.Add(updated), Severity: model.SevHigh, State: model.IncidentOpen}
		for range nsig {
			inc.Signals = append(inc.Signals, model.Signal{RuleID: "ssh", Severity: model.SevHigh, Key: inc.Key, Time: t0})
		}
		return inc
	}
	tests := []struct {
		name    string
		restore []*model.Incident
		at      time.Duration // the next signal
		wantID  string        // "" = a new incident
		wantSig int
	}{
		{"joins within the window", []*model.Incident{stored("a", 0, 3)}, 30 * time.Minute, "a", 4},
		{"window counts from the stored update", []*model.Incident{stored("a", 50*time.Minute, 1)}, 100 * time.Minute, "a", 2},
		{"too old: new incident", []*model.Incident{stored("a", 0, 1)}, 2 * time.Hour, "", 1},
		{"newer of two wins", []*model.Incident{stored("a", 0, 1), stored("b", time.Minute, 1), stored("c", 0, 1)}, 10 * time.Minute, "b", 2},
		{"signals stay capped", []*model.Incident{stored("a", 0, MaxSignalsPerIncident+5)}, time.Minute, "a", MaxSignalsPerIncident},
		{"nil and keyless ignored", []*model.Incident{nil, {ID: "x"}}, 0, "", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := New(time.Hour)
			for _, inc := range tt.restore {
				c.Restore(inc)
			}
			r := c.Add(model.Signal{RuleID: "ssh", Severity: model.SevLow, Key: "ip:1.2.3.4", Time: t0.Add(tt.at)})
			if tt.wantID == "" {
				if !r.New {
					t.Fatalf("joined %s, want a new incident", r.Incident.ID)
				}
			} else if r.New || r.Incident.ID != tt.wantID {
				t.Fatalf("incident %s (new=%v), want %s", r.Incident.ID, r.New, tt.wantID)
			}
			if len(r.Incident.Signals) != tt.wantSig {
				t.Fatalf("signals = %d, want %d", len(r.Incident.Signals), tt.wantSig)
			}
			if tt.wantID != "" && r.Incident.Severity != model.SevHigh {
				t.Fatalf("severity = %s, want the stored high", r.Incident.Severity)
			}
		})
	}
}
