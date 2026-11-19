package core

import (
	"context"
	"errors"
	"testing"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// failingIncidents is a store whose incident queries fail.
type failingIncidents struct{ store.Backend }

func (failingIncidents) FindIncidents(context.Context, store.IncidentFilter) ([]model.Incident, error) {
	return nil, errors.New("disk I/O error")
}

func TestRestoreIncidents(t *testing.T) {
	e, st, _ := newTestEngine(t, cfgYAML)
	ctx := context.Background()
	now := e.Now()
	w := e.cfg.Correlation.Window
	for _, inc := range []*model.Incident{
		{ID: "live", Key: "src_ip:198.51.100.1", State: model.IncidentOpen, Opened: now.Add(-w), Updated: now.Add(-w / 2), Severity: model.SevHigh},
		{ID: "acted", Key: "src_ip:198.51.100.2", State: model.IncidentActioned, Opened: now, Updated: now, Severity: model.SevMedium},
		{ID: "stale", Key: "src_ip:198.51.100.3", State: model.IncidentOpen, Opened: now.Add(-3 * w), Updated: now.Add(-2 * w)},
		{ID: "done", Key: "src_ip:198.51.100.4", State: model.IncidentClosed, Opened: now, Updated: now},
		// Two open incidents for one key, as a restart before T4 left them.
		{ID: "dup-old", Key: "src_ip:198.51.100.5", State: model.IncidentOpen, Opened: now.Add(-w / 2), Updated: now.Add(-w / 3)},
		{ID: "dup-new", Key: "src_ip:198.51.100.5", State: model.IncidentOpen, Opened: now.Add(-w / 4), Updated: now.Add(-w / 5)},
	} {
		if err := st.SaveIncident(ctx, inc); err != nil {
			t.Fatal(err)
		}
	}
	e.restoreIncidents(ctx)
	for key, want := range map[string]string{"src_ip:198.51.100.1": "live", "src_ip:198.51.100.2": "acted", "src_ip:198.51.100.3": "", "src_ip:198.51.100.4": "", "src_ip:198.51.100.5": "dup-new"} {
		got := ""
		if inc := e.corr.Get(key); inc != nil {
			got = inc.ID
		}
		if got != want {
			t.Errorf("%s: correlator has %q, want %q", key, got, want)
		}
	}
	for _, id := range []string{"stale", "dup-old"} {
		if inc, err := st.GetIncident(ctx, id); err != nil || inc.State != model.IncidentClosed {
			t.Fatalf("%s: %+v %v, want closed", id, inc, err)
		}
	}
	if inc, _ := st.GetIncident(ctx, "dup-new"); inc.State != model.IncidentOpen {
		t.Fatalf("dup-new is %s, want open", inc.State)
	}
	for _, it := range e.Health().Items {
		if it.Component == "incidents" {
			t.Fatalf("health item after a good restore: %+v", it)
		}
	}

	// A store that fails: counted, logged and a warn health item; no panic.
	e2, _, _ := newTestEngine(t, cfgYAML)
	e2.store = failingIncidents{e2.store}
	e2.restoreIncidents(ctx)
	if e2.Metrics.Snapshot()["warden_incident_restore_errors_total"] != 1 {
		t.Fatal("restore failure not counted")
	}
	var found bool
	for _, it := range e2.Health().Items {
		if it.Component == "incidents" {
			found = it.Status == HealthWarn && it.Since != nil
		}
	}
	if !found {
		t.Fatal("restore failure has no warn health item")
	}
}
