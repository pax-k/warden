package core

import (
	"context"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/pkg/model"
)

func TestRetentionCutoffs(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	got := retentionCutoffs(now, config.StoreRetention{Incidents: 90 * 24 * time.Hour, Chat: 30 * 24 * time.Hour})
	if !got.Incidents.Equal(now.Add(-90*24*time.Hour)) || !got.Chat.Equal(now.Add(-30*24*time.Hour)) {
		t.Fatalf("cutoffs %+v", got)
	}
	if !got.Actions.IsZero() || !got.Findings.IsZero() || !got.Drafts.IsZero() || !got.Decisions.IsZero() {
		t.Fatalf("unset windows must keep everything: %+v", got)
	}
}

// The hourly prune applies store.retention and counts what went per table;
// the old pipeline key still works as an alias.
func TestEnginePrunesHistory(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, yaml string
		want       uint64
	}{
		{"off", "", 0},
		{"store.retention", "store:\n  retention: {incidents: 720h}\n", 1},
		{"alias", "pipeline:\n  incident_retention: 720h\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, st, _ := newTestEngine(t, cfgYAML+tc.yaml)
			now := time.Now()
			old := now.Add(-60 * 24 * time.Hour)
			for _, inc := range []*model.Incident{
				{ID: "old", Key: "k", Opened: old, Updated: old, State: model.IncidentClosed},
				{ID: "new", Key: "k", Opened: now, Updated: now, State: model.IncidentClosed},
			} {
				if err := st.SaveIncident(ctx, inc); err != nil {
					t.Fatal(err)
				}
			}
			e.pruneHistory(ctx, now, 0)
			if got := e.Metrics.Get(`warden_store_pruned_total{table="incidents"}`); got != tc.want {
				t.Fatalf("pruned %d, want %d", got, tc.want)
			}
			if _, err := st.GetIncident(ctx, "new"); err != nil {
				t.Fatal("the recent incident went")
			}
		})
	}
}
