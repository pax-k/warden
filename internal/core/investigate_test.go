package core

import (
	"context"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// With an investigator set (the agent's Investigate job), new incidents go
// to it and not to the analyst; ApplyAssessment records an agent's
// assessment like the analyst's, with its proposals forced to ask.
func TestInvestigatorReplacesAnalyst(t *testing.T) {
	ctx := context.Background()
	analystCalls = nil
	e, st, _ := newTestEngine(t, cfgYAML+"analyst: {enabled: true, module: analyst.counting, min_severity: high}\n")
	var got []string
	e.SetInvestigator(func(id, key string, sev model.Severity) { got = append(got, key) })
	bruteforce(ctx, e, "198.51.100.90", 4)
	st.Flush()
	if len(got) == 0 || got[0] != "src_ip:198.51.100.90" {
		t.Fatalf("investigator got %v", got)
	}
	if e.analyst.queued[got[0]] || len(e.analyst.queued) != 0 {
		t.Fatal("the analyst was queued too")
	}
	incs, _ := st.ListIncidents(ctx, "src_ip:198.51.100.90", time.Time{}, 1)
	inc, ev, err := e.IncidentEvidence(ctx, incs[0].ID)
	if err != nil || ev.Hash == "" {
		t.Fatalf("evidence: %v", err)
	}
	as := &model.Assessment{Verdict: "malicious", Confidence: 0.8, Summary: "brute force",
		Proposals: []model.Proposal{{Kind: model.ActBlockIP, Target: "198.51.100.90", TTL: time.Hour, Reason: "x"},
			{Kind: model.ActBlockIP, Target: "192.0.2.99", TTL: time.Hour, Reason: "off incident"}}}
	if err := e.ApplyAssessment(ctx, inc, as, "agent:investigate", ev.Hash); err != nil {
		t.Fatal(err)
	}
	ds, _ := st.FindDecisions(ctx, store.DecisionFilter{IncidentID: inc.ID})
	if len(ds) != 1 || ds[0].By != "agent:investigate" {
		t.Fatalf("decision log %+v", ds)
	}
	acts, _ := st.FindActions(ctx, store.ActionFilter{IncidentID: inc.ID})
	for _, a := range acts {
		if a.Action.By == "agent:investigate" && (a.Action.Status != model.ActionPending || a.Action.Target != "198.51.100.90") {
			t.Fatalf("agent action %+v", a.Action)
		}
		if a.Action.Target == "192.0.2.99" {
			t.Fatal("an off-incident proposal reached the queue")
		}
	}
}
