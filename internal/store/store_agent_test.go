package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAgentRunsAndItems(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	t0 := time.Unix(1_800_000_000, 0).UTC()
	r := AgentRun{ID: "r1", Job: "investigate", Ref: "inc1", Trigger: "incident", Status: RunRunning, Started: t0}
	if err := s.SaveRun(ctx, r); err != nil {
		t.Fatal(err)
	}
	fin := t0.Add(time.Minute)
	r.Status, r.TokensIn, r.TokensOut, r.Finished = RunDone, 100, 20, &fin
	r.Trace = []AgentTraceStep{{Tool: "query_events", OK: true, Summary: "3 events"}}
	if err := s.SaveRun(ctx, r); err != nil {
		t.Fatal(err)
	}
	got, err := s.Run(ctx, "r1")
	if err != nil || got.Status != RunDone || got.TokensIn != 100 || len(got.Trace) != 1 || got.Finished == nil || !got.Finished.Equal(fin) {
		t.Fatalf("run %+v %v", got, err)
	}
	if runs, _ := s.Runs(ctx, "briefing", 10); len(runs) != 0 {
		t.Fatalf("job filter: %v", runs)
	}
	if _, err := s.Run(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing run: %v", err)
	}

	it := AgentItem{ID: "i1", Kind: ItemCase, Job: "investigate", Ref: "inc1", Title: "Brute force", RunID: "r1", Created: t0, Updated: t0}
	if err := s.SaveItem(ctx, it); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ItemFor(ctx, "investigate", "inc1"); err != nil || got.ID != "i1" || got.State != ItemOpen || got.Priority != "normal" {
		t.Fatalf("item for %+v %v", got, err)
	}
	if err := s.DismissItem(ctx, "i1", "not relevant", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.DismissItem(ctx, "i1", "again", t0); err == nil {
		t.Fatal("dismissed twice")
	}
	if open, _ := s.Items(ctx, ItemOpen, 0); len(open) != 0 {
		t.Fatalf("open items %v", open)
	}
	if all, _ := s.Items(ctx, "", 0); len(all) != 1 || all[0].Reason != "not relevant" {
		t.Fatalf("items %v", all)
	}
	if _, err := s.ItemFor(ctx, "investigate", "inc1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("dismissed item still open: %v", err)
	}
}
