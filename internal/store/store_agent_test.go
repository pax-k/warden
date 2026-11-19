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

func TestFollowupsAndWatchTTL(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	t0 := time.Unix(1_800_000_000, 0).UTC()
	for i, due := range []time.Time{t0.Add(time.Minute), t0.Add(time.Hour)} {
		if err := s.SaveFollowup(ctx, AgentFollowup{ID: string(rune('a' + i)), Job: "investigate", Ref: "inc1", Depth: 1, Due: due, Created: t0}); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := s.CountFollowups(ctx, "inc1"); n != 2 {
		t.Fatalf("count %d", n)
	}
	due, _ := s.DueFollowups(ctx, t0.Add(10*time.Minute), 0)
	if len(due) != 1 || due[0].ID != "a" || due[0].Depth != 1 {
		t.Fatalf("due %+v", due)
	}
	_ = s.MarkFollowupDone(ctx, "a")
	if due, _ := s.DueFollowups(ctx, t0.Add(2*time.Hour), 0); len(due) != 1 || due[0].ID != "b" {
		t.Fatalf("after done %+v", due)
	}
	exp := t0.Add(7 * 24 * time.Hour)
	if err := s.SaveWatch(ctx, Watch{ID: "w1", Name: "n", Query: WatchQuery{User: "root"}, Window: time.Hour, Threshold: 1, Enabled: true, By: "agent:compromise", Created: t0, Expires: &exp, Tag: "agent"}); err != nil {
		t.Fatal(err)
	}
	w, err := s.GetWatch(ctx, "w1")
	if err != nil || w.Expires == nil || !w.Expires.Equal(exp) || w.Tag != "agent" {
		t.Fatalf("watch %+v %v", w, err)
	}
}
