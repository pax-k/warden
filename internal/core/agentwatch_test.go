package core

import (
	"context"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// The agent's watches are tagged, expire after 7 days (30 at most), are
// capped by agent.max_watches, and stop when they expire.
func TestAgentWatches(t *testing.T) {
	ctx := context.Background()
	e, st, _ := newTestEngine(t, cfgYAML+"agent: {max_watches: 2}\n")
	q := store.WatchQuery{User: "root"}
	w, err := e.CreateWatch(ctx, store.Watch{Name: "root logins", Query: q, Window: time.Hour, Threshold: 1, By: "agent:compromise"})
	if err != nil {
		t.Fatal(err)
	}
	if w.Tag != "agent" || w.Expires == nil || w.Expires.Sub(w.Created) != 7*24*time.Hour {
		t.Fatalf("agent watch %+v", w)
	}
	long := time.Now().Add(90 * 24 * time.Hour)
	w2, err := e.CreateWatch(ctx, store.Watch{Name: "long", Query: q, Window: time.Hour, Threshold: 1, By: "agent:compromise", Expires: &long})
	if err != nil || w2.Expires.Sub(w2.Created) != 30*24*time.Hour {
		t.Fatalf("ttl cap: %+v %v", w2, err)
	}
	if _, err := e.CreateWatch(ctx, store.Watch{Name: "third", Query: q, Window: time.Hour, Threshold: 1, By: "agent:compromise"}); err == nil {
		t.Fatal("agent.max_watches not enforced")
	}
	op, err := e.CreateWatch(ctx, store.Watch{Name: "operator", Query: q, Window: time.Hour, Threshold: 1})
	if err != nil || op.Expires != nil || op.Tag != "" {
		t.Fatalf("operator watch %+v %v", op, err)
	}
	e.evalWatches(ctx, w.Expires.Add(time.Minute))
	got, _ := st.GetWatch(ctx, w.ID)
	if got.Enabled || e.Metrics.Get("warden_watches_expired_total") != 1 { // the 30-day one runs on
		t.Fatalf("expired watch still on: %+v (expired %d)", got, e.Metrics.Get("warden_watches_expired_total"))
	}
	if still, _ := st.GetWatch(ctx, op.ID); !still.Enabled {
		t.Fatal("the operator's watch was stopped")
	}
}

// The signal hook sees signals with their incident.
func TestSignalHook(t *testing.T) {
	ctx := context.Background()
	e, _, _ := newTestEngine(t, cfgYAML)
	var rules []string
	e.SetSignalHook(func(id, key string, s model.Signal) {
		if id == "" || key == "" {
			t.Errorf("hook without incident: %q %q", id, key)
		}
		rules = append(rules, s.RuleID)
	})
	bruteforce(ctx, e, "198.51.100.120", 4)
	if len(rules) == 0 || rules[0] != "ssh-bruteforce" {
		t.Fatalf("hook saw %v", rules)
	}
	if _, err := e.AuditOne(ctx, "auditor.nope"); err == nil {
		t.Fatal("unknown auditor accepted")
	}
}

// The feedback hook sees an operator's reject.
func TestFeedbackHook(t *testing.T) {
	ctx := context.Background()
	e, st, _ := newTestEngine(t, cfgYAML)
	var got []model.ReportKind
	e.SetFeedbackHook(func(k model.ReportKind, acts []model.Action) {
		if len(acts) == 0 {
			t.Error("hook without actions")
		}
		got = append(got, k)
	})
	bruteforce(ctx, e, "198.51.100.130", 4)
	rows, _ := st.FindActions(ctx, store.ActionFilter{Status: model.ActionPending, Target: "198.51.100.130"})
	if len(rows) == 0 {
		t.Fatal("no pending proposal")
	}
	if _, err := e.Reject(ctx, rows[0].Action.ID); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != model.ReportRejected {
		t.Fatalf("hook saw %v", got)
	}
}
