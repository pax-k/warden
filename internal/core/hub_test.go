package core

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// A ban shared through the hub waits for this host's operator, holds no
// target against this host's own rules, and a withdrawal sends no
// rejection feedback (W2).
func TestHubProposals(t *testing.T) {
	ctx := context.Background()
	e, st, act := newTestEngine(t, strings.Replace(cfgYAML, "  default: ask\n", "  default: ask\n  rules: [{match: {by: \"rule:*\"}, decide: auto}]\n", 1))
	var feedback int
	e.feedbackHook = func(model.ReportKind, []model.Action) { feedback++ }

	row, err := e.Propose(ctx, model.Proposal{Kind: model.ActBlockIP, Target: "198.51.100.7", TTL: time.Hour, By: "hub:web1", Reason: "approved on web1 by web:alice"}, "")
	if err != nil || row.Action.Status != model.ActionPending {
		t.Fatalf("hub proposal: %v %+v", err, row)
	}
	// The same address attacks this host: its rule bans it at once.
	bruteforce(ctx, e, "198.51.100.7", 4)
	if _, ok := act.Active()["198.51.100.7"]; !ok {
		t.Fatal("a pending hub ask held the target against the local rule")
	}
	got, err := e.Withdraw(ctx, row.Action.ID, "withdrawn at web1")
	if err != nil || got.Status != model.ActionRejected {
		t.Fatalf("withdraw: %v %+v", err, got)
	}
	if feedback != 0 {
		t.Fatal("a withdrawal sent rejection feedback")
	}
	if _, err := e.Withdraw(ctx, row.Action.ID, "again"); err != ErrNotPending {
		t.Fatalf("second withdraw: %v", err)
	}
	r, _ := st.GetActionRow(ctx, row.Action.ID)
	if !strings.Contains(r.Decision, "withdrawn at web1") {
		t.Fatalf("reason %q", r.Decision)
	}
}
