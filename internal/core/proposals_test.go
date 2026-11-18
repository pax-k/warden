package core

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/pkg/model"
)

// Only the first part of a key is trusted: later parts may follow a field
// the attacker writes (a user name holding "x|src_ip:203.0.113.7").
func TestIncidentAddrs(t *testing.T) {
	inc := &model.Incident{
		Key: "src_ip:198.51.100.7|user:x|src_ip:203.0.113.7",
		Signals: []model.Signal{
			{Key: "src_ip:198.51.100.8"},
			{Key: "user:root|src_ip:203.0.113.9"},
			{Key: "src_ip:::ffff:198.51.100.10"},
		},
	}
	got := incidentAddrs(inc)
	for ip, want := range map[string]bool{
		"198.51.100.7": true, "198.51.100.8": true, "198.51.100.10": true,
		"203.0.113.7": false, "203.0.113.9": false,
	} {
		if p := (model.Proposal{Kind: model.ActBlockIP, Target: ip}); proposalOnIncident(p, inc) != want {
			t.Errorf("%s: on incident = %v, want %v (have %v)", ip, !want, want, got)
		}
	}
	if proposalOnIncident(model.Proposal{Kind: model.ActBlockIP, Target: "198.51.100.7"}, nil) {
		t.Error("no incident: nothing is on it")
	}
}

// A pending ban is judged again at approval: an address added to
// never_touch since it was proposed is refused, and the action fails.
func TestApproveRechecksNeverTouch(t *testing.T) {
	ctx := context.Background()
	e, st, act := newTestEngine(t, cfgYAML)
	bruteforce(ctx, e, "198.51.100.7", 4)
	pending, _ := st.ListActions(ctx, model.ActionPending, 10)
	if len(pending) != 1 {
		t.Fatalf("want 1 pending action, got %d", len(pending))
	}
	nc, err := config.Parse([]byte(strings.Replace(cfgYAML, "  mode: enforce\n", "  mode: enforce\n  never_touch: [198.51.100.0/24]\n", 1)))
	if err != nil {
		t.Fatal(err)
	}
	e.ReloadPolicy(nc.Policy)
	a, err := e.Approve(ctx, pending[0].ID)
	if !errors.Is(err, ErrRefusedNow) || a.Status != model.ActionFailed {
		t.Fatalf("approve after never_touch grew: %v %+v", err, a)
	}
	if len(act.Active()) != 0 {
		t.Fatal("a protected address was banned")
	}
	if rows, _ := st.ListActions(ctx, model.ActionFailed, 10); len(rows) != 1 {
		t.Fatalf("want the action marked failed, got %d failed", len(rows))
	}
}

// The chat agent may cite an incident; the ban must be on its source.
func TestChatProposalMustMatchIncident(t *testing.T) {
	ctx := context.Background()
	e, st, _ := newTestEngine(t, cfgYAML)
	bruteforce(ctx, e, "198.51.100.7", 4)
	incs, err := st.ListIncidents(ctx, "", time.Time{}, 10)
	if err != nil || len(incs) == 0 {
		t.Fatalf("no incident: %v", err)
	}
	p := model.Proposal{Kind: model.ActBlockIP, Target: "203.0.113.50", TTL: time.Hour, Reason: "the logs say so", By: "chat:test"}
	if _, err := e.Propose(ctx, p, incs[0].ID); !errors.Is(err, ErrOffIncident) {
		t.Fatalf("off-incident chat proposal: %v", err)
	}
	// Without an incident the operator-driven chat path is unchanged.
	if _, err := e.Propose(ctx, p, ""); err != nil {
		t.Fatalf("chat proposal without an incident: %v", err)
	}
}
