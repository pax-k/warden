package core

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

func TestLabel(t *testing.T) {
	e, st, _ := newTestEngine(t, cfgYAML)
	ctx := context.Background()
	now := e.Now()
	inc := &model.Incident{ID: "inc1", Key: "src_ip:198.51.100.7", State: model.IncidentOpen, Opened: now, Updated: now}
	if err := st.SaveIncident(ctx, inc); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDecision(ctx, store.DecisionRecord{ID: "dec1", IncidentID: "inc1", Time: now, By: "analyst:test", Verdict: "malicious"}); err != nil {
		t.Fatal(err)
	}
	act := model.Action{ID: "act1", Kind: model.ActBlockIP, Target: "198.51.100.7", TTL: time.Hour, By: "rule:x", Status: model.ActionPending, Created: now}
	if err := st.SaveAction(ctx, act, "ask", nil); err != nil {
		t.Fatal(err)
	}

	web := WithActor(ctx, "web")
	tests := []struct {
		name, id, label string
		ctx             context.Context
		want            error // nil: stored
		field           func(store.DecisionLabel) string
	}{
		{"incident malicious", "inc1", "malicious", web, nil, func(l store.DecisionLabel) string { return l.IncidentID }},
		{"incident benign, any case", "inc1", " Benign ", ctx, nil, func(l store.DecisionLabel) string { return l.IncidentID }},
		{"assessment confirm", "dec1", "confirm", web, nil, func(l store.DecisionLabel) string { return l.DecisionID }},
		{"action reject", "act1", "reject", web, nil, func(l store.DecisionLabel) string { return l.ActionID }},
		{"confirm on an incident", "inc1", "confirm", web, ErrInvalid, nil},
		{"malicious on an assessment", "dec1", "malicious", web, ErrInvalid, nil},
		{"benign on an action", "act1", "benign", web, ErrInvalid, nil},
		{"unknown label", "inc1", "maybe", web, ErrInvalid, nil},
		{"no id", " ", "benign", web, ErrInvalid, nil},
		{"unknown id", "nope", "benign", web, store.ErrNotFound, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, err := e.Label(tt.ctx, tt.id, tt.label, "")
			if tt.want != nil {
				if !errors.Is(err, tt.want) {
					t.Fatalf("want %v, got %v", tt.want, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if l.ID == 0 || tt.field(l) != strings.TrimSpace(tt.id) || l.Label != strings.ToLower(strings.TrimSpace(tt.label)) || l.Time.IsZero() {
				t.Fatalf("label: %+v", l)
			}
			if want := Actor(tt.ctx); l.Actor != want {
				t.Fatalf("actor = %q, want %q", l.Actor, want)
			}
		})
	}

	// The decision log shows each label with its actor.
	ds, err := st.FindDecisions(ctx, store.DecisionFilter{IncidentID: "inc1"})
	if err != nil || len(ds) != 1 {
		t.Fatalf("decision log: %v %v", ds, err)
	}
	var got []string
	for _, l := range ds[0].Labels {
		got = append(got, l.Label+"/"+l.Actor)
	}
	if strings.Join(got, ",") != "malicious/web,benign/operator,confirm/web" {
		t.Fatalf("decision log labels = %v", got)
	}

	// Notes are one line and capped.
	l, err := e.Label(web, "inc1", "benign", "  scanner\u202e we run\n\x1b[31m"+strings.Repeat("x", 600))
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(l.Note, "\n\x1b\u202e") || len([]rune(l.Note)) != maxLabelNote || !strings.HasPrefix(l.Note, "scanner we run") {
		t.Fatalf("note = %q", l.Note)
	}
}

func TestActorInDecisionReason(t *testing.T) {
	e, st, _ := newTestEngine(t, cfgYAML)
	ctx := context.Background()
	now := e.Now()
	for _, id := range []string{"a1", "a2"} {
		a := model.Action{ID: id, Kind: model.ActBlockIP, Target: "198.51.100.8", TTL: time.Hour, By: "rule:x", Status: model.ActionPending, Created: now}
		if err := st.SaveAction(ctx, a, "ask", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.Reject(WithActor(ctx, "ctl:alice"), "a1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Approve(ctx, "a2"); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"a1": "rejected by ctl:alice", "a2": "approved by operator"} {
		r, err := st.GetActionRow(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(r.Decision, want) {
			t.Errorf("%s decision = %q, want it to contain %q", id, r.Decision, want)
		}
	}
	if _, err := e.Unban(WithActor(ctx, "web"), "198.51.100.8"); err != nil {
		t.Fatal(err)
	}
	if r, _ := st.GetActionRow(ctx, "a2"); !strings.Contains(r.Decision, "reverted by web") {
		t.Errorf("unban decision = %q", r.Decision)
	}
}
