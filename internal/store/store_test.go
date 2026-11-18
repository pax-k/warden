package store

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func TestStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "w.db"), Options{Lossless: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	ip := netip.MustParseAddr("198.51.100.9")
	for i := range 3 {
		s.AppendEvent(model.Event{ID: model.NewID(now), Time: now.Add(time.Duration(i) * time.Second), Source: "auth", Kind: model.KindAuthFail, SrcIP: ip, User: "root", Raw: "x"})
	}
	s.Flush()
	evs, err := s.QueryEvents(ctx, module.EventQuery{SrcIP: ip.String()})
	if err != nil || len(evs) != 3 {
		t.Fatalf("events: %v %d", err, len(evs))
	}

	inc := &model.Incident{ID: model.NewID(now), Key: "ip:" + ip.String(), Opened: now, Updated: now, Severity: model.SevHigh, State: model.IncidentOpen}
	if err := s.SaveIncident(ctx, inc); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetIncident(ctx, inc.ID)
	if err != nil || got.Key != inc.Key {
		t.Fatalf("incident: %v %+v", err, got)
	}

	a := model.Action{ID: model.NewID(now), Kind: model.ActBlockIP, Target: ip.String(), TTL: time.Hour, Status: model.ActionApplied, Created: now}
	r := &model.Receipt{ActionID: a.ID, Kind: a.Kind, Target: a.Target, Applied: now, Expires: now.Add(time.Hour)}
	if err := s.SaveAction(ctx, a, "rule 0", r); err != nil {
		t.Fatal(err)
	}
	// A later save with a new decision replaces it (approve, retry outcome…).
	a2 := a
	a2.Status = model.ActionApplied
	if err := s.SaveAction(ctx, a2, "rule 0; approved by operator", nil); err != nil {
		t.Fatal(err)
	}
	if _, rec, _ := s.GetAction(ctx, a.ID); rec == nil {
		t.Fatal("receipt lost on update")
	}
	if rows, _ := s.ListActions(ctx, "", 10); rows[0].Decision != "rule 0; approved by operator" {
		t.Fatalf("decision not updated: %q", rows[0].Decision)
	}
	if rs, _ := s.ActiveReceipts(ctx, now); len(rs) != 1 {
		t.Fatalf("want 1 active receipt, got %d", len(rs))
	}
	if n, _ := s.Offenses(ctx, model.ActBlockIP, ip.String(), false); n != 1 {
		t.Fatalf("offenses = %d", n)
	}
	dr := model.Action{ID: model.NewID(now), Kind: model.ActBlockIP, Target: ip.String(), TTL: time.Hour, Status: model.ActionDryRun, Created: now}
	if err := s.SaveAction(ctx, dr, "dryrun", nil); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.Offenses(ctx, model.ActBlockIP, ip.String(), false); n != 1 {
		t.Fatalf("dry-run must not count when excluded, offenses = %d", n)
	}
	if n, _ := s.Offenses(ctx, model.ActBlockIP, ip.String(), true); n != 2 {
		t.Fatalf("dry-run must count when included, offenses = %d", n)
	}
	if n, _ := s.ExpireActions(ctx, now.Add(2*time.Hour)); n != 1 {
		t.Fatalf("expired = %d", n)
	}
	if rs, _ := s.ActiveReceipts(ctx, now); len(rs) != 0 {
		t.Fatal("receipt should be expired")
	}

	if err := s.SetState(ctx, "k", "v"); err != nil {
		t.Fatal(err)
	}
	if v, ok, _ := s.GetState(ctx, "k"); !ok || v != "v" {
		t.Fatal("state round trip")
	}
}

func TestFlushAfterCloseReturns(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "w.db"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	done := make(chan struct{})
	go func() { s.Flush(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Flush blocked after Close")
	}
}
