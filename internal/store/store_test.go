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

func TestActionQueries(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "w.db"), Options{Lossless: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	t0 := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	save := func(target string, st model.ActionStatus, at time.Time) {
		t.Helper()
		a := model.Action{ID: model.NewID(at), Kind: model.ActBlockIP, Target: target, TTL: time.Hour, Status: st, Created: at}
		if err := s.SaveAction(ctx, a, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	save("198.51.100.1", model.ActionPending, t0)
	save("198.51.100.2", model.ActionPending, t0.Add(2*time.Hour))
	save("198.51.100.1", model.ActionApplied, t0.Add(time.Hour))
	save("198.51.100.1", model.ActionApplied, t0.Add(3*time.Hour))
	save("198.51.100.3", model.ActionApplied, t0.Add(4*time.Hour))

	if rows, err := s.ActionsSince(ctx, model.ActionPending, t0.Add(time.Hour)); err != nil || len(rows) != 1 || rows[0].Target != "198.51.100.2" {
		t.Fatalf("ActionsSince: %v %+v", err, rows)
	}
	rows, err := s.ActionsFor(ctx, model.ActBlockIP, "198.51.100.1", model.ActionApplied)
	if err != nil || len(rows) != 2 || !rows[0].Created.Before(rows[1].Created) {
		t.Fatalf("ActionsFor: %v %+v", err, rows)
	}
	rows, total, err := s.ActionsBetween(ctx, t0.Add(time.Hour), t0.Add(4*time.Hour), 2)
	if err != nil || total != 4 || len(rows) != 2 || rows[0].Target != "198.51.100.3" {
		t.Fatalf("ActionsBetween: %v total=%d %+v", err, total, rows)
	}
	if rows, total, err := s.ActionsBetween(ctx, t0.Add(10*time.Hour), t0.Add(11*time.Hour), 2); err != nil || total != 0 || len(rows) != 0 {
		t.Fatalf("ActionsBetween (empty): %v total=%d %+v", err, total, rows)
	}

	for i, sev := range []model.Severity{model.SevHigh, model.SevHigh, model.SevLow} {
		at := t0.Add(time.Duration(i) * time.Hour)
		if err := s.SaveIncident(ctx, &model.Incident{ID: model.NewID(at), Key: "k", Opened: at, Updated: at, Severity: sev, State: model.IncidentOpen}); err != nil {
			t.Fatal(err)
		}
	}
	bySev, err := s.IncidentSeverities(ctx, t0.Add(time.Hour))
	if err != nil || len(bySev) != 2 || bySev[model.SevHigh] != 1 || bySev[model.SevLow] != 1 {
		t.Fatalf("IncidentSeverities: %v %v", err, bySev)
	}
}
