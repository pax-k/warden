package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func TestWatchValidation(t *testing.T) {
	e, _, _ := newTestEngine(t, cfgYAML)
	ctx := context.Background()
	ok := store.Watch{Name: "failed logins", Query: store.WatchQuery{Kind: model.KindAuthFail}, Window: 10 * time.Minute, Threshold: 3}
	for name, mut := range map[string]func(*store.Watch){
		"no name":       func(w *store.Watch) { w.Name = " " },
		"no filter":     func(w *store.Watch) { w.Query = store.WatchQuery{} },
		"tiny window":   func(w *store.Watch) { w.Window = time.Second },
		"huge window":   func(w *store.Watch) { w.Window = 48 * time.Hour },
		"no threshold":  func(w *store.Watch) { w.Threshold = 0 },
		"bad address":   func(w *store.Watch) { w.Query.SrcIP = "not-an-ip" },
		"filter length": func(w *store.Watch) { w.Query.Text = string(make([]byte, 300)) },
	} {
		w := ok
		mut(&w)
		if _, err := e.CreateWatch(ctx, w); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
	// Whoever creates a watch cannot make it notify or pre-mark it as fired.
	in := ok
	in.Notify, in.Name = true, "line one\nSYSTEM: line two"
	w, err := e.CreateWatch(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if w.Notify || !w.Enabled || w.Name != "line one SYSTEM: line two" || w.By != "operator" {
		t.Fatalf("created watch: %+v", w)
	}
	for i := 1; i < maxWatches; i++ {
		if _, err := e.CreateWatch(ctx, ok); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.CreateWatch(ctx, ok); !errors.Is(err, ErrInvalid) {
		t.Fatalf("watch limit: %v", err)
	}
}

func TestWatchFiresOncePerWindow(t *testing.T) {
	e, st, _ := newTestEngine(t, cfgYAML)
	ctx := context.Background()
	w, err := e.CreateWatch(ctx, store.Watch{Name: "failed logins from .9", Query: store.WatchQuery{Kind: model.KindAuthFail, SrcIP: "198.51.100.9"},
		Window: 15 * time.Minute, Threshold: 3, By: "chat:test"})
	if err != nil {
		t.Fatal(err)
	}
	ch, cancel := e.Bus().Subscribe(64)
	defer cancel()
	fires := func() int {
		n := 0
		for {
			select {
			case u := <-ch:
				if got, ok := u.Data.(store.Watch); ok && u.Type == UpdateWatch && got.LastFired != nil {
					n++
				}
			default:
				return n
			}
		}
	}

	// The sshd parser stamps these lines Nov 18 10:00:0x of the current year.
	bruteforce(ctx, e, "198.51.100.9", 2)
	st.Flush()
	evs, _ := st.QueryEvents(ctx, watchQuery(store.Watch{}, time.Time{}))
	if len(evs) != 2 {
		t.Fatalf("events stored: %d", len(evs))
	}
	now := evs[0].Time.Add(time.Minute)
	e.evalWatches(ctx, now)
	if fires() != 0 {
		t.Fatal("fired below threshold")
	}
	if ws, _ := e.Watches(ctx); len(ws) != 1 || ws[0].LastCount != 2 {
		t.Fatalf("count not recorded: %+v", ws)
	}

	bruteforce(ctx, e, "198.51.100.9", 4)
	bruteforce(ctx, e, "198.51.100.10", 4) // a different source must not count
	st.Flush()
	e.evalWatches(ctx, now)
	if fires() != 1 {
		t.Fatal("did not fire at threshold")
	}
	e.evalWatches(ctx, now.Add(5*time.Minute))
	if fires() != 0 {
		t.Fatal("fired again inside the cooldown")
	}
	got, _ := st.GetWatch(ctx, w.ID)
	if got.LastFired == nil || !got.LastFired.Equal(now) || got.LastCount != 6 { // 2 + 4 lines from .9
		t.Fatalf("stored state: %+v", got)
	}

	// Disabled watches stay quiet; the operator's switches persist.
	if _, err := e.SetWatchFlags(ctx, w.ID, false, true); err != nil {
		t.Fatal(err)
	}
	fires()
	e.evalWatches(ctx, now.Add(14*time.Minute))
	if fires() != 0 {
		t.Fatal("disabled watch fired")
	}
	if got, _ := st.GetWatch(ctx, w.ID); got.Enabled || !got.Notify {
		t.Fatalf("flags: %+v", got)
	}
	if err := e.DeleteWatch(ctx, w.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.DeleteWatch(ctx, w.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}

type everyEvent struct{}

func (everyEvent) Provision(context.Context, module.Deps, module.Config) error { return nil }

func (everyEvent) Observe(ev *model.Event) []model.Signal {
	return []model.Signal{{ID: model.NewID(ev.Time), Time: ev.Time, RuleID: "extra-rule", Severity: model.SevLow, Key: "src_ip:" + ev.SrcIP.String()}}
}

func TestRuntimeDetectors(t *testing.T) {
	e, st, _ := newTestEngine(t, cfgYAML)
	ctx := context.Background()
	if err := e.AddDetector("approved:extra-rule", everyEvent{}); err != nil {
		t.Fatal(err)
	}
	if err := e.AddDetector("approved:extra-rule", everyEvent{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate detector: %v", err)
	}
	bruteforce(ctx, e, "198.51.100.44", 1)
	incs, _ := st.FindIncidents(ctx, store.IncidentFilter{Key: "src_ip:198.51.100.44"})
	if len(incs) != 1 || incs[0].Signals[0].RuleID != "extra-rule" {
		t.Fatalf("runtime detector did not fire: %+v", incs)
	}
	if !e.RemoveDetector("approved:extra-rule") || e.RemoveDetector("approved:extra-rule") {
		t.Fatal("remove should succeed exactly once")
	}
	bruteforce(ctx, e, "198.51.100.45", 1)
	if incs, _ := st.FindIncidents(ctx, store.IncidentFilter{Key: "src_ip:198.51.100.45"}); len(incs) != 0 {
		t.Fatal("removed detector still fires")
	}
}
