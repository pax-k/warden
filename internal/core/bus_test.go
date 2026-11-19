package core

import (
	"context"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

func TestBusFanOutAndLag(t *testing.T) {
	b := newBus()
	fast, cancelFast := b.Subscribe(64)
	slow, cancelSlow := b.Subscribe(4)
	defer cancelFast()
	for i := range 20 {
		b.Publish(Update{Type: UpdateEvent, Data: i})
	}
	if len(fast) != 20 {
		t.Fatalf("fast subscriber got %d updates, want 20", len(fast))
	}
	// The slow subscriber kept what fit and must learn that it missed some.
	var got []Update
	for len(slow) > 0 {
		got = append(got, <-slow)
	}
	if len(got) == 0 || len(got) >= 20 {
		t.Fatalf("slow subscriber got %d updates", len(got))
	}
	if lost := b.Lost(); lost != uint64(20-len(got)) {
		t.Fatalf("lost = %d, want %d", lost, 20-len(got))
	}
	b.Publish(Update{Type: UpdateAction})
	if u := <-slow; u.Type != UpdateLagged {
		t.Fatalf("want lagged marker first, got %q", u.Type)
	}
	if u := <-slow; u.Type != UpdateAction {
		t.Fatalf("want the new update after the marker, got %q", u.Type)
	}
	cancelSlow()
	cancelSlow() // idempotent
	if _, ok := <-slow; ok {
		t.Fatal("channel should be closed after cancel")
	}
	if b.Subscribers() != 1 {
		t.Fatalf("subscribers = %d, want 1", b.Subscribers())
	}
	b.Publish(Update{Type: UpdateEvent}) // must not panic on the closed subscriber
}

func TestEnginePublishes(t *testing.T) {
	ctx := context.Background()
	e, _, _ := newTestEngine(t, cfgYAML)
	ch, cancel := e.Bus().Subscribe(64)
	defer cancel()

	bruteforce(ctx, e, "198.51.100.9", 4)
	seen := map[string]int{}
	var pending model.Action
	drain := func() {
		for {
			select {
			case u := <-ch:
				seen[u.Type]++
				if a, ok := u.Data.(model.Action); ok {
					pending = a
				}
			case <-time.After(50 * time.Millisecond):
				return
			}
		}
	}
	drain()
	if seen[UpdateEvent] != 4 || seen[UpdateIncident] == 0 || seen[UpdateAction] != 1 {
		t.Fatalf("updates after bruteforce: %v", seen)
	}
	if pending.Status != model.ActionPending {
		t.Fatalf("published action status = %q, want pending", pending.Status)
	}
	if _, err := e.Approve(ctx, pending.ID); err != nil {
		t.Fatal(err)
	}
	drain()
	if pending.Status != model.ActionApplied {
		t.Fatalf("after approve, published status = %q", pending.Status)
	}
	if _, err := e.Unban(ctx, "198.51.100.9"); err != nil {
		t.Fatal(err)
	}
	drain()
	if pending.Status != model.ActionReverted {
		t.Fatalf("after unban, published status = %q", pending.Status)
	}
}
