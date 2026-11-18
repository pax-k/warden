package core

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// slowEnforcer blocks in Apply until released, like an enforcer stuck on a
// large nftables set.
type slowEnforcer struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *slowEnforcer) Apply(_ context.Context, a model.Action) (model.Receipt, error) {
	s.once.Do(func() { close(s.entered) })
	<-s.release
	return model.Receipt{ActionID: a.ID, Kind: a.Kind, Target: a.Target, Applied: time.Now(), Expires: time.Now().Add(a.TTL)}, nil
}
func (s *slowEnforcer) Revert(context.Context, model.Receipt) error      { return nil }
func (s *slowEnforcer) Reconcile(context.Context, []model.Receipt) error { return nil }

// The rate limit counts automatic actions within RateLimit.Per, in memory.
func TestRecentAutoWindow(t *testing.T) {
	e, _, _ := newTestEngine(t, cfgYAML)
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	per := e.pol.RateLimit.Per
	e.noteAutoLocked(now.Add(-per - time.Minute)) // outside the window
	e.noteAutoLocked(now.Add(-per / 2))
	e.noteAutoLocked(now)
	if n := e.recentAutoLocked(now); n != 2 {
		t.Fatalf("recent = %d, want 2", n)
	}
	if n := e.recentAutoLocked(now.Add(per)); n != 1 {
		t.Fatalf("later = %d, want 1", n)
	}
}

// While the enforcer is slow to apply an automatic ban, the engine lock is
// free: status, approvals and the metrics gauges still answer.
func TestApplyDoesNotHoldEngineLock(t *testing.T) {
	ctx := context.Background()
	yaml := strings.Replace(cfgYAML, "  default: ask\n", "  default: auto\n", 1)
	cfg, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"), store.Options{Lossless: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	enf := &slowEnforcer{entered: make(chan struct{}), release: make(chan struct{})}
	e, err := New(ctx, cfg, Options{Store: st, Enforcer: enf, Sources: []NamedSource{}})
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		bruteforce(ctx, e, "198.51.100.7", 4)
		close(done)
	}()
	select {
	case <-enf.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no automatic action reached the enforcer")
	}

	statusDone := make(chan error, 1)
	go func() { _, err := e.Status(ctx); statusDone <- err }()
	select {
	case err := <-statusDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Status blocked while the enforcer was applying")
	}

	close(enf.release)
	<-done
	rows, _ := st.ListActions(ctx, model.ActionApplied, 10)
	if len(rows) != 1 || rows[0].Target != "198.51.100.7" {
		t.Fatalf("applied actions: %+v", rows)
	}
	// The reservation made while applying kept a duplicate from being
	// decided again; afterwards the ban's own expiry holds it.
	bruteforce(ctx, e, "198.51.100.7", 4)
	if rows, _ := st.ListActions(ctx, "", 10); len(rows) != 1 {
		t.Fatalf("duplicate action decided: %d rows", len(rows))
	}
}
