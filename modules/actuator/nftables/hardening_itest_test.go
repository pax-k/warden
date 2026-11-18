//go:build linux && itest

package nftables

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func itestActuator(t *testing.T) *Actuator {
	t.Helper()
	a := &Actuator{}
	if err := a.Provision(context.Background(), module.Deps{}, yamlCfg(t, "table: warden_itest")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", "warden_itest").Run() })
	return a
}

// TestReconcileManyBans: a reconcile with tens of thousands of bans used to
// go out as one netlink message, which the kernel drops without an error.
// Bans are now chunked and read back.
func TestReconcileManyBans(t *testing.T) {
	ctx := context.Background()
	a := itestActuator(t)
	var active []model.Receipt
	exp := time.Now().Add(time.Hour)
	for i := 0; i < 20000; i++ {
		active = append(active, model.Receipt{Kind: model.ActBlockIP, Target: fmt.Sprintf("11.%d.%d.1", i>>8, i&0xff), Expires: exp})
	}
	active = append(active, active[0]) // a duplicate must not fail the batch
	if err := a.Reconcile(ctx, active); err != nil {
		t.Fatal(err)
	}
	if n := elemCount(t, "blocked4"); n != 20000 {
		t.Fatalf("blocked4 holds %d elements, want 20000", n)
	}
}

// TestRefreshKeepsBan: re-applying a ban refreshes its timeout in one batch,
// so the address is never unbanned in between.
func TestRefreshKeepsBan(t *testing.T) {
	ctx := context.Background()
	a := itestActuator(t)
	if err := a.Reconcile(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(ctx, model.Action{ID: "r1", Kind: model.ActBlockIP, Target: "198.51.100.9", TTL: 3 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(ctx, model.Action{ID: "r2", Kind: model.ActBlockIP, Target: "198.51.100.9", TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(4 * time.Second)
	if !strings.Contains(nftSet(t, "blocked4"), "198.51.100.9") {
		t.Fatal("refresh did not extend the timeout")
	}
}

// TestFlushFeeds: a restarted enforcer empties feed sets (it no longer knows
// when they expire) and keeps bans.
func TestFlushFeeds(t *testing.T) {
	ctx := context.Background()
	a := itestActuator(t)
	ban := model.Receipt{Kind: model.ActBlockIP, Target: "198.51.100.5", Expires: time.Now().Add(time.Hour)}
	if err := a.Reconcile(ctx, []model.Receipt{ban}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(ctx, setAction("f1", "drop", "203.0.113.0/24")); err != nil {
		t.Fatal(err)
	}
	// A new process: fresh actuator, same kernel table.
	b := &Actuator{}
	if err := b.Provision(ctx, module.Deps{}, yamlCfg(t, "table: warden_itest")); err != nil {
		t.Fatal(err)
	}
	if err := b.FlushFeeds(ctx); err != nil {
		t.Fatal(err)
	}
	if n := elemCount(t, "feeds4"); n != 0 {
		t.Fatalf("feeds4 holds %d elements after flush", n)
	}
	if !strings.Contains(nftSet(t, "blocked4"), "198.51.100.5") {
		t.Fatal("flush removed a ban")
	}
}
