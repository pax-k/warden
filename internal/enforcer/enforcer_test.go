package enforcer

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pax-k/warden/modules/actuator/dryrun"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func TestSocketRoundTrip(t *testing.T) {
	// unix socket paths are limited to ~104 bytes on macOS; keep it short.
	dir, err := os.MkdirTemp("", "wen")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "e.sock")

	act := dryrun.New()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	_ = act.Provision(context.Background(), module.Deps{Clock: clk, Log: slog.Default()}, module.EmptyConfig{})
	local, err := NewLocal([]module.Actuator{act}, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, 0, clk, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := Listen(sock, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&Server{Local: local, Log: slog.Default()}).Serve(ctx, ln)

	c := &Client{Path: sock}
	if err := c.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	r, err := c.Apply(ctx, model.Action{ID: "a1", Kind: model.ActBlockIP, Target: "198.51.100.1", TTL: time.Hour})
	if err != nil || r.Target != "198.51.100.1" {
		t.Fatalf("apply: %v %+v", err, r)
	}
	if _, ok := act.Active()["198.51.100.1"]; !ok {
		t.Fatal("actuator did not receive the block")
	}

	// Enforcer re-checks never_touch even if the daemon is compromised.
	for _, bad := range []model.Action{
		{ID: "a2", Kind: model.ActBlockIP, Target: "10.1.1.1", TTL: time.Hour},
		{ID: "a3", Kind: model.ActBlockIP, Target: "127.0.0.1", TTL: time.Hour},
		{ID: "a4", Kind: model.ActBlockIP, Target: "198.51.100.2", TTL: 0},
		{ID: "a5", Kind: model.ActBlockIP, Target: "198.51.100.2", TTL: 365 * 24 * time.Hour},
		{ID: "a6", Kind: "exec", Target: "rm -rf /"},
	} {
		if _, err := c.Apply(ctx, bad); err == nil {
			t.Fatalf("expected refusal for %+v", bad)
		}
	}
	if _, err := local.Apply(ctx, model.Action{Kind: model.ActBlockIP, Target: "10.0.0.1", TTL: time.Hour}); !errors.Is(err, ErrRefused) {
		t.Fatalf("want ErrRefused, got %v", err)
	}

	if err := c.Revert(ctx, r); err != nil {
		t.Fatal(err)
	}
	if len(act.Active()) != 0 {
		t.Fatal("revert did not remove block")
	}

	// Reconcile restores only unexpired, valid receipts.
	err = c.Reconcile(ctx, []model.Receipt{
		{Kind: model.ActBlockIP, Target: "198.51.100.5", Expires: clk.Now().Add(time.Hour)},
		{Kind: model.ActBlockIP, Target: "198.51.100.6", Expires: clk.Now().Add(-time.Hour)},
		{Kind: model.ActBlockIP, Target: "10.0.0.9", Expires: clk.Now().Add(time.Hour)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if a := act.Active(); len(a) != 1 || a["198.51.100.5"].IsZero() {
		t.Fatalf("reconcile result: %v", a)
	}
}

func TestSetLimits(t *testing.T) {
	ctx := context.Background()
	act := dryrun.New()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	_ = act.Provision(ctx, module.Deps{Clock: clk, Log: slog.Default()}, module.EmptyConfig{})
	l, _ := NewLocal([]module.Actuator{act}, nil, 0, clk, slog.Default())
	a := model.Action{Kind: model.ActBlockIP, Target: "198.51.100.40", TTL: time.Hour}
	if _, err := l.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	l.SetLimits([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, 30*time.Minute)
	if _, err := l.Apply(ctx, a); !errors.Is(err, ErrRefused) {
		t.Fatalf("newly protected address must be refused, got %v", err)
	}
	a.Target = "203.0.113.1"
	if _, err := l.Apply(ctx, a); !errors.Is(err, ErrRefused) {
		t.Fatalf("ttl above the new cap must be refused, got %v", err)
	}
	if _, err := l.Apply(ctx, model.Action{Kind: model.ActBlockIP, Target: "127.0.0.1", TTL: time.Minute}); !errors.Is(err, ErrRefused) {
		t.Fatal("loopback must stay protected after reload")
	}
}
