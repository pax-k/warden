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
		// A zone used to slip past never_touch: Prefix.Contains is false for
		// a zoned address, and the actuator drops the zone.
		{ID: "a7", Kind: model.ActBlockIP, Target: "::1%lo", TTL: time.Hour},
		{ID: "a8", Kind: model.ActBlockIP, Target: "2001:db8::5%x", TTL: time.Hour},
		{ID: "a9", Kind: model.ActBlockIP, Target: "fe80::1", TTL: time.Hour},
		{ID: "a10", Kind: model.ActBlockIP, Target: "169.254.169.254", TTL: time.Hour},
		{ID: "a11", Kind: model.ActBlockIP, Target: "224.0.0.1", TTL: time.Hour},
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

func feedAction(name string, prefixes ...string) model.Action {
	return model.Action{ID: "f-" + name, Kind: model.ActBlockSet, Target: name, TTL: time.Hour,
		Set: &model.SetSpec{Hash: "h", Count: len(prefixes), Prefixes: prefixes}}
}

// TestBlockSet: the enforcer re-checks feed sets on its own: never_touch by
// overlap (a set that would be cut again is refused), canonical prefixes, its
// own caps, and it removes a set whose time is up even without the daemon.
func TestBlockSet(t *testing.T) {
	ctx := context.Background()
	act := dryrun.New()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	_ = act.Provision(ctx, module.Deps{Clock: clk, Log: slog.Default()}, module.EmptyConfig{})
	l, _ := NewLocal([]module.Actuator{act}, []netip.Prefix{netip.MustParsePrefix("198.51.100.128/25")}, 0, clk, slog.Default())
	l.SetFeedCaps(FeedCaps{MaxSets: 2, MaxPrefixesPerSet: 3, MaxPrefixes: 4})

	for name, a := range map[string]model.Action{
		"overlaps never_touch": feedAction("drop", "198.51.100.0/24"),
		"overlaps loopback":    feedAction("drop", "127.0.0.0/7"),
		"not canonical":        feedAction("drop", "203.0.113.5/24"),
		"wrong count":          {Kind: model.ActBlockSet, Target: "drop", TTL: time.Hour, Set: &model.SetSpec{Count: 9, Prefixes: []string{"203.0.113.0/24"}}},
		"no prefixes":          {Kind: model.ActBlockSet, Target: "drop", TTL: time.Hour},
		"bad name":             feedAction("Drop List", "203.0.113.0/24"),
		"over per-set cap":     feedAction("drop", "203.0.113.0/26", "203.0.113.64/26", "203.0.113.128/26", "203.0.113.192/26"),
		"no ttl":               {Kind: model.ActBlockSet, Target: "drop", Set: &model.SetSpec{Count: 1, Prefixes: []string{"203.0.113.0/24"}}},
		"half of ipv4":         feedAction("drop", "128.0.0.0/1"),
		"everything":           feedAction("drop", "0.0.0.0/0"),
		"private range":        feedAction("drop", "10.0.0.0/8"),
		"link-local":           feedAction("drop", "169.254.0.0/16"),
		"v6 link-local":        feedAction("drop", "fe80::/10"),
		"wide v6":              feedAction("drop", "2000::/3"),
	} {
		if _, err := l.Apply(ctx, a); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: want refused, got %v", name, err)
		}
	}
	// The daemon's split result is accepted.
	if _, err := l.Apply(ctx, feedAction("drop", "198.51.100.0/25", "203.0.113.0/24")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Apply(ctx, feedAction("feodo", "192.0.2.1/32", "192.0.2.3/32")); err != nil {
		t.Fatal(err)
	}
	// Total cap (2 + 2 = 4) and set count (2) are reached.
	if _, err := l.Apply(ctx, feedAction("third", "192.0.2.9/32")); !errors.Is(err, ErrRefused) {
		t.Fatal("max_sets not enforced")
	}
	if _, err := l.Apply(ctx, feedAction("feodo", "192.0.2.1/32", "192.0.2.3/32", "192.0.2.5/32")); !errors.Is(err, ErrRefused) {
		t.Fatal("max_prefixes not enforced")
	}
	// Replacing a set with a smaller one fits.
	if _, err := l.Apply(ctx, feedAction("feodo", "192.0.2.1/32")); err != nil {
		t.Fatal(err)
	}
	// Time is up: Run's expiry removes both sets without the daemon.
	clk.Advance(2 * time.Hour)
	l.expireSets(ctx)
	if len(act.Active()) != 0 || len(l.sets) != 0 {
		t.Fatalf("expired sets remain: %v", act.Active())
	}
}

// kindActuator claims an action kind the enforcer has no checks for.
type kindActuator struct {
	module.Actuator
	kind model.ActionKind
}

func (a kindActuator) Kinds() []model.ActionKind { return []model.ActionKind{a.kind} }

func TestUncheckedKindRefused(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if _, err := NewLocal([]module.Actuator{kindActuator{kind: "kill_proc"}}, nil, 0, clk, slog.Default()); err == nil {
		t.Fatal("NewLocal accepted an actuator for a kind without enforcer checks")
	}
	l, err := NewLocal(nil, nil, 0, clk, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	// Even with an actuator wired in by hand, validate must refuse the kind.
	l.actuators["kill_proc"] = kindActuator{kind: "kill_proc"}
	if _, err := l.Apply(context.Background(), model.Action{Kind: "kill_proc", Target: "10.0.0.1", TTL: time.Hour}); !errors.Is(err, ErrRefused) {
		t.Fatalf("unchecked kind not refused: %v", err)
	}
}
