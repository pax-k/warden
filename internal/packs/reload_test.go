package packs

import (
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/enforcer"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/modules/actuator/dryrun"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"

	_ "github.com/pax-k/warden/modules/parser/sshd"
)

func testEngine(t *testing.T) (*core.Engine, *store.Store) {
	t.Helper()
	ctx := context.Background()
	cfg, err := config.Parse([]byte(`host: t
parsers: [{module: parser.sshd}]
enforcer: {actuators: [{module: actuator.dryrun}]}
policy:
  mode: enforce
  rules: [{match: {kind: block_ip, by: "rule:*", max_ttl: 24h}, decide: auto}]
`))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"), store.Options{Lossless: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	act := dryrun.New()
	_ = act.Provision(ctx, module.Deps{Log: slog.Default(), Clock: clock.Real{}}, module.EmptyConfig{})
	enf, _ := enforcer.NewLocal([]module.Actuator{act}, cfg.NeverTouch(), 0, clock.Real{}, slog.Default())
	e, err := core.New(ctx, cfg, core.Options{Store: st, Enforcer: enf, Sources: []core.NamedSource{}})
	if err != nil {
		t.Fatal(err)
	}
	return e, st
}

const countingPack = `
pack: {id: counting, version: 1}
threshold:
  - {id: stable-rule, match: {kind: auth.fail}, group_by: src_ip, count: 3, window: 1h, severity: high}
  - {id: changing-rule, match: {kind: auth.fail}, group_by: src_ip, count: 3, window: 1h, severity: low}
`

// newReloader waits for background backtests before the test's store closes.
func newReloader(t *testing.T, e *core.Engine, dirs []string, st *store.Store) *Reloader {
	r := NewReloader(e, dirs, st, slog.Default())
	t.Cleanup(r.WaitBacktests)
	return r
}

func innerFor(r *Reloader, name string) module.Detector {
	for k, d := range r.cache {
		if strings.HasPrefix(k, name+"@") {
			return d
		}
	}
	return nil
}

func TestReloadKeepsStateOfUnchangedRules(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	dir := t.TempDir()
	write(t, dir, "counting.yaml", countingPack)
	r := newReloader(t, e, []string{dir}, st)
	if res := r.Load(ctx); len(res.Errors) != 0 || len(res.Detectors) != 2 {
		t.Fatalf("load: %+v", res)
	}

	ip := netip.MustParseAddr("198.51.100.20")
	t0 := time.Now()
	feed := func(d module.Detector, n int, at time.Duration) []model.Signal {
		var out []model.Signal
		for i := range n {
			out = append(out, d.Observe(&model.Event{Time: t0.Add(at + time.Duration(i)*time.Second), Kind: model.KindAuthFail, SrcIP: ip})...)
		}
		return out
	}
	stable, changing := innerFor(r, "pack:counting/stable-rule"), innerFor(r, "pack:counting/changing-rule")
	if len(feed(stable, 2, 0))+len(feed(changing, 2, 0)) != 0 {
		t.Fatal("fired below count")
	}

	// Bump the version and change one rule; the other stays identical.
	write(t, dir, "counting.yaml", strings.Replace(strings.Replace(countingPack, "version: 1", "version: 2", 1), "severity: low", "severity: medium", 1))
	rec, err := r.Reload(ctx, TriggerAPI)
	if err != nil || !rec.OK {
		t.Fatalf("reload: %v %+v", err, rec)
	}
	if innerFor(r, "pack:counting/stable-rule") != stable {
		t.Fatal("unchanged rule was rebuilt: its window state is lost")
	}
	if innerFor(r, "pack:counting/changing-rule") == changing {
		t.Fatal("changed rule kept its old detector")
	}
	// The unchanged rule remembers the 2 earlier failures: one more fires it.
	if s := feed(innerFor(r, "pack:counting/stable-rule"), 1, 10*time.Second); len(s) != 1 {
		t.Fatalf("state did not survive the reload: %+v", s)
	}
	// The changed rule starts fresh: one failure is not enough.
	if s := feed(innerFor(r, "pack:counting/changing-rule"), 1, 10*time.Second); len(s) != 0 {
		t.Fatal("changed rule should start fresh")
	}
	// The engine lists the new version.
	for _, ri := range e.RuleInfos() {
		if ri.Pack == "counting" && ri.PackVersion != 2 {
			t.Fatalf("rule %s still shows version %d", ri.ID, ri.PackVersion)
		}
	}
}

func TestBrokenReloadKeepsOldSet(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	dir := t.TempDir()
	write(t, dir, "counting.yaml", countingPack)
	r := newReloader(t, e, []string{dir}, st)
	r.Load(ctx)
	before := len(e.RuleInfos())

	write(t, dir, "new-good.yaml", "pack: {id: new-good, version: 1}\npathprobe: [{contains: /new, weight: 3}]\n")
	write(t, dir, "zz-broken.yaml", "pack: {id: broken, version: 1}\nthreshold: [{id: x}]\n")
	rec, err := r.Reload(ctx, TriggerSignal)
	if err == nil || rec.OK || !strings.Contains(rec.Error, "zz-broken.yaml") {
		t.Fatalf("want a failed reload naming the broken file: %v %+v", err, rec)
	}
	if after := len(e.RuleInfos()); after != before {
		t.Fatalf("rule set changed on a failed reload: %d -> %d", before, after)
	}
	for _, p := range e.Packs() {
		if p.ID == "new-good" {
			t.Fatal("a failed reload must not install part of the new set")
		}
	}
	recs, _ := st.RuleReloads(ctx, 10)
	if len(recs) != 2 || recs[0].OK || recs[0].Trigger != TriggerSignal || !recs[1].OK || recs[1].Trigger != TriggerStartup {
		t.Fatalf("reload records: %+v", recs)
	}
	if !strings.Contains(string(recs[0].Packs), "counting") {
		t.Fatalf("record lacks pack list: %s", recs[0].Packs)
	}
}

func TestWatchReloadsOnFileChange(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e, st := testEngine(t)
	dir := t.TempDir()
	r := newReloader(t, e, []string{dir}, st)
	r.Debounce = 50 * time.Millisecond
	r.Load(ctx)
	go r.Watch(ctx)
	time.Sleep(100 * time.Millisecond) // let the watcher start

	write(t, dir, ".editor-swap.yaml", "garbage") // hidden temp files are ignored
	write(t, dir, "watched.yaml", "pack: {id: watched, version: 1}\npathprobe: [{contains: /watched, weight: 3}]\n")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, p := range e.Packs() {
			if p.ID == "watched" {
				if last := r.Last(); last == nil || last.Trigger != TriggerFile || !last.OK {
					t.Fatalf("last reload: %+v", last)
				}
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("new pack not picked up; last reload: %+v", r.Last())
}

func TestRulesHealth(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	dir := t.TempDir()
	write(t, dir, "counting.yaml", countingPack)
	r := newReloader(t, e, []string{dir}, st)
	r.Load(ctx)
	if h := r.health(); h.Status != core.HealthOK {
		t.Fatalf("healthy: %+v", h)
	}
	write(t, dir, "zz-broken.yaml", "pack: {id: broken, version: 1}\nthreshold: [{id: x}]\n")
	_, _ = r.Reload(ctx, TriggerAPI)
	h := r.health()
	if h.Status != core.HealthWarn || !strings.Contains(h.Reason, "previous rules are still active") {
		t.Fatalf("failed reload: %+v", h)
	}
	var found bool
	for _, it := range e.Health().Items {
		found = found || (it.Component == "rules" && it.Status == core.HealthWarn)
	}
	if !found {
		t.Fatal("rules health not registered with the engine")
	}
}
