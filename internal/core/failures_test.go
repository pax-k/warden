package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/enforcer"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// flakyEnforcer is unreachable until up is set; refuse makes it answer "no".
type flakyEnforcer struct {
	up, refuse atomic.Bool
	applied    atomic.Int32
}

func (f *flakyEnforcer) Apply(_ context.Context, a model.Action) (model.Receipt, error) {
	if !f.up.Load() {
		return model.Receipt{}, fmt.Errorf("%w: dial unix /run/warden/enforcer.sock: connect: no such file", enforcer.ErrUnreachable)
	}
	if f.refuse.Load() {
		return model.Receipt{}, errors.New("enforcer refused action: 198.51.100.1 is in never_touch")
	}
	f.applied.Add(1)
	now := time.Now()
	return model.Receipt{ActionID: a.ID, Kind: a.Kind, Target: a.Target, Applied: now, Expires: now.Add(a.TTL)}, nil
}
func (f *flakyEnforcer) Revert(context.Context, model.Receipt) error      { return nil }
func (f *flakyEnforcer) Reconcile(context.Context, []model.Receipt) error { return nil }

const autoYAML = `
host: test
parsers: [{module: parser.sshd}]
detectors:
  - module: detector.threshold
    config:
      rules:
        - {id: ssh-bruteforce, match: {kind: auth.fail}, group_by: src_ip, count: 3, window: 10m, severity: high, propose: {kind: block_ip}}
policy:
  mode: enforce
  rules: [{match: {kind: block_ip, by: "rule:*", max_ttl: 24h}, decide: auto}]
enforcer:
  actuators: [{module: actuator.dryrun}]
`

func flakyEngine(t *testing.T, extra string) (*Engine, *store.Store, *flakyEnforcer) {
	t.Helper()
	cfg, err := config.Parse([]byte(autoYAML + extra))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"), store.Options{Lossless: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f := &flakyEnforcer{}
	e, err := New(context.Background(), cfg, Options{Store: st, Enforcer: f, Sources: []NamedSource{}, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	return e, st, f
}

func actionFor(t *testing.T, st *store.Store, target string) store.ActionRow {
	t.Helper()
	rows, _ := st.ListActions(context.Background(), "", 100)
	for _, r := range rows {
		if r.Target == target {
			return r
		}
	}
	t.Fatalf("no action for %s", target)
	return store.ActionRow{}
}

func healthOf(e *Engine, comp string) HealthItem {
	for _, it := range e.Health().Items {
		if it.Component == comp {
			return it
		}
	}
	return HealthItem{}
}

func TestEnforcerUnreachableQueuesAndRetries(t *testing.T) {
	ctx := context.Background()
	e, st, f := flakyEngine(t, "")
	bruteforce(ctx, e, "198.51.100.80", 3)
	if a := actionFor(t, st, "198.51.100.80"); a.Status != model.ActionQueued || !strings.Contains(a.Decision, "queued") {
		t.Fatalf("want queued, got %+v", a)
	}
	if h := healthOf(e, "enforcer"); h.Status != HealthFail || !strings.Contains(h.Reason, "1 automatic actions queued") {
		t.Fatalf("enforcer health: %+v", h)
	}
	if e.Health().Status != HealthFail {
		t.Fatal("overall health should be fail")
	}
	// Still down at the first retry: stays queued.
	time.Sleep(2100 * time.Millisecond)
	e.retryQueued(ctx)
	if a := actionFor(t, st, "198.51.100.80"); a.Status != model.ActionQueued {
		t.Fatalf("still down: %+v", a)
	}
	// Back up: the next retry applies it.
	f.up.Store(true)
	time.Sleep(4100 * time.Millisecond)
	e.retryQueued(ctx)
	a := actionFor(t, st, "198.51.100.80")
	if a.Status != model.ActionApplied || a.Receipt == nil || f.applied.Load() != 1 {
		t.Fatalf("want applied after the enforcer came back: %+v", a)
	}
	if h := healthOf(e, "enforcer"); h.Status != HealthOK {
		t.Fatalf("enforcer should be healthy again: %+v", h)
	}
}

func TestQueueGivesUpAndDropModes(t *testing.T) {
	ctx := context.Background()
	// Short queue timeout: gives up.
	e, st, _ := flakyEngine(t, "  queue_timeout: 1s\n")
	_ = e
	bruteforce(ctx, e, "198.51.100.81", 3)
	time.Sleep(2100 * time.Millisecond)
	e.retryQueued(ctx)
	if a := actionFor(t, st, "198.51.100.81"); a.Status != model.ActionFailed || !strings.Contains(a.Decision, "gave up") {
		t.Fatalf("want failed after the queue timeout: %+v", a)
	}

	// drop: fails at once.
	e2, st2, _ := flakyEngine(t, "  on_unreachable: drop\n")
	bruteforce(ctx, e2, "198.51.100.82", 3)
	if a := actionFor(t, st2, "198.51.100.82"); a.Status != model.ActionFailed || !strings.Contains(a.Decision, "enforcer unreachable") {
		t.Fatalf("drop mode: %+v", a)
	}

	// Queue full: the second action fails.
	e3, st3, _ := flakyEngine(t, "  queue_size: 1\n")
	bruteforce(ctx, e3, "198.51.100.83", 3)
	bruteforce(ctx, e3, "198.51.100.84", 3)
	if actionFor(t, st3, "198.51.100.83").Status != model.ActionQueued || actionFor(t, st3, "198.51.100.84").Status != model.ActionFailed {
		t.Fatal("queue_size must bound the queue")
	}

	// A refusal is an answer, not an outage: never queued.
	e4, st4, f4 := flakyEngine(t, "")
	f4.up.Store(true)
	f4.refuse.Store(true)
	bruteforce(ctx, e4, "198.51.100.85", 3)
	if a := actionFor(t, st4, "198.51.100.85"); a.Status != model.ActionFailed || !strings.Contains(a.Decision, "refused") {
		t.Fatalf("refusal: %+v", a)
	}
	if healthOf(e4, "enforcer").Status != HealthOK {
		t.Fatal("a refusal must not mark the enforcer down")
	}
}

func TestDropAlertHealth(t *testing.T) {
	e, _, _ := flakyEngine(t, "store: {drop_alert: 100}\n")
	now := time.Now()
	e.checkDrops(now)
	if h := healthOf(e, "events"); h.Status != HealthOK {
		t.Fatalf("no drops: %+v", h)
	}
	e.Metrics.Add(`warden_records_dropped_total{source="auth"}`, 60)
	e.checkDrops(now.Add(30 * time.Second))
	if h := healthOf(e, "events"); h.Status != HealthOK || !strings.Contains(h.Reason, "60 events dropped") {
		t.Fatalf("below threshold: %+v", h)
	}
	e.Metrics.Add(`warden_records_dropped_total{source="auth"}`, 50)
	e.checkDrops(now.Add(60 * time.Second))
	if h := healthOf(e, "events"); h.Status != HealthWarn || e.Metrics.Get("warden_drop_alerts_total") != 1 {
		t.Fatalf("over threshold: %+v alerts=%d", h, e.Metrics.Get("warden_drop_alerts_total"))
	}
	// Window passes with no new drops: healthy again.
	e.checkDrops(now.Add(10 * time.Minute))
	if h := healthOf(e, "events"); h.Status != HealthOK {
		t.Fatalf("after the window: %+v", h)
	}
	if healthOf(e, "analyst").Status != HealthOff {
		t.Fatal("analyst is not configured: off")
	}
}

type epochEnforcer struct {
	flakyEnforcer
	epoch atomic.Pointer[string]
}

func (f *epochEnforcer) Epoch(context.Context) (string, error) { return *f.epoch.Load(), nil }

// A new enforcer epoch means it restarted and flushed its feed sets: the
// daemon must notice and reconcile.
func TestPingDetectsEnforcerRestart(t *testing.T) {
	f := &epochEnforcer{}
	one, two := "one", "two"
	f.epoch.Store(&one)
	tr := &trackedEnforcer{inner: f}
	ctx := context.Background()
	if tr.ping(ctx) {
		t.Fatal("first ping reported a restart")
	}
	if tr.ping(ctx) {
		t.Fatal("same epoch reported a restart")
	}
	f.epoch.Store(&two)
	if !tr.ping(ctx) {
		t.Fatal("new epoch not reported")
	}
	if tr.ping(ctx) {
		t.Fatal("restart reported twice")
	}
}
