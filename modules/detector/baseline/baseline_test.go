package baseline

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func TestEWMA(t *testing.T) {
	ctx := context.Background()
	flat := make([]float64, 120)
	for i := range flat {
		flat[i] = 3
	}
	lo, hi, err := EWMA{}.Forecast(ctx, flat, 2)
	if err != nil || len(hi) != 2 || hi[0] != 5 || lo[0] != 1 {
		t.Fatalf("flat: %v %v %v (the floor keeps the range at ±2)", lo, hi, err)
	}
	noisy := make([]float64, 240)
	for i := range noisy {
		noisy[i] = float64(2 + i%3) // 2,3,4
	}
	noisy[100] = 200 // one burst barely widens a robust range
	_, hi, _ = EWMA{}.Forecast(ctx, noisy, 1)
	if hi[0] < 5 || hi[0] > 12 {
		t.Fatalf("noisy: hi = %.1f, want about 3 + 4 robust deviations", hi[0])
	}
	if _, _, err := (EWMA{}).Forecast(ctx, nil, 1); err == nil {
		t.Fatal("empty series accepted")
	}
}

type memState struct {
	mu   sync.Mutex
	m    map[string]string
	fail bool
}

func (s *memState) GetState(_ context.Context, k string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[k]
	return v, ok, nil
}

func (s *memState) SetState(_ context.Context, k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("disk full")
	}
	s.m[k] = v
	return nil
}

type counts struct {
	mu sync.Mutex
	m  map[string]uint64
}

func (c *counts) add(name string, n uint64) { c.mu.Lock(); c.m[name] += n; c.mu.Unlock() }
func (c *counts) get(name string) uint64    { c.mu.Lock(); defer c.mu.Unlock(); return c.m[name] }

func newDetector(t *testing.T, yml string, st module.StateStore, c *counts) *Detector {
	t.Helper()
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(yml), &n); err != nil {
		t.Fatal(err)
	}
	var cfg module.Config = module.EmptyConfig{}
	if len(n.Content) > 0 {
		cfg = n.Content[0]
	}
	d := &Detector{}
	deps := module.Deps{Name: "test", State: st, Clock: testClock{}}
	if c != nil {
		deps.Count = c.add
	}
	if err := d.Provision(context.Background(), deps, cfg); err != nil {
		t.Fatal(err)
	}
	return d
}

var t0 = time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)

func fail(at time.Time, ip, user string) *model.Event {
	return &model.Event{ID: model.NewID(at), Time: at, Kind: model.KindAuthFail, SrcIP: netip.MustParseAddr(ip), User: user}
}

func req(at time.Time, ip string, status int) *model.Event {
	return &model.Event{ID: model.NewID(at), Time: at, Kind: model.KindHTTPRequest, Source: "nginx", SrcIP: netip.MustParseAddr(ip),
		Fields: map[string]string{model.FieldStatus: fmt.Sprint(status)}}
}

// warm feeds `minutes` of normal traffic starting at from: 1–3 failed
// logins a minute from a handful of regulars, and http requests at `rate` a
// minute with 1 in 20 a 404.
func warm(d *Detector, from time.Time, minutes, rate int) (sigs []model.Signal) {
	for m := range minutes {
		at := from.Add(time.Duration(m) * time.Minute)
		for i := range 1 + m%3 {
			sigs = append(sigs, d.Observe(fail(at.Add(time.Duration(i)*time.Second), fmt.Sprintf("203.0.113.%d", 1+(m+i)%5), "root"))...)
		}
		for i := range rate {
			status := 200
			if i%20 == 0 {
				status = 404
			}
			sigs = append(sigs, d.Observe(req(at.Add(time.Duration(i)*time.Second/time.Duration(rate+1)), fmt.Sprintf("198.51.100.%d", i%50), status))...)
		}
	}
	return sigs
}

func rules(sigs []model.Signal) map[string]int {
	out := map[string]int{}
	for _, s := range sigs {
		out[s.RuleID]++
	}
	return out
}

func TestSprayAfterWarmup(t *testing.T) {
	d := newDetector(t, "{warmup: 2h, history: 6h}", nil, nil)
	if got := rules(warm(d, t0, 180, 40)); got[RuleAuthFail]+got[RuleAuthSources]+got[RuleHTTP4xx] != 0 {
		t.Fatalf("normal traffic signalled: %v", got)
	}
	// Distributed spray: 60 addresses, 2 tries each, over 10 minutes. No
	// address comes near a per-IP threshold; the host-wide series jump.
	var sigs []model.Signal
	start := t0.Add(180 * time.Minute)
	for i := range 120 {
		at := start.Add(time.Duration(i*5) * time.Second)
		sigs = append(sigs, d.Observe(fail(at, fmt.Sprintf("192.0.2.%d", i%60+1), fmt.Sprintf("user%d", i%40)))...)
	}
	sigs = append(sigs, warm(d, start.Add(10*time.Minute), 2, 40)...)
	got := rules(sigs)
	if got[RuleAuthFail] != 1 || got[RuleAuthSources] != 1 {
		t.Fatalf("spray: %v, want one signal per host series (cooldown)", got)
	}
	for _, s := range sigs {
		if s.RuleID == RuleAuthFail {
			if s.Key != "host:auth_fail" || len(s.Proposes) != 0 || len(s.EventIDs) == 0 || !strings.Contains(s.Summary, "expected at most") {
				t.Fatalf("signal: %+v", s)
			}
		}
	}
}

func TestBusyBenignHour(t *testing.T) {
	d := newDetector(t, "{warmup: 2h, history: 6h}", nil, nil)
	warm(d, t0, 180, 20)
	// Five times the requests, the same share of 404s, failures as usual.
	if got := rules(warm(d, t0.Add(180*time.Minute), 60, 100)); len(got) != 0 {
		t.Fatalf("busy benign hour signalled: %v", got)
	}
}

func TestBeforeWarmupNothing(t *testing.T) {
	d := newDetector(t, "{warmup: 2h, history: 6h}", nil, nil)
	warm(d, t0, 60, 10)
	var sigs []model.Signal
	for i := range 200 {
		sigs = append(sigs, d.Observe(fail(t0.Add(60*time.Minute+time.Duration(i)*time.Second), fmt.Sprintf("192.0.2.%d", i%100+1), "x"))...)
	}
	sigs = append(sigs, warm(d, t0.Add(65*time.Minute), 2, 10)...)
	if got := rules(sigs); got[RuleAuthFail] != 0 {
		t.Fatalf("signalled during warm-up: %v", got)
	}
}

func TestStateSurvivesRestart(t *testing.T) {
	st := &memState{m: map[string]string{}}
	d := newDetector(t, "{warmup: 2h, history: 6h}", st, nil)
	warm(d, t0, 180, 20)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = d.Run(ctx); close(done) }()
	cancel()
	<-done
	if _, ok := st.m["detector.baseline:test"]; !ok {
		t.Fatal("no state saved at stop")
	}

	// A new detector on the same store is warm at once.
	d2 := newDetector(t, "{warmup: 2h, history: 6h}", st, nil)
	if n := len(d2.host[sAuthFail].Points); n < 170 {
		t.Fatalf("restored %d points, want the warm history", n)
	}
	for name := range d2.host {
		if strings.HasPrefix(name, sServicePfx) {
			t.Fatalf("per-service series %s was saved", name)
		}
	}
	var sigs []model.Signal
	start := t0.Add(181 * time.Minute)
	for i := range 120 {
		sigs = append(sigs, d2.Observe(fail(start.Add(time.Duration(i*5)*time.Second), fmt.Sprintf("192.0.2.%d", i%60+1), "u"))...)
	}
	sigs = append(sigs, warm(d2, start.Add(10*time.Minute), 1, 20)...)
	if rules(sigs)[RuleAuthFail] != 1 {
		t.Fatalf("after a restart: %v", rules(sigs))
	}
}

func TestStateErrorsCounted(t *testing.T) {
	st := &memState{m: map[string]string{"detector.baseline:test": "{not json"}}
	c := &counts{m: map[string]uint64{}}
	d := newDetector(t, "{}", st, c)
	if c.get(`warden_detector_state_errors_total{rule="baseline"}`) != 1 {
		t.Fatal("unreadable state not counted")
	}
	st.fail = true
	warm(d, t0, saveEveryMinute+1, 1)
	if c.get(`warden_detector_state_errors_total{rule="baseline"}`) != 2 {
		t.Fatalf("failed save not counted: %v", c.m)
	}
}

func TestShedKeysCounted(t *testing.T) {
	c := &counts{m: map[string]uint64{}}
	d := newDetector(t, "{max_keys: 10}", nil, c)
	for i := range 30 {
		d.Observe(fail(t0.Add(time.Duration(i)*time.Second), fmt.Sprintf("192.0.2.%d", i+1), fmt.Sprintf("u%d", i)))
	}
	// 20 sources and 20 accounts over the cap of 10 each.
	if got := c.get(`warden_detector_keys_shed_total{rule="baseline"}`); got != 40 {
		t.Fatalf("shed = %d, want 40", got)
	}
	if len(d.sources) != 10 || len(d.accounts) != 10 {
		t.Fatalf("kept %d sources, %d accounts", len(d.sources), len(d.accounts))
	}
}

func TestAccountProfile(t *testing.T) {
	d := newDetector(t, "{warmup: 1h}", nil, nil)
	ok := func(at time.Time, ip string) []model.Signal {
		return d.Observe(&model.Event{ID: model.NewID(at), Time: at, Kind: model.KindAuthOK, SrcIP: netip.MustParseAddr(ip), User: "deploy"})
	}
	var sigs []model.Signal
	for i := range 12 { // weekday office logins at 09:00 from two places
		sigs = append(sigs, ok(t0.Add(time.Duration(i)*24*time.Hour+9*time.Hour), []string{"203.0.113.5", "203.0.113.6"}[i%2])...)
	}
	if len(sigs) != 0 {
		t.Fatalf("learning signalled: %v", rules(sigs))
	}
	day := t0.Add(13 * 24 * time.Hour)
	if s := ok(day.Add(9*time.Hour), "203.0.113.5"); len(s) != 0 {
		t.Fatalf("usual source signalled: %+v", s)
	}
	s := ok(day.Add(9*time.Hour+time.Minute), "198.51.100.77")
	if len(s) != 1 || s[0].RuleID != RuleAccountNewFrom || s[0].Severity != model.SevLow || s[0].Key != "src_ip:198.51.100.77" {
		t.Fatalf("new source: %+v", s)
	}
	s = ok(day.Add(3*time.Hour), "198.51.100.78")
	if len(s) != 1 || s[0].Severity != model.SevMedium {
		t.Fatalf("new source at an odd hour: %+v", s)
	}
}

func TestConfig(t *testing.T) {
	for in, want := range map[string]string{
		"{mode: enforce}":            "",
		"{mode: block}":              "mode",
		"{warmup: 10m}":              "warmup",
		"{warmup: 8h, history: 4h}":  "history",
		"{k: 0.5}":                   "k is",
		"{max_keys: 0}":              "max_keys",
		"{cooldown: 10s}":            "cooldown",
		"{forecaster: chronos-bolt}": "forecaster",
	} {
		var n yaml.Node
		yaml.Unmarshal([]byte(in), &n)
		err := (&Detector{}).Provision(context.Background(), module.Deps{}, n.Content[0])
		if (want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v, want %q", in, err, want)
		}
	}
	d := newDetector(t, "{}", nil, nil)
	for _, r := range d.Rules() {
		if r.Mode != "monitor" || r.Proposes != "" {
			t.Fatalf("default rule: %+v", r)
		}
	}
}

// testClock is far ahead of the synthetic events, so none is "from the future".
type testClock struct{}

func (testClock) Now() time.Time { return t0.Add(365 * 24 * time.Hour) }

// nowClock follows the events, as the engine's clock does in replay and live.
type nowClock struct{ t *time.Time }

func (c nowClock) Now() time.Time { return *c.t }

func TestFutureTimestampDoesNotBlind(t *testing.T) {
	c := &counts{m: map[string]uint64{}}
	var now time.Time
	d := &Detector{}
	var n yaml.Node
	yaml.Unmarshal([]byte("{warmup: 2h, history: 6h}"), &n)
	if err := d.Provision(context.Background(), module.Deps{Clock: nowClock{&now}, Count: c.add}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	feed := func(e *model.Event) []model.Signal { now = e.Time; return d.Observe(e) }
	for m := range 180 {
		at := t0.Add(time.Duration(m) * time.Minute)
		for i := range 1 + m%3 {
			feed(fail(at.Add(time.Duration(i)*time.Second), fmt.Sprintf("203.0.113.%d", 1+(m+i)%5), "root"))
		}
	}
	// One line dated two days ahead: counted, but the minute does not move.
	future := fail(t0.Add(48*time.Hour), "203.0.113.9", "root")
	if sigs := d.Observe(future); len(sigs) != 0 || !d.minute.Equal(t0.Add(179*time.Minute)) {
		t.Fatalf("future event moved the minute to %s", d.minute)
	}
	if c.get(`warden_detector_future_events_total{rule="baseline"}`) != 1 {
		t.Fatal("future event not counted")
	}
	var sigs []model.Signal
	start := t0.Add(180 * time.Minute)
	for i := range 120 {
		sigs = append(sigs, feed(fail(start.Add(time.Duration(i*5)*time.Second), fmt.Sprintf("192.0.2.%d", i%60+1), "u"))...)
	}
	sigs = append(sigs, feed(fail(start.Add(11*time.Minute), "203.0.113.1", "root"))...)
	if rules(sigs)[RuleAuthFail] != 1 {
		t.Fatalf("the spray after a future-dated line: %v", rules(sigs))
	}
}

func TestQuietStretchSavesOnce(t *testing.T) {
	st := &countingState{memState: memState{m: map[string]string{}}}
	d := newDetector(t, "{warmup: 2h, history: 24h}", st, nil)
	warm(d, t0, 5, 1)
	st.sets = 0
	d.Observe(fail(t0.Add(30*time.Hour), "203.0.113.1", "root")) // a day of quiet
	if st.sets != 1 {
		t.Fatalf("%d saves for one quiet stretch, want 1", st.sets)
	}
	// Quiet minutes are not points of the 4xx share.
	if n := len(d.host[sHTTP4xxPct].Points); n != 5 {
		t.Fatalf("share series has %d points, want the 5 minutes with requests", n)
	}
}

type countingState struct {
	memState
	sets int
}

func (s *countingState) SetState(ctx context.Context, k, v string) error {
	s.sets++
	return s.memState.SetState(ctx, k, v)
}
