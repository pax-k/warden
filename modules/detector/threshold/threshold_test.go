package threshold

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func newDetector(t *testing.T, cfg string) *Detector {
	t.Helper()
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(cfg), &n); err != nil {
		t.Fatal(err)
	}
	d := &Detector{}
	if err := d.Provision(context.Background(), module.Deps{}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestBruteforce(t *testing.T) {
	d := newDetector(t, `rule_files: ["../../../rules/*.yaml"]`)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("198.51.100.23")
	fired := 0
	for i := range 12 {
		e := &model.Event{ID: model.NewID(t0), Time: t0.Add(time.Duration(i) * 10 * time.Second), Kind: model.KindAuthFail, SrcIP: ip}
		for _, s := range d.Observe(e) {
			fired++
			if s.RuleID != "ssh-bruteforce" || len(s.Proposes) != 1 || s.Proposes[0].Target != ip.String() {
				t.Fatalf("unexpected signal %+v", s)
			}
			if i != 4 {
				t.Fatalf("fired on event %d, want 4", i)
			}
		}
	}
	if fired != 1 {
		t.Fatalf("fired %d times within one window, want 1 (cooldown)", fired)
	}
	// After the window, a new burst fires again.
	t1 := t0.Add(time.Hour)
	for i := range 5 {
		fired += len(d.Observe(&model.Event{Time: t1.Add(time.Duration(i) * time.Second), Kind: model.KindAuthFail, SrcIP: ip}))
	}
	if fired != 2 {
		t.Fatalf("expected re-fire after window, fired=%d", fired)
	}
}

func TestDistinctSpray(t *testing.T) {
	d := newDetector(t, `rule_files: ["../../../rules/ssh.yaml"]`)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("203.0.113.50")
	var sigs []model.Signal
	for i, u := range []string{"admin", "admin", "oracle", "admin", "test", "ubuntu"} {
		sigs = append(sigs, d.Observe(&model.Event{Time: t0.Add(time.Duration(i) * time.Second), Kind: model.KindAuthInvalid, SrcIP: ip, User: u})...)
	}
	if len(sigs) != 1 || sigs[0].RuleID != "ssh-invalid-user-spray" {
		t.Fatalf("want one spray signal on the 4th distinct user, got %+v", sigs)
	}
}

func TestStatusGlob(t *testing.T) {
	d := newDetector(t, `
rules:
  - id: t
    match: { kind: http.req, status: "4??" }
    group_by: src_ip
    count: 2
    window: 1m
    severity: low`)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.1")
	ev := func(status string, s int) *model.Event {
		return &model.Event{Time: t0.Add(time.Duration(s) * time.Second), Kind: model.KindHTTPRequest, SrcIP: ip, Fields: map[string]string{"status": status}}
	}
	n := len(d.Observe(ev("200", 0))) + len(d.Observe(ev("404", 1))) + len(d.Observe(ev("403", 2)))
	if n != 1 {
		t.Fatalf("want 1 signal, got %d", n)
	}
}
