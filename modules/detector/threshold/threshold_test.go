package threshold

import (
	"context"
	"net/netip"
	"strings"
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

// ssh marks events the way parser.sshd does; the SSH rules require it.
var ssh = map[string]string{"service": "ssh"}

func TestBruteforce(t *testing.T) {
	d := newDetector(t, `rule_files: ["../../../rules/*.yaml"]`)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("198.51.100.23")
	fired := 0
	for i := range 12 {
		e := &model.Event{ID: model.NewID(t0), Time: t0.Add(time.Duration(i) * 10 * time.Second), Kind: model.KindAuthFail, SrcIP: ip, Fields: ssh}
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
		fired += len(d.Observe(&model.Event{Time: t1.Add(time.Duration(i) * time.Second), Kind: model.KindAuthFail, SrcIP: ip, Fields: ssh}))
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
		sigs = append(sigs, d.Observe(&model.Event{Time: t0.Add(time.Duration(i) * time.Second), Kind: model.KindAuthInvalid, SrcIP: ip, User: u, Fields: ssh})...)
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

func TestSequenceRule(t *testing.T) {
	d := newDetector(t, `
rules:
  - id: login-after-failures
    match: { kind: auth.fail }
    then:  { match: { kind: auth.ok } }
    group_by: src_ip
    count: 3
    window: 30m
    severity: critical`)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("198.51.100.50")
	other := netip.MustParseAddr("198.51.100.51")
	ev := func(kind string, src netip.Addr, at time.Duration) *model.Event {
		return &model.Event{ID: model.NewID(t0.Add(at)), Time: t0.Add(at), Kind: kind, SrcIP: src}
	}

	// Failures alone never fire a sequence rule, however many there are.
	for i := range 6 {
		if s := d.Observe(ev(model.KindAuthFail, ip, time.Duration(i)*time.Second)); len(s) != 0 {
			t.Fatalf("sequence rule fired on a first-stage event: %+v", s)
		}
	}
	// A success from another address does not fire.
	if s := d.Observe(ev(model.KindAuthOK, other, 10*time.Second)); len(s) != 0 {
		t.Fatal("fired for a different key")
	}
	// The success from the same address fires, once, with the success's ID included.
	ok := ev(model.KindAuthOK, ip, 20*time.Second)
	s := d.Observe(ok)
	if len(s) != 1 || s[0].RuleID != "login-after-failures" || s[0].Severity != model.SevCritical || s[0].Key != "src_ip:"+ip.String() {
		t.Fatalf("want one critical signal, got %+v", s)
	}
	if ids := s[0].EventIDs; len(ids) != 7 || ids[len(ids)-1] != ok.ID {
		t.Fatalf("want 6 failure IDs + the success ID, got %d: %v", len(ids), ids)
	}
	if !strings.Contains(s[0].Summary, "kind=auth.ok after 6 matching events") {
		t.Fatalf("summary: %s", s[0].Summary)
	}
	// Window was reset by the fire: another success does not fire again.
	if s := d.Observe(ev(model.KindAuthOK, ip, 25*time.Second)); len(s) != 0 {
		t.Fatal("fired twice for one burst")
	}
}

func TestSequenceNeedsEnoughFailuresInWindow(t *testing.T) {
	d := newDetector(t, `
rules:
  - id: seq
    match: { kind: auth.fail }
    then:  { match: { kind: auth.ok } }
    group_by: src_ip
    count: 3
    window: 10m
    severity: high`)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("198.51.100.60")
	for i := range 3 {
		d.Observe(&model.Event{Time: t0.Add(time.Duration(i) * time.Second), Kind: model.KindAuthFail, SrcIP: ip, Fields: ssh})
	}
	// Success 11 minutes later: the failures have left the window.
	if s := d.Observe(&model.Event{Time: t0.Add(11 * time.Minute), Kind: model.KindAuthOK, SrcIP: ip}); len(s) != 0 {
		t.Fatal("fired with failures outside the window")
	}
	// Two failures then success: below count.
	t1 := t0.Add(time.Hour)
	for i := range 2 {
		d.Observe(&model.Event{Time: t1.Add(time.Duration(i) * time.Second), Kind: model.KindAuthFail, SrcIP: ip, Fields: ssh})
	}
	if s := d.Observe(&model.Event{Time: t1.Add(5 * time.Second), Kind: model.KindAuthOK, SrcIP: ip}); len(s) != 0 {
		t.Fatal("fired below count")
	}
}

func TestMatchAlternatives(t *testing.T) {
	d := newDetector(t, `
rules:
  - id: alt
    match: { kind: http.req, status: "401|403" }
    group_by: src_ip
    count: 2
    window: 1m
    severity: low`)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.9")
	ev := func(status string, s int) *model.Event {
		return &model.Event{Time: t0.Add(time.Duration(s) * time.Second), Kind: model.KindHTTPRequest, SrcIP: ip, Fields: map[string]string{"status": status}}
	}
	n := len(d.Observe(ev("404", 0))) + len(d.Observe(ev("401", 1))) + len(d.Observe(ev("403", 2)))
	if n != 1 {
		t.Fatalf("want 1 signal from 401+403, got %d", n)
	}
}

func TestSequenceRuleRoundTrip(t *testing.T) {
	rules, err := ParseRules([]byte(`
id: rt
match: { kind: auth.fail }
then: { match: { kind: auth.ok } }
group_by: src_ip
count: 5
window: 30m
severity: critical`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := yaml.Marshal(rules[0])
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseRules(b)
	if err != nil || back[0].Then == nil || back[0].Then.Match["kind"] != "auth.ok" {
		t.Fatalf("round trip lost then: %v %+v\n%s", err, back, b)
	}
	if got := back[0].Describe(); got != "an event with kind=auth.ok after 5 events with kind=auth.fail per src_ip within 30m0s" {
		t.Fatalf("describe: %s", got)
	}
	if _, err := ParseRules([]byte("id: bad\nmatch: {kind: x}\nthen: {match: {}}\ngroup_by: src_ip\ncount: 1\nwindow: 1m\n")); err == nil {
		t.Fatal("empty then.match must be rejected")
	}
	// Plain rules still marshal without a then key.
	plain, _ := ParseRules([]byte("id: p\nmatch: {kind: x}\ngroup_by: src_ip\ncount: 1\nwindow: 1m\n"))
	if b, _ := yaml.Marshal(plain[0]); strings.Contains(string(b), "then") {
		t.Fatalf("plain rule YAML mentions then:\n%s", b)
	}
}

func TestGlobSpansSlashes(t *testing.T) {
	for _, tt := range []struct {
		pat, v string
		want   bool
	}{
		{"*/foo/render*", "/x/foo/render", true},
		{"*/foo/render*", "/a/b/foo/render?x", true},
		{"/api/*", "/api/v1/users", true},
		{"/api/?", "/api/x", true},
		{"/api/?", "/api/xy", false},
		{"4??", "404", true},
		{"*.php", "/wp/login.php", true},
		{"[ab]*", "b/c", true},
		{"/admin", "/admin/x", false},
	} {
		if got := globMatch(tt.pat, tt.v); got != tt.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", tt.pat, tt.v, got, tt.want)
		}
	}
}
