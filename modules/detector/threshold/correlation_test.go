package threshold

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func evAt(kind string, ip string, at time.Duration, fields map[string]string) *model.Event {
	return &model.Event{ID: model.NewID(t0.Add(at)), Time: t0.Add(at), Kind: kind, SrcIP: netip.MustParseAddr(ip), Fields: fields}
}

func TestDefaultLoginAfterFailures(t *testing.T) {
	d := newDetector(t, `rule_files: ["../../../rules/ssh.yaml"]`)
	ip := "198.51.100.70"
	var got []model.Signal
	for i := range 5 {
		got = append(got, d.Observe(evAt(model.KindAuthFail, ip, time.Duration(i)*time.Second, ssh))...)
	}
	// ssh-bruteforce fires on the 5th failure; the match-only rules never do.
	for _, s := range got {
		if s.RuleID != "ssh-bruteforce" {
			t.Fatalf("unexpected signal %s", s.RuleID)
		}
	}
	s := d.Observe(evAt(model.KindAuthOK, ip, time.Minute, ssh))
	if len(s) != 1 || s[0].RuleID != "ssh-login-after-failures" || s[0].Severity != model.SevCritical {
		t.Fatalf("want the login-after-failures signal, got %+v", s)
	}
	if l := s[0].Labels; l == nil || l.Confidence != 3 || len(l.Attack) != 2 {
		t.Fatalf("labels not carried: %+v", l)
	}
	if !strings.Contains(s[0].Summary, "ssh-auth-ok after 5 matching events") {
		t.Fatalf("summary: %s", s[0].Summary)
	}
	// The match-only rules are listed (their ids are taken).
	ids := map[string]bool{}
	for _, r := range d.Rules() {
		ids[r.ID] = true
	}
	if !ids["ssh-auth-fail"] || !ids["ssh-auth-ok"] {
		t.Fatalf("match-only rules not listed: %v", ids)
	}
}

func TestTemporalOrderedThreeSteps(t *testing.T) {
	d := newDetector(t, `
rules:
  - { id: a, type: match, match: { kind: x.a } }
  - { id: b, type: match, match: { kind: x.b } }
  - { id: c, type: match, match: { kind: x.c } }
  - id: abc
    type: temporal_ordered
    rules: [a, b, c]
    group_by: src_ip
    timespan: 10m
    severity: high`)
	ip := "192.0.2.10"
	obs := func(kind string, at time.Duration) int { return len(d.Observe(evAt(kind, ip, at, nil))) }
	// Out of order: c, b before any a: nothing.
	if obs("x.c", 0)+obs("x.b", time.Second) != 0 {
		t.Fatal("fired out of order")
	}
	// a, c (skipping b): nothing; then b, c fires.
	if obs("x.a", 2*time.Second)+obs("x.c", 3*time.Second) != 0 {
		t.Fatal("fired without b")
	}
	if obs("x.b", 4*time.Second) != 0 || obs("x.c", 5*time.Second) != 1 {
		t.Fatal("a, b, c in order should fire once")
	}
	// A step later than the timespan after the previous one does not count.
	if obs("x.a", time.Hour)+obs("x.b", time.Hour+time.Second)+obs("x.c", time.Hour+11*time.Minute) != 0 {
		t.Fatal("fired with c outside the timespan")
	}
}

func TestTemporalAnyOrder(t *testing.T) {
	d := newDetector(t, `
rules:
  - { id: probe, type: match, match: { kind: http.req, status: "404" } }
  - { id: login, type: match, match: { kind: auth.fail } }
  - id: both
    type: temporal
    rules: [probe, login]
    group_by: src_ip
    timespan: 5m
    severity: medium
    propose: { kind: block_ip }`)
	ip := "192.0.2.11"
	if n := len(d.Observe(evAt(model.KindAuthFail, ip, 0, nil))); n != 0 {
		t.Fatal("fired on one step")
	}
	s := d.Observe(evAt(model.KindHTTPRequest, ip, time.Minute, map[string]string{"status": "404"}))
	if len(s) != 1 || len(s[0].Proposes) != 1 || s[0].Proposes[0].Target != ip || len(s[0].EventIDs) != 2 {
		t.Fatalf("want one signal with both events and a block proposal, got %+v", s)
	}
	// Reset after firing: another 404 alone does not fire.
	if n := len(d.Observe(evAt(model.KindHTTPRequest, ip, 2*time.Minute, map[string]string{"status": "404"}))); n != 0 {
		t.Fatal("fired again without a new login step")
	}
	// Steps further apart than the timespan do not fire.
	ip2 := "192.0.2.12"
	d.Observe(evAt(model.KindAuthFail, ip2, 0, nil))
	if n := len(d.Observe(evAt(model.KindHTTPRequest, ip2, 6*time.Minute, map[string]string{"status": "404"}))); n != 0 {
		t.Fatal("fired across more than the timespan")
	}
}

func TestGroupByListAndWhen(t *testing.T) {
	d := newDetector(t, `
rules:
  - id: per-user
    type: event_count
    match: { kind: auth.fail }
    when: 'user != "git" && fields["geo.country"] in ["CN", "RU"]'
    group_by: [src_ip, user]
    count: 2
    timespan: 1m
    severity: low
    propose: { kind: block_ip }
    labels: { confidence: 1, spoofable: 0, attack: [T1110] }`)
	ip := "192.0.2.13"
	ev := func(user, country string, at time.Duration) *model.Event {
		e := evAt(model.KindAuthFail, ip, at, map[string]string{"geo.country": country})
		e.User = user
		return e
	}
	n := len(d.Observe(ev("root", "CN", 0))) + len(d.Observe(ev("admin", "CN", time.Second))) // different users: separate keys
	n += len(d.Observe(ev("git", "CN", 2*time.Second))) + len(d.Observe(ev("git", "CN", 3*time.Second)))
	n += len(d.Observe(ev("root", "DE", 4*time.Second)))
	if n != 0 {
		t.Fatalf("fired %d times before any key reached count", n)
	}
	s := d.Observe(ev("root", "RU", 5*time.Second))
	if len(s) != 1 || s[0].Key != "src_ip:"+ip+"|user:root" {
		t.Fatalf("want one signal keyed by ip and user, got %+v", s)
	}
	if p := s[0].Proposes; len(p) != 1 || p[0].Target != ip || p[0].Labels == nil || p[0].Labels.Attack[0] != "T1110" {
		t.Fatalf("proposal should target the first group field and carry labels: %+v", p)
	}
	if v, ok := model.KeyField(s[0].Key, "user"); !ok || v != "root" {
		t.Fatalf("KeyField: %q %v", v, ok)
	}
}

func TestValidation(t *testing.T) {
	for name, y := range map[string]string{
		"unknown ref":             "rules:\n- {id: c, type: temporal, rules: [a, b], group_by: src_ip, timespan: 1m}\n",
		"ref not match-only":      "rules:\n- {id: a, match: {kind: x}, group_by: src_ip, count: 1, window: 1m}\n- {id: b, type: match, match: {kind: y}}\n- {id: c, type: temporal, rules: [a, b], group_by: src_ip, timespan: 1m}\n",
		"one step":                "rules:\n- {id: a, type: match, match: {kind: x}}\n- {id: c, type: temporal_ordered, rules: [a], group_by: src_ip, timespan: 1m}\n",
		"match-only proposes":     "rules:\n- {id: a, type: match, match: {kind: x}, propose: {kind: block_ip}}\n",
		"bad when":                "rules:\n- {id: a, match: {kind: x}, when: 'user ==', group_by: src_ip, count: 1, window: 1m}\n",
		"bad attack id":           "rules:\n- {id: a, match: {kind: x}, group_by: src_ip, count: 1, window: 1m, labels: {attack: [bruteforce]}}\n",
		"confidence range":        "rules:\n- {id: a, match: {kind: x}, group_by: src_ip, count: 1, window: 1m, labels: {confidence: 5}}\n",
		"unknown type":            "rules:\n- {id: a, type: sequence, match: {kind: x}, group_by: src_ip, count: 1, window: 1m}\n",
		"value_count no distinct": "rules:\n- {id: a, type: value_count, match: {kind: x}, group_by: src_ip, count: 1, window: 1m}\n",
	} {
		if _, err := ParseRules([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRoundTripNewFields(t *testing.T) {
	rules, err := ParseRules([]byte(`
rules:
  - { id: a, type: match, match: { kind: x.a }, when: 'user == "root"' }
  - { id: b, type: match, match: { kind: x.b } }
  - { id: ab, type: temporal_ordered, rules: [a, b], group_by: [src_ip, user], count: 3, timespan: 5m, labels: { confidence: 2, attack: [T1078] } }`))
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDetector(rules, 0)
	if err != nil {
		t.Fatal(err)
	}
	infos := d.Rules()
	if len(infos) != 3 {
		t.Fatalf("want 3 rules listed, got %d", len(infos))
	}
	back, err := ParseRules([]byte("rules:\n" + indent(infos[0].YAML) + indent(infos[1].YAML) + indent(infos[2].YAML)))
	if err != nil {
		t.Fatalf("listed YAML does not parse back: %v\n%s", err, infos[2].YAML)
	}
	if back[2].GroupBy.String() != "src_ip,user" || back[2].Labels.Confidence != 2 || back[0].When == "" {
		t.Fatalf("round trip lost fields: %+v", back[2])
	}
	if got := infos[2].Summary; got != "3× a, then b, in order, per src_ip,user within 5m0s" {
		t.Fatalf("describe: %s", got)
	}
	if d.ListOnly("ab"); len(d.Rules()) != 1 {
		t.Fatal("ListOnly should list one rule")
	}
}

func indent(y string) string {
	lines := strings.Split(strings.TrimRight(y, "\n"), "\n")
	for i, l := range lines {
		if i == 0 {
			lines[i] = "  - " + l
		} else {
			lines[i] = "    " + l
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// A count above the window's default per-key size (1024) still fires.
func TestHighCountFires(t *testing.T) {
	d := newDetector(t, `
rules:
  - { id: flood, match: { kind: http.req }, group_by: src_ip, count: 2000, window: 10m, severity: low }`)
	fired := -1
	for i := range 2100 {
		if len(d.Observe(evAt(model.KindHTTPRequest, "192.0.2.20", time.Duration(i)*time.Millisecond, nil))) > 0 && fired < 0 {
			fired = i
		}
	}
	if fired != 1999 {
		t.Fatalf("fired at event %d, want 1999", fired)
	}
	var n yaml.Node
	_ = yaml.Unmarshal([]byte(`rules: [{ id: x, match: { kind: http.req }, group_by: src_ip, count: 100001, window: 1m, severity: low }]`), &n)
	if err := (&Detector{}).Provision(context.Background(), module.Deps{}, n.Content[0]); err == nil {
		t.Fatal("count above MaxCount accepted")
	}
}

// Temporal and ordered state stay within max_keys, and quiet keys are swept.
func TestCorrelationStateBounded(t *testing.T) {
	for _, typ := range []string{"temporal", "temporal_ordered"} {
		d := newDetector(t, `
max_keys: 2
rules:
  - { id: a, type: match, match: { kind: x.a } }
  - { id: b, type: match, match: { kind: x.b } }
  - { id: ab, type: `+typ+`, rules: [a, b], group_by: src_ip, timespan: 1m, severity: high }`)
		var r *Rule
		for _, x := range d.rules {
			if x.ID == "ab" {
				r = x
			}
		}
		// Step b for many keys creates temporal state (and, for ordered,
		// state once step a was seen).
		for i := range 10 {
			ip := fmt.Sprintf("192.0.2.%d", i+1)
			d.Observe(evAt("x.a", ip, time.Duration(i)*time.Second, nil))
			d.Observe(evAt("x.b", ip, time.Duration(i)*time.Second+time.Millisecond, nil))
		}
		if len(r.tmp) > 2 {
			t.Fatalf("%s: %d keys of state, max_keys is 2", typ, len(r.tmp))
		}
	}
	// Default (no max_keys): the cap is the window default, not unbounded.
	d := newDetector(t, `
rules:
  - { id: a, type: match, match: { kind: x.a } }
  - { id: b, type: match, match: { kind: x.b } }
  - { id: ab, type: temporal, rules: [a, b], group_by: src_ip, timespan: 1m, severity: high }`)
	for _, r := range d.rules {
		if r.ID == "ab" && r.maxK <= 0 {
			t.Fatal("temporal rule without max_keys has no key cap")
		}
	}
}
