package packs

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/packs/section"
	"github.com/pax-k/warden/modules/parser/uaclass"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// userWatch is a section that only this test registers: "user:" lists user
// names; any failed login for one of them signals once (and proposes a
// block). It stands for the sections still to come (YARA, attribution, …).
type userWatch []string

func (u userWatch) Len() int                       { return len(u) }
func (u userWatch) RuleIDs(packID string) []string { return []string{packID + "-users"} }
func (u userWatch) Units(packID string) ([]section.Unit, error) {
	return []section.Unit{{Name: "users", Def: []string(u), Build: func() (module.Detector, error) {
		return &userDetector{id: packID + "-users", users: u}, nil
	}}}, nil
}

type userDetector struct {
	id    string
	users []string
}

func (d *userDetector) Provision(context.Context, module.Deps, module.Config) error { return nil }
func (d *userDetector) Observe(e *model.Event) []model.Signal {
	if e.Kind != model.KindAuthFail || !slices.Contains(d.users, e.User) {
		return nil
	}
	return []model.Signal{{ID: model.NewID(e.Time), Time: e.Time, RuleID: d.id, Severity: model.SevHigh, Key: "src_ip:" + e.SrcIP.String(),
		EventIDs: []string{e.ID}, Proposes: []model.Proposal{{Kind: model.ActBlockIP, Target: e.SrcIP.String(), TTL: time.Hour, By: "rule:" + d.id}}}}
}
func (d *userDetector) Rules() []module.RuleInfo {
	return []module.RuleInfo{{ID: d.id, Severity: model.SevHigh, Summary: "failed login for a watched user", Proposes: model.ActBlockIP}}
}

func registerUserWatch(t *testing.T) {
	t.Helper()
	section.Register(section.Section{Name: "user_watch", Decode: func(n *yaml.Node) (section.Rules, error) {
		var us []string
		if err := section.Strict(n, &us); err != nil {
			return nil, err
		}
		return userWatch(us), nil
	}})
	t.Cleanup(func() { section.Unregister("user_watch") })
}

const userWatchPack = `
pack: {id: watched-users, version: 1}
user_watch: [oracle, postgres]
tests:
  - name: a watched user
    log_type: sshd
    log: |
      Nov 18 10:00:01 web1 sshd[1001]: Failed password for oracle from 198.51.100.40 port 40001 ssh2
      Nov 18 10:00:02 web1 sshd[1001]: Failed password for root from 198.51.100.41 port 40001 ssh2
    expect:
      rules: { watched-users-users: 1 }
`

// G6a's proof: a section registered in a test gets parsing, fixtures,
// coverage and a backtest, with no change to internal/packs.
func TestRegisteredSection(t *testing.T) {
	registerUserWatch(t)
	ctx := context.Background()
	p, err := Parse([]byte(userWatchPack), "w.yaml", false)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.RuleIDs(); !slices.Equal(got, []string{"watched-users-users"}) {
		t.Fatalf("rule ids: %v", got)
	}
	parsers, err := FixtureParsers(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range RunFixtures(ctx, p, parsers) {
		if !r.OK() {
			t.Fatalf("fixture %s: %v %v", r.Name, r.Err, r.Failures)
		}
	}
	if got := FiringRuleIDs(p); !slices.Equal(got, []string{"watched-users-users"}) {
		t.Fatalf("coverage: %v", got)
	}

	e, st := testEngine(t)
	now := time.Now()
	for i, u := range []string{"oracle", "root", "postgres"} {
		ts := now.Add(-time.Hour + time.Duration(i)*time.Second)
		st.AppendEvent(model.Event{ID: model.NewID(ts), Time: ts, Kind: model.KindAuthFail, User: u, SrcIP: mustAddr("198.51.100.5" + string(rune('0'+i))), Raw: "x"})
	}
	st.Flush()
	res, err := Backtest(ctx, e, p, now.Add(-2*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Fires != 2 || res.ProposesKind != string(model.ActBlockIP) || res.WouldBlock+res.WouldAsk != 2 {
		t.Fatalf("backtest: %+v", res)
	}

	// Without the registration the key is an unknown section.
	section.Unregister("user_watch")
	if _, err := Parse([]byte(userWatchPack), "w.yaml", false); err == nil || !strings.Contains(err.Error(), `unknown section "user_watch"`) {
		t.Fatalf("unregistered: %v", err)
	}
	registerUserWatch(t) // for Cleanup
}

// An operator pack's ua_classes come first in the shared classifier, and
// leave it when the pack goes (G6a).
func TestOperatorUAClasses(t *testing.T) {
	e, _ := testEngine(t)
	dir := t.TempDir()
	write(t, dir, "ua.yaml", `
pack: {id: our-monitoring, version: 1}
ua_classes:
  - name: monitor
    markers: ["uptimerobot", "pingdom"]
`)
	if got := uaclass.Classify("Mozilla/5.0 (compatible; UptimeRobot/2.0)"); got != uaclass.Other && got != "bot" {
		t.Logf("before: %s", got)
	}
	res := Apply(e, []string{dir}, time.Now())
	if len(res.Errors) != 0 {
		t.Fatal(res.Errors)
	}
	if got := uaclass.Classify("Mozilla/5.0 (compatible; UptimeRobot/2.0)"); got != "monitor" {
		t.Fatalf("with the pack: %s", got)
	}
	if got := uaclass.Classify("sqlmap/1.7"); got != "scanner" {
		t.Fatalf("built-in classes still apply: %s", got)
	}
	os.Remove(filepath.Join(dir, "ua.yaml"))
	Apply(e, []string{dir}, time.Now())
	if got := uaclass.Classify("Mozilla/5.0 (compatible; UptimeRobot/2.0)"); got == "monitor" {
		t.Fatal("the class stayed after its pack was removed")
	}
	for in, want := range map[string]string{
		"ua_classes: [{name: X, markers: [abcd]}]":          "name",
		"ua_classes: [{name: xy, markers: [ab]}]":           "shorter than",
		"ua_classes: [{name: xx, markers: []}]":             "markers",
		"ua_classes: [{name: xx, markrs: [abcd]}]":          "markrs",
		"ua_classes: [{name: scanner, markers: [mozilla]}]": "built-in class",
		"ua_classes: [{name: other, markers: [mozilla]}]":   "built-in class",
	} {
		if _, err := Parse([]byte("pack: {id: bad-ua, version: 1}\n"+in+"\n"), "b.yaml", false); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", in, err, want)
		}
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
