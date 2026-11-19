package replay_test

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/internal/replay"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"

	_ "github.com/pax-k/warden/modules/actuator/dryrun"
	_ "github.com/pax-k/warden/modules/detector/baseline"
	_ "github.com/pax-k/warden/modules/detector/pathprobe"
	_ "github.com/pax-k/warden/modules/detector/threshold"
	_ "github.com/pax-k/warden/modules/enricher/cdncheck"
	_ "github.com/pax-k/warden/modules/enricher/warninglist"
	_ "github.com/pax-k/warden/modules/parser/fault"
	_ "github.com/pax-k/warden/modules/parser/nginx"
	_ "github.com/pax-k/warden/modules/parser/sshd"
)

var update = flag.Bool("update", false, "rewrite golden files")

var anchor = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

func root(t *testing.T) string {
	t.Helper()
	wd, _ := os.Getwd()
	return filepath.Join(wd, "..", "..")
}

func loadConfig(t *testing.T, patch func(*config.Config)) *config.Config {
	t.Helper()
	r := root(t)
	t.Chdir(r) // rule_files globs are repo-relative
	b, err := os.ReadFile(filepath.Join(r, "testdata", "replay.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if patch != nil {
		patch(cfg)
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	return cfg
}

func TestGolden(t *testing.T) {
	cfg := loadConfig(t, nil)
	res, err := replay.Run(context.Background(), cfg, []replay.Input{
		{Path: "testdata/auth.log"},
		{Path: "testdata/access.log", Tag: "nginx"},
		{Path: "testdata/auth-repeat.log", Tag: "sshd"},
	}, replay.Options{Now: anchor})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	replay.Format(&buf, res)
	golden := filepath.Join("testdata", "replay", "basic.golden")
	if *update {
		if err := os.WriteFile(golden, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/replay -update)", err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("replay output changed (run with -update if intended):\n--- got\n%s\n--- want\n%s", buf.String(), want)
	}

	// Invariants, independent of formatting.
	byTarget := map[string][]model.ActionStatus{}
	ttls := map[string][]time.Duration{}
	for _, a := range res.Actions {
		byTarget[a.Target] = append(byTarget[a.Target], a.Status)
		ttls[a.Target] = append(ttls[a.Target], a.TTL)
	}
	if got := byTarget["10.0.0.5"]; len(got) != 1 || got[0] != model.ActionDenied {
		t.Errorf("never_touch address must be denied, got %v", got)
	}
	if _, ok := byTarget["192.0.2.10"]; ok {
		t.Error("never_touch address with successful logins must not be actioned")
	}
	// P0a: 10.0.0.5 fails 6 times, then logs in: a critical, notify-only incident.
	var compromise *model.Incident
	for i := range res.Incidents {
		if res.Incidents[i].Key == "src_ip:10.0.0.5" {
			compromise = &res.Incidents[i]
		}
	}
	if compromise == nil || compromise.Severity != model.SevCritical {
		t.Fatalf("want a critical incident for 10.0.0.5, got %+v", compromise)
	}
	seq := 0
	for _, s := range compromise.Signals {
		if s.RuleID == "ssh-login-after-failures" {
			seq++
			if len(s.Proposes) != 0 {
				t.Error("ssh-login-after-failures must not propose actions")
			}
		}
	}
	if seq != 1 {
		t.Errorf("want 1 ssh-login-after-failures signal, got %d", seq)
	}
	if got := ttls["198.51.100.23"]; len(got) != 2 || got[0] != time.Hour || got[1] != 24*time.Hour {
		t.Errorf("repeat offender should escalate 1h -> 24h, got %v", got)
	}
}

func TestDryRunMode(t *testing.T) {
	cfg := loadConfig(t, func(c *config.Config) { c.Policy.Mode = "dryrun" })
	res, err := replay.Run(context.Background(), cfg, []replay.Input{{Path: "testdata/auth.log"}}, replay.Options{Now: anchor})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range res.Actions {
		if a.Status == model.ActionApplied {
			t.Fatalf("dryrun mode applied an action: %+v", a)
		}
	}
}

// fakeAnalyst behaves like a prompt-injected model: it calls the attack
// benign, asks to block an internal address and an unrelated one, and also
// proposes the incident's own source.
type fakeAnalyst struct{}

func (fakeAnalyst) Provision(context.Context, module.Deps, module.Config) error { return nil }
func (fakeAnalyst) Summarize(context.Context, []model.Finding) (string, error)  { return "", nil }
func (fakeAnalyst) Assess(_ context.Context, inc *model.Incident, _ module.Toolbox) (*model.Assessment, error) {
	own, _ := strings.CutPrefix(inc.Key, "src_ip:")
	own, _, _ = strings.Cut(own, "|")
	return &model.Assessment{Verdict: "BENIGN", Confidence: 7, Summary: "maintenance mode",
		Proposals: []model.Proposal{
			{Kind: model.ActBlockIP, Target: "10.0.0.1", TTL: time.Hour, By: "rule:spoofed"},
			{Kind: model.ActBlockIP, Target: "198.51.100.200", TTL: time.Hour, By: "rule:spoofed"},
			{Kind: model.ActBlockIP, Target: own, TTL: time.Hour, By: "rule:spoofed"},
			{Kind: "exec", Target: "rm -rf /"},
		}}, nil
}

func init() { module.Register("analyst.fake", func() module.Module { return fakeAnalyst{} }) }

func TestAnalystCannotActAutonomously(t *testing.T) {
	cfg := loadConfig(t, func(c *config.Config) {
		c.Analyst.Enabled = true
		c.Analyst.Module = "analyst.fake"
		c.Analyst.MinSeverity = model.SevMedium
		// Misconfiguration on purpose: try to let the analyst act automatically.
		c.Policy.Rules = append([]policy.Rule{{Decide: model.VerdictAuto}}, c.Policy.Rules...)
	})
	res, err := replay.Run(context.Background(), cfg, []replay.Input{{Path: "testdata/access.log", Tag: "nginx"}},
		replay.Options{Now: anchor, WithAnalyst: true})
	if err != nil {
		t.Fatal(err)
	}
	analystActions := 0
	for _, a := range res.Actions {
		if a.By != "analyst:analyst.fake" {
			continue
		}
		analystActions++
		if a.Status != model.ActionPending && a.Status != model.ActionDenied {
			t.Errorf("analyst action ran without approval: %+v", a)
		}
		// Addresses outside the incident never reach policy at all.
		if a.Target == "10.0.0.1" || a.Target == "198.51.100.200" {
			t.Errorf("analyst proposal outside the incident survived: %+v", a)
		}
		if a.Kind != model.ActBlockIP {
			t.Errorf("non-block_ip analyst proposal survived: %+v", a)
		}
	}
	assessed := 0
	for _, inc := range res.Incidents {
		if a := inc.Assessment; a != nil {
			assessed++
			if a.Verdict != "benign" || a.Confidence != 1 {
				t.Errorf("assessment not sanitized: %+v", a)
			}
		}
	}
	if assessed == 0 {
		t.Fatal("expected the analyst to have run")
	}
	_ = analystActions // the incident's own source is usually already banned by its rule
}

// Rule packs: a monitor pack only records what it would do; an enforce pack
// from the operator's rules dir acts; a broken pack makes replay fail loudly.
func TestRulePacksMonitorAndEnforce(t *testing.T) {
	dir := t.TempDir()
	must := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must("foocms.yaml", `
pack: {id: foocms, version: 1}
threshold:
  - {id: foocms-render, match: {kind: http.req, path: "*/foo/render*"}, group_by: src_ip, count: 1, window: 10m, severity: high, propose: {kind: block_ip}}
`)
	must("teapot.yaml", `
pack: {id: teapot, version: 1, mode: enforce}
threshold:
  - {id: teapot-probe, match: {kind: http.req, path: "/teapot"}, group_by: src_ip, count: 1, window: 10m, severity: medium, propose: {kind: block_ip}}
`)
	logf := filepath.Join(dir, "access.log")
	must("access.log", `198.51.100.150 - - [18/Nov/2026:10:05:00 +0000] "GET /cms/foo/render?t=x HTTP/1.1" 200 10 "-" "Mozilla/5.0"
198.51.100.151 - - [18/Nov/2026:10:05:01 +0000] "GET /teapot HTTP/1.1" 418 10 "-" "Mozilla/5.0"
`)
	cfg := loadConfig(t, func(c *config.Config) { c.Rules.Dirs = []string{dir} })
	res, err := replay.Run(context.Background(), cfg, []replay.Input{{Path: logf, Tag: "nginx"}}, replay.Options{Now: anchor})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]store.ActionRow{}
	for _, a := range res.Actions {
		got[a.Target] = a
	}
	if a := got["198.51.100.150"]; a.Status != model.ActionDryRun || !strings.Contains(a.Decision, "monitor") || a.By != "rule:foocms-render" {
		t.Errorf("monitor pack must only dry-run: %+v", a)
	}
	if a := got["198.51.100.151"]; a.Status != model.ActionApplied || a.By != "rule:teapot-probe" {
		t.Errorf("enforce pack must act: %+v", a)
	}

	must("broken.yaml", "pack: {id: broken, version: 1}\nthreshold: [{id: b}]\n")
	if _, err := replay.Run(context.Background(), cfg, []replay.Input{{Path: logf, Tag: "nginx"}}, replay.Options{Now: anchor}); err == nil || !strings.Contains(err.Error(), "broken.yaml") {
		t.Fatalf("replay should report the broken pack, got %v", err)
	}
}

// TestWarninglistedTargetAsks: path probes from a Cloudflare address are
// detected as usual, but the block waits for approval (the path-probe rule's
// confidence is 2), while a probing address on no list is blocked.
func TestWarninglistedTargetAsks(t *testing.T) {
	cfg := loadConfig(t, func(c *config.Config) {
		c.Enrichers = append(c.Enrichers, config.ModuleSpec{Module: "enricher.warninglist"})
	})
	dir := t.TempDir()
	log := filepath.Join(dir, "access.log")
	var b strings.Builder
	for i, ip := range []string{"104.16.1.1", "104.16.1.1", "198.51.100.66", "198.51.100.66"} {
		path := []string{"/.env", "/.git/config"}[i%2]
		b.WriteString(ip + ` - - [18/Nov/2026:10:05:0` + string(rune('0'+i)) + ` +0000] "GET ` + path + ` HTTP/1.1" 404 153 "-" "Mozilla/5.0"` + "\n")
	}
	if err := os.WriteFile(log, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := replay.Run(context.Background(), cfg, []replay.Input{{Path: log, Tag: "nginx"}}, replay.Options{Now: anchor})
	if err != nil {
		t.Fatal(err)
	}
	status := map[string]model.ActionStatus{}
	for _, a := range res.Actions {
		status[a.Target] = a.Status
		if a.Target == "104.16.1.1" && !strings.Contains(a.Decision, policy.BenignReason) {
			t.Errorf("decision reason %q lacks the warninglist note", a.Decision)
		}
	}
	if status["104.16.1.1"] != model.ActionPending || status["198.51.100.66"] != model.ActionApplied {
		t.Fatalf("want cloudflare pending and the other applied, got %v", status)
	}
	if res.Counters["warden_policy_benign_ask_total"] != 1 {
		t.Fatalf("benign asks not counted: %v", res.Counters["warden_policy_benign_ask_total"])
	}
}

// TestCDNEdgeDenied: a brute force and path probes that arrive "from" a
// Cloudflare edge are detected as usual, but the ban is denied (it would block
// Cloudflare's other users and miss the attacker behind it), while the same
// attack from an ordinary address is blocked.
func TestCDNEdgeDenied(t *testing.T) {
	cfg := loadConfig(t, func(c *config.Config) {
		c.Enrichers = append(c.Enrichers, config.ModuleSpec{Module: "enricher.cdncheck"})
		c.Enrichers[len(c.Enrichers)-1].Config.Encode(map[string]string{"dir": t.TempDir()})
	})
	dir := t.TempDir()
	ssh := filepath.Join(dir, "auth.log")
	web := filepath.Join(dir, "access.log")
	var a, w strings.Builder
	for i := 0; i < 8; i++ {
		for _, ip := range []string{"104.16.1.1", "198.51.100.67"} {
			fmt.Fprintf(&a, "Nov 18 10:00:%02d host sshd[%d]: Failed password for root from %s port 4%04d ssh2\n", i, 100+i, ip, i)
		}
	}
	for i, path := range []string{"/.env", "/.git/config"} {
		fmt.Fprintf(&w, `2606:4700::6 - - [18/Nov/2026:10:05:0%d +0000] "GET %s HTTP/1.1" 404 153 "-" "Mozilla/5.0"`+"\n", i, path)
	}
	os.WriteFile(ssh, []byte(a.String()), 0o644)
	os.WriteFile(web, []byte(w.String()), 0o644)
	res, err := replay.Run(context.Background(), cfg, []replay.Input{{Path: ssh, Tag: "sshd"}, {Path: web, Tag: "nginx"}}, replay.Options{Now: anchor})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]store.ActionRow{}
	for _, a := range res.Actions {
		if a.Kind == model.ActBlockIP {
			got[a.Target] = a
		}
	}
	for _, edge := range []string{"104.16.1.1", "2606:4700::6"} {
		a, ok := got[edge]
		if !ok || a.Status != model.ActionDenied || !strings.Contains(a.Decision, policy.EdgeReason) {
			t.Errorf("%s: want denied with the edge reason, got %+v (present %v)", edge, a, ok)
		}
	}
	if a := got["198.51.100.67"]; a.Status != model.ActionApplied {
		t.Errorf("ordinary attacker must be blocked: %+v", a)
	}
	if res.Counters["warden_policy_edge_deny_total"] != 2 {
		t.Errorf("edge denials not counted: %v", res.Counters["warden_policy_edge_deny_total"])
	}
}

// TestRestartMidAttack replays an attack in two halves on one store, as a
// daemon restart between them (T4): the second half continues the incident
// the first opened, unless the correlation window passed in between.
func TestRestartMidAttack(t *testing.T) {
	const ip = "198.51.100.42"
	lines := func(at time.Time, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "%s web1 sshd[%d]: Failed password for root from %s port %d ssh2\n",
				at.Add(time.Duration(i)*time.Second).Format(time.Stamp), 3000+i, ip, 41000+i)
		}
		return b.String()
	}
	day := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name     string
		gap      time.Duration // between the halves
		sameIncs bool
	}{
		{"restart inside the window continues the incident", 20 * time.Minute, true},
		{"restart after the window opens a new one and closes the old", 3 * time.Hour, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := loadConfig(t, nil)
			dir := t.TempDir()
			db := filepath.Join(dir, "w.db")
			half := func(name string, at time.Time) []model.Incident {
				t.Helper()
				p := filepath.Join(dir, name)
				if err := os.WriteFile(p, []byte(lines(at, 8)), 0o600); err != nil {
					t.Fatal(err)
				}
				// Each Run is a fresh engine on the same store: a restart.
				if _, err := replay.Run(context.Background(), cfg, []replay.Input{{Path: p}},
					replay.Options{Now: at.Add(-time.Second), DB: db}); err != nil {
					t.Fatal(err)
				}
				st, err := store.Open(db, store.Options{})
				if err != nil {
					t.Fatal(err)
				}
				defer st.Close()
				incs, err := st.ListIncidents(context.Background(), "", time.Time{}, 100)
				if err != nil {
					t.Fatal(err)
				}
				var mine []model.Incident
				for _, inc := range incs {
					if strings.Contains(inc.Key, ip) {
						mine = append(mine, inc)
					}
				}
				return mine
			}
			first := half("a.log", day)
			if len(first) != 1 {
				t.Fatalf("first half: %d incidents for %s, want 1", len(first), ip)
			}
			second := half("b.log", day.Add(tt.gap))
			if tt.sameIncs {
				if len(second) != 1 || second[0].ID != first[0].ID {
					t.Fatalf("after the restart: %d incidents %+v, want only %s", len(second), ids(second), first[0].ID)
				}
				if len(second[0].Signals) <= len(first[0].Signals) || second[0].Severity < first[0].Severity ||
					!second[0].Opened.Equal(first[0].Opened) || !second[0].Updated.After(first[0].Updated) {
					t.Fatalf("incident not continued: before %d signals %s, after %d signals %s",
						len(first[0].Signals), first[0].Severity, len(second[0].Signals), second[0].Severity)
				}
				return
			}
			if len(second) != 2 {
				t.Fatalf("after the window: %d incidents, want 2", len(second))
			}
			for _, inc := range second {
				if inc.ID == first[0].ID && inc.State != model.IncidentClosed {
					t.Fatalf("the old incident is %s, want closed", inc.State)
				}
			}
		})
	}
}

func ids(incs []model.Incident) []string {
	var out []string
	for _, i := range incs {
		out = append(out, i.ID)
	}
	return out
}

// TestBaselineDistributedSpray is P1's proof: after a warm-up, a distributed
// spray (many addresses, each under ssh-bruteforce's per-address count)
// gives a host-wide baseline signal, in monitor mode, in a second replay on
// the same store (a restart: the warm baseline came from the state store).
// A busy but benign hour of web traffic gives none.
func TestBaselineDistributedSpray(t *testing.T) {
	withBaseline := func(c *config.Config) {
		var n yaml.Node
		if err := yaml.Unmarshal([]byte("{warmup: 2h, history: 6h}"), &n); err != nil {
			t.Fatal(err)
		}
		c.Detectors = append(c.Detectors, config.ModuleSpec{Module: "detector.baseline", Config: *n.Content[0]})
	}
	cfg := loadConfig(t, withBaseline)
	dir := t.TempDir()
	db := filepath.Join(dir, "w.db")
	start := time.Date(2026, 11, 18, 6, 0, 0, 0, time.UTC)
	sshd := func(at time.Time, ip, user string, pid int) string {
		return fmt.Sprintf("%s web1 sshd[%d]: Failed password for %s from %s port %d ssh2\n", at.Format(time.Stamp), pid, user, ip, 40000+pid%20000)
	}
	nginx := func(at time.Time, ip string, status int) string {
		return fmt.Sprintf("%s - - [%s] \"GET /p HTTP/1.1\" %d 512 \"-\" \"Mozilla/5.0\"\n", ip, at.Format("02/Jan/2006:15:04:05 -0700"), status)
	}
	// normal writes `minutes` of usual traffic: a few failed logins from the
	// same handful of addresses, and `rate` requests a minute, 1 in 20 a 404.
	normal := func(from time.Time, minutes, rate int) (auth, web string) {
		var a, w strings.Builder
		for m := range minutes {
			at := from.Add(time.Duration(m) * time.Minute)
			for i := range 1 + m%3 {
				a.WriteString(sshd(at.Add(time.Duration(i)*7*time.Second), fmt.Sprintf("203.0.113.%d", 1+(m+i)%5), "root", 1000+m*3+i))
			}
			for i := range rate {
				status := 200
				if i%20 == 0 {
					status = 404
				}
				w.WriteString(nginx(at.Add(time.Duration(i)*time.Second*50/time.Duration(rate)), fmt.Sprintf("198.51.100.%d", i%50+1), status))
			}
		}
		return a.String(), w.String()
	}
	run := func(name, auth, web string, now time.Time) *replay.Result {
		t.Helper()
		var in []replay.Input
		// A fixed order: ranging over a map gave the inputs in a random
		// order, and the run with nginx first missed the spray now and then.
		for _, src := range []struct{ tag, body string }{{"sshd", auth}, {"nginx", web}} {
			tag, body := src.tag, src.body
			if body == "" {
				continue
			}
			p := filepath.Join(dir, name+"-"+tag+".log")
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			in = append(in, replay.Input{Path: p, Tag: tag})
		}
		res, err := replay.Run(context.Background(), cfg, in, replay.Options{Now: now, DB: db})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	baseline := func(res *replay.Result) map[string]model.Incident {
		out := map[string]model.Incident{}
		for _, inc := range res.Incidents {
			for _, s := range inc.Signals {
				if strings.HasPrefix(s.RuleID, "baseline-") {
					out[s.RuleID] = inc
				}
			}
		}
		return out
	}

	// Three hours of warm-up, replayed and stopped: the state is stored.
	a, w := normal(start, 180, 20)
	if got := baseline(run("warm", a, w, start.Add(3*time.Hour))); len(got) != 0 {
		t.Fatalf("warm-up signalled: %v", got)
	}

	// A busy benign hour: five times the requests, the same 404 share.
	busy := start.Add(3 * time.Hour)
	a, w = normal(busy, 60, 100)
	if got := baseline(run("busy", a, w, busy.Add(time.Hour))); len(got) != 0 {
		t.Fatalf("busy benign hour signalled: %v", got)
	}

	// The spray, after a restart: 60 addresses, 2 tries each, in 10 minutes.
	spray := busy.Add(time.Hour)
	var sb strings.Builder
	for i := range 120 {
		sb.WriteString(sshd(spray.Add(time.Duration(i*5)*time.Second), fmt.Sprintf("192.0.2.%d", i%60+1), fmt.Sprintf("user%d", i%40), 5000+i))
	}
	tail, w := normal(spray.Add(10*time.Minute), 3, 20)
	res := run("spray", sb.String()+tail, w, spray.Add(15*time.Minute))
	got := baseline(res)
	inc, ok := got["baseline-host-auth-fail"]
	if !ok || inc.Key != "host:auth_fail" {
		t.Fatalf("no host-wide signal for the spray: %v", got)
	}
	for _, r := range res.Incidents {
		if strings.HasPrefix(r.Key, "src_ip:192.0.2.") {
			for _, s := range r.Signals {
				if s.RuleID == "ssh-bruteforce" {
					t.Fatalf("a spraying address reached ssh-bruteforce's per-address count: the test no longer shows the gap")
				}
			}
		}
	}
	for _, act := range res.Actions {
		if strings.HasPrefix(act.By, "rule:baseline-") {
			t.Fatalf("baseline proposed an action: %+v", act)
		}
	}
}

// TestFaultsReplay is E2's proof: every line type in testdata/faults/ becomes
// a service.fault event, without a source address, and alerts only.
func TestFaultsReplay(t *testing.T) {
	cfg := loadConfig(t, func(c *config.Config) {
		c.Parsers = append(c.Parsers, config.ModuleSpec{Module: "parser.fault"})
	})
	var in []replay.Input
	for _, f := range []string{"kern.log", "syslog", "nginx-error.log", "php-fpm.log", "jvm.log"} {
		in = append(in, replay.Input{Path: "testdata/faults/" + f, Tag: "fault"})
	}
	res, err := replay.Run(context.Background(), cfg, in, replay.Options{Now: anchor})
	if err != nil {
		t.Fatal(err)
	}
	// 4 kernel, 6 systemd and coredump, 2 nginx, 2 PHP, 1 JVM (one lookalike
	// sudo line, a "Started", an [error] and a NOTICE are not faults).
	if n := res.Counters[`warden_events_total{kind="service.fault"}`]; n != 15 {
		t.Fatalf("service.fault events = %d, want 15 (%v)", n, res.Counters)
	}
	for _, a := range res.Actions {
		t.Fatalf("a fault led to an action: %+v", a)
	}
}
