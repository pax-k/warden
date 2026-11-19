package core

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	_ "github.com/pax-k/warden/modules/parser/auditd"
	_ "github.com/pax-k/warden/modules/parser/fault"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/enforcer"
	"github.com/pax-k/warden/internal/scan"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/modules/actuator/dryrun"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

const chainCfg = `
host: test
parsers: [{module: parser.nginx}, {module: parser.auditd}, {module: parser.fault}]
detectors:
  - module: detector.filetraffic
  - module: detector.threshold
    config: { rule_files: [../../rules/exec.yaml, ../../rules/faults.yaml] }
scan: {roots: [/var/www]}
correlation: {window: 3h}
enforcer: {actuators: [{module: actuator.dryrun}]}
`

// chainEngine is a test engine whose clock follows the events, as in replay.
func chainEngine(t *testing.T, t0 time.Time) (*Engine, *store.Store) {
	t.Helper()
	installYara(t, "shells", `rule php_exec { strings: $a = "shell_exec(" condition: $a }`)
	e, st, _ := newTestEngine(t, chainCfg)
	e.fake = clock.NewFake(t0)
	e.clock = e.fake
	return e, st
}

// chainEngineOn starts a second engine on st at now, as after a restart:
// it reloads the open incidents (T4).
func chainEngineOn(t *testing.T, st *store.Store, now time.Time) (*Engine, *store.Store) {
	t.Helper()
	ctx := context.Background()
	cfg, err := config.Parse([]byte(chainCfg))
	if err != nil {
		t.Fatal(err)
	}
	act := dryrun.New()
	_ = act.Provision(ctx, module.Deps{Log: slog.Default(), Clock: clock.Real{}}, module.EmptyConfig{})
	enf, _ := enforcer.NewLocal([]module.Actuator{act}, cfg.NeverTouch(), 0, clock.Real{}, slog.Default())
	e, err := New(ctx, cfg, Options{Store: st, Enforcer: enf, Sources: []NamedSource{}})
	if err != nil {
		t.Fatal(err)
	}
	e.fake = clock.NewFake(now)
	e.clock = e.fake
	e.restoreIncidents(ctx)
	if e.corr.Open() == 0 {
		t.Fatal("no incident restored")
	}
	return e, st
}

// webshellChain plays one attacker's chain from t0: an upload POST, the
// scan flagging the file, a shell started by PHP-FPM worker 1171 in cwd,
// then the given workers crashing, each after uptime seconds.
func webshellChain(t *testing.T, e *Engine, ip string, t0 time.Time, sha, cwd string, worker int, crashed []int, uptime float64) {
	t.Helper()
	ctx := context.Background()
	var queued []model.RawRecord
	e.inject.emit = func(r model.RawRecord) bool { queued = append(queued, r); return true }
	e.process(ctx, model.RawRecord{Tag: "nginx", Line: fmt.Sprintf(`%s - - [%s] "POST /upload.php HTTP/1.1" 200 7 "-" "curl/8.5"`, ip, t0.Format("02/Jan/2006:15:04:05 -0700"))})
	e.fake.Jump(t0.Add(30 * time.Second))
	hit := scan.Hit{Rule: "shells-php-exec", Path: "/var/www/html/uploads/x.php", SHA256: strings.Repeat(sha, 32), Size: 40, MTime: t0.Add(time.Second), New: true}
	if _, err := e.SubmitScan(ctx, scan.Report{Hits: []scan.Hit{hit}}); err != nil {
		t.Fatal(err)
	}
	for _, r := range queued {
		e.process(ctx, r)
	}
	at := t0.Add(2 * time.Minute).Unix()
	for _, line := range []string{
		fmt.Sprintf(`type=SYSCALL msg=audit(%d.000:340): arch=c000003e syscall=59 success=yes exit=0 ppid=%d pid=%d auid=4294967295 uid=33 gid=33 euid=33 comm="sh" exe="/usr/bin/dash" key="warden-exec"`, at, worker, worker+1),
		fmt.Sprintf(`type=EXECVE msg=audit(%d.000:340): argc=3 a0="sh" a1="-c" a2="id"`, at),
		fmt.Sprintf(`type=CWD msg=audit(%d.000:340): cwd=%q`, at, cwd),
		fmt.Sprintf(`type=PROCTITLE msg=audit(%d.000:340): proctitle=7368`, at),
	} {
		e.process(ctx, model.RawRecord{Tag: "auditd", Line: line})
	}
	for i, pid := range crashed {
		ts := t0.Add(3*time.Minute + time.Duration(i)*2*time.Second).In(time.Local).Format("02-Jan-2006 15:04:05")
		e.process(ctx, model.RawRecord{Tag: "fault", Line: fmt.Sprintf("[%s] WARNING: [pool www] child %d exited on signal 11 (SIGSEGV - core dumped) after %.6f seconds from start", ts, pid, uptime)})
	}
}

// linksOf returns the incident for key, which must be the only one, and
// how its links came in.
func linksOf(t *testing.T, st *store.Store, key string) (model.Incident, []string, []string) {
	t.Helper()
	incs, err := st.ListIncidents(context.Background(), key, time.Time{}, 5)
	if err != nil || len(incs) != 1 {
		t.Fatalf("%s: incidents %+v %v", key, incs, err)
	}
	inc := incs[0]
	var via, rules []string
	for _, l := range inc.Links {
		via = append(via, l.Via)
		if l.Anchor == "" || l.Signal == "" || l.Key == inc.Key || l.Reason == "" {
			t.Errorf("link %+v", l)
		}
	}
	for _, s := range inc.Signals {
		rules = append(rules, s.RuleID)
	}
	return inc, via, rules
}

// The milestone demo's step 4: a webshell upload tied to its requester, a
// shell the webshell starts in its folder, and the PHP-FPM worker that ran
// it crashing, end in one incident keyed on the requester, with each link
// recorded. A shell elsewhere, other crashes, and a crash of a process that
// started after the shell (a reused pid) or with no uptime keep their own
// incidents.
func TestWebshellChainOneIncident(t *testing.T) {
	tests := []struct {
		name      string
		cwd       string  // the shell's working directory
		crashed   []int   // PHP-FPM children that crash; 1171 ran the shell
		uptime    float64 // seconds each crashed child ran; -1: the log has none
		wantLinks []string
		wantApart []string // keys that keep their own incident
	}{
		{"shell in the upload folder, its worker crashes", "/var/www/html/uploads", []int{1100, 1171, 1200, 1201, 1202}, 900, []string{"dir", "pid"}, nil},
		{"shell in the upload folder, other workers crash", "/var/www/html/uploads", []int{1100, 1200, 1201, 1202, 1203}, 900, []string{"dir"}, []string{"comm:php-fpm"}},
		{"shell elsewhere", "/", []int{1100, 1171, 1200, 1201, 1202}, 900, nil, []string{"user:33|exe:/usr/bin/dash"}},
		{"the crashed 1171 started after the shell: a reused pid", "/var/www/html/uploads", []int{1100, 1171, 1200, 1201, 1202}, 30, []string{"dir"}, []string{"comm:php-fpm"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t0 := time.Date(2026, 11, 19, 2, 10, 0, 0, time.UTC)
			e, st := chainEngine(t, t0)
			webshellChain(t, e, "203.0.113.66", t0, "cd", tt.cwd, 1171, tt.crashed, tt.uptime)
			st.Flush()

			inc, via, rules := linksOf(t, st, "src_ip:203.0.113.66")
			if !slices.Equal(via, tt.wantLinks) {
				t.Fatalf("links via %v, want %v (%+v)", via, tt.wantLinks, inc.Links)
			}
			if len(tt.wantLinks) > 0 && !slices.Contains(rules, "exec-service-shell") {
				t.Fatalf("rules %v: no shell", rules)
			}
			if slices.Contains(tt.wantLinks, "pid") != slices.Contains(rules, "service-crash-loop") {
				t.Fatalf("rules %v, links %v", rules, tt.wantLinks)
			}
			// The links stay on the stored signals, for a restart (T4).
			if len(tt.wantLinks) > 0 && !slices.ContainsFunc(inc.Signals, func(s model.Signal) bool { return len(s.Entities) > 0 }) {
				t.Fatal("stored signals carry no entities")
			}
			for _, k := range tt.wantApart {
				if apart, _ := st.ListIncidents(context.Background(), k, time.Time{}, 5); len(apart) != 1 {
					t.Fatalf("%s: %d incidents, want its own", k, len(apart))
				}
			}
		})
	}
}

// Two attackers upload a webshell to the same path an hour apart, each
// starting a shell there and crashing workers (the second one's worker reuses
// the first one's pid). Each attacker's shell and crash loop end in that
// attacker's own incident, never the other's, also after a restart.
func TestWebshellChainTwoAttackers(t *testing.T) {
	const a, b = "203.0.113.66", "198.51.100.77"
	tests := []struct {
		name     string
		restart  bool // reload the open incidents between the attackers (T4)
		bWorker  int  // the worker that runs B's shell
		bCrashed []int
	}{
		{"B's worker is new", false, 2171, []int{2100, 2171, 2200, 2201, 2202}},
		{"B's worker reuses A's pid", false, 1171, []int{2100, 1171, 2200, 2201, 2202}},
		{"a restart between the attackers", true, 1171, []int{2100, 1171, 2200, 2201, 2202}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t0 := time.Date(2026, 11, 19, 2, 10, 0, 0, time.UTC)
			e, st := chainEngine(t, t0)
			webshellChain(t, e, a, t0, "aa", "/var/www/html/uploads", 1171, []int{1100, 1171, 1200, 1201, 1202}, 900)
			// A keeps A's incident open with a probe 50 minutes in.
			e.process(context.Background(), model.RawRecord{Tag: "nginx", Line: fmt.Sprintf(`%s - - [%s] "GET /.env HTTP/1.1" 404 7 "-" "sqlmap/1.7"`, a, t0.Add(50*time.Minute).Format("02/Jan/2006:15:04:05 -0700"))})
			if tt.restart {
				st.Flush()
				e2, _ := chainEngineOn(t, st, t0.Add(55*time.Minute))
				e = e2
			}
			// B's workers started 10 minutes before B's upload, after A's shell.
			webshellChain(t, e, b, t0.Add(time.Hour), "bb", "/var/www/html/uploads", tt.bWorker, tt.bCrashed, 600)
			st.Flush()

			for _, k := range []string{a, b} {
				inc, via, rules := linksOf(t, st, "src_ip:"+k)
				if !slices.Equal(via, []string{"dir", "pid"}) {
					t.Fatalf("%s: links via %v, want dir and pid (%+v)", k, via, inc.Links)
				}
				if n := len(slices.DeleteFunc(slices.Clone(rules), func(r string) bool { return r != "exec-service-shell" })); n != 1 {
					t.Fatalf("%s: %d shells (%v), want its own one", k, n, rules)
				}
				if !slices.Contains(rules, "upload-then-flagged") || !slices.Contains(rules, "service-crash-loop") {
					t.Fatalf("%s: rules %v", k, rules)
				}
			}
		})
	}
}
