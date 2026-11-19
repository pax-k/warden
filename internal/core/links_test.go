package core

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	_ "github.com/pax-k/warden/modules/parser/auditd"
	_ "github.com/pax-k/warden/modules/parser/fault"

	"github.com/pax-k/warden/internal/scan"
	"github.com/pax-k/warden/pkg/model"
)

// The milestone demo's step 4: a webshell upload tied to its requester, a
// shell the webshell starts in its folder, and the PHP-FPM worker that ran
// it crashing, end in one incident keyed on the requester, with each link
// recorded. A shell elsewhere and other crashes keep their own incidents.
func TestWebshellChainOneIncident(t *testing.T) {
	ctx := context.Background()
	installYara(t, "shells", `rule php_exec { strings: $a = "shell_exec(" condition: $a }`)
	tests := []struct {
		name      string
		cwd       string // the shell's working directory
		crashed   []int  // PHP-FPM children that crash; 1171 ran the shell
		wantLinks []string
		wantApart []string // keys that keep their own incident
	}{
		{"shell in the upload folder, its worker crashes", "/var/www/html/uploads", []int{1100, 1171, 1200, 1201, 1202}, []string{"dir", "pid"}, nil},
		{"shell in the upload folder, other workers crash", "/var/www/html/uploads", []int{1100, 1200, 1201, 1202, 1203}, []string{"dir"}, []string{"comm:php-fpm"}},
		{"shell elsewhere", "/", []int{1100, 1171, 1200, 1201, 1202}, nil, []string{"user:33|exe:/usr/bin/dash"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, st, _ := newTestEngine(t, `
host: test
parsers: [{module: parser.nginx}, {module: parser.auditd}, {module: parser.fault}]
detectors:
  - module: detector.filetraffic
  - module: detector.threshold
    config: { rule_files: [../../rules/exec.yaml, ../../rules/faults.yaml] }
scan: {roots: [/var/www]}
enforcer: {actuators: [{module: actuator.dryrun}]}
`)
			var queued []model.RawRecord
			e.inject.emit = func(r model.RawRecord) bool { queued = append(queued, r); return true }
			t0 := time.Date(2026, 11, 19, 2, 10, 0, 0, time.UTC)
			e.process(ctx, model.RawRecord{Tag: "nginx", Line: `203.0.113.66 - - [19/Nov/2026:02:10:00 +0000] "POST /upload.php HTTP/1.1" 200 7 "-" "curl/8.5"`})
			hit := scan.Hit{Rule: "shells-php-exec", Path: "/var/www/html/uploads/x.php", SHA256: strings.Repeat("cd", 32), Size: 40, MTime: t0.Add(time.Second), New: true}
			if _, err := e.SubmitScan(ctx, scan.Report{Hits: []scan.Hit{hit}}); err != nil {
				t.Fatal(err)
			}
			for _, r := range queued {
				e.process(ctx, r)
			}
			at := t0.Add(2 * time.Minute).Unix()
			for _, line := range []string{
				fmt.Sprintf(`type=SYSCALL msg=audit(%d.000:340): arch=c000003e syscall=59 success=yes exit=0 ppid=1171 pid=1172 auid=4294967295 uid=33 gid=33 euid=33 comm="sh" exe="/usr/bin/dash" key="warden-exec"`, at),
				fmt.Sprintf(`type=EXECVE msg=audit(%d.000:340): argc=3 a0="sh" a1="-c" a2="id"`, at),
				fmt.Sprintf(`type=CWD msg=audit(%d.000:340): cwd=%q`, at, tt.cwd),
				fmt.Sprintf(`type=PROCTITLE msg=audit(%d.000:340): proctitle=7368`, at),
			} {
				e.process(ctx, model.RawRecord{Tag: "auditd", Line: line})
			}
			for i, pid := range tt.crashed {
				ts := t0.Add(3*time.Minute + time.Duration(i)*2*time.Second).In(time.Local).Format("02-Jan-2006 15:04:05")
				e.process(ctx, model.RawRecord{Tag: "fault", Line: fmt.Sprintf("[%s] WARNING: [pool www] child %d exited on signal 11 (SIGSEGV - core dumped) after 1.2 seconds from start", ts, pid)})
			}
			st.Flush()

			incs, err := st.ListIncidents(ctx, "src_ip:203.0.113.66", time.Time{}, 5)
			if err != nil || len(incs) != 1 {
				t.Fatalf("incidents: %+v %v", incs, err)
			}
			inc := incs[0]
			var via []string
			for _, l := range inc.Links {
				via = append(via, l.Via)
				if l.Anchor == "" || l.Signal == "" || l.Key == inc.Key {
					t.Errorf("link %+v", l)
				}
			}
			if !slices.Equal(via, tt.wantLinks) {
				t.Fatalf("links via %v, want %v (%+v)", via, tt.wantLinks, inc.Links)
			}
			var rules []string
			for _, s := range inc.Signals {
				rules = append(rules, s.RuleID)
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
				if apart, _ := st.ListIncidents(ctx, k, time.Time{}, 5); len(apart) != 1 {
					t.Fatalf("%s: %d incidents, want its own", k, len(apart))
				}
			}
		})
	}
}
