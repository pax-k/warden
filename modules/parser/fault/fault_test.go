package fault

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func newParser(t *testing.T) *Parser {
	t.Helper()
	p := &Parser{}
	if err := p.Provision(context.Background(), module.Deps{Clock: clock.NewFake(time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC))}, module.EmptyConfig{}); err != nil {
		t.Fatal(err)
	}
	return p
}

// want is "fault comm [key=value …]".
func check(t *testing.T, name string, evs []model.Event, want string) {
	t.Helper()
	if want == "" {
		if len(evs) != 0 {
			t.Errorf("%s: want no event, got %+v", name, evs[0].Fields)
		}
		return
	}
	if len(evs) != 1 || evs[0].Kind != model.KindServiceFault || evs[0].SrcIP.IsValid() {
		t.Fatalf("%s: events %+v", name, evs)
	}
	f := evs[0].Fields
	parts := strings.Fields(want)
	if f[model.FieldFault] != parts[0] || f[model.FieldComm] != parts[1] {
		t.Errorf("%s: fault=%q comm=%q, want %q %q (%v)", name, f[model.FieldFault], f[model.FieldComm], parts[0], parts[1], f)
	}
	for _, kv := range parts[2:] {
		k, v, _ := strings.Cut(kv, "=")
		if f[k] != v {
			t.Errorf("%s: %s=%q, want %q (%v)", name, k, f[k], v, f)
		}
	}
}

// Every line in testdata/faults, as a file source tagged "fault" reads it.
func TestFixtureFiles(t *testing.T) {
	p := newParser(t)
	want := map[string][]string{
		"kern.log": {
			"segv nginx origin=kernel pid=5678 signal=SEGV",
			"segv php-fpm8.2 origin=kernel pid=6001",
			"oom java origin=kernel pid=7001",
			"oom php-fpm8.2 pid=7002",
			"", // a sudo line that only looks like a kernel segfault
		},
		"syslog": {
			"core nginx origin=systemd-coredump pid=5678 uid=33",
			"core java pid=7003 uid=998 signal=ABRT",
			"core jira origin=systemd unit=jira.service signal=SEGV",
			"abort php8.2-fpm unit=php8.2-fpm.service signal=ABRT",
			"restart jira unit=jira.service",
			"restart nginx unit=nginx.service planned=true",
			"", // Started …
		},
		"nginx-error.log": {"segv nginx origin=nginx pid=5679 signal=SEGV", "abort nginx pid=5680 signal=ABRT", ""},
		"php-fpm.log":     {"segv php-fpm origin=php-fpm pool=www pid=6002 signal=SEGV uptime=1.234567", "", "memlimit php origin=php"},
		"jvm.log":         {"jvm-fatal java origin=jvm", "", ""},
	}
	for file, lines := range want {
		f, err := os.Open(filepath.Join("..", "..", "..", "testdata", "faults", file))
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		i := 0
		for sc.Scan() {
			if i >= len(lines) {
				t.Fatalf("%s: more lines than expected", file)
			}
			r := &model.RawRecord{Tag: "fault", Line: sc.Text(), Meta: map[string]string{"path": file}}
			if !p.Accepts(r) {
				t.Fatal("tag fault not accepted")
			}
			evs, err := p.Parse(r)
			if err != nil {
				t.Fatal(err)
			}
			check(t, fmt.Sprintf("%s:%d", file, i+1), evs, lines[i])
			i++
		}
		f.Close()
		if i != len(lines) {
			t.Fatalf("%s: %d lines, want %d", file, i, len(lines))
		}
	}
}

// Journal records (tagged fault by source.journald for trusted origins).
func TestJournalRecords(t *testing.T) {
	p := newParser(t)
	at := time.Date(2026, 11, 18, 9, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name string
		meta map[string]string
		line string
		want string
	}{
		{"kernel", map[string]string{"ident": "kernel", "_TRANSPORT": "kernel"}, "nginx[5678]: segfault at 0 ip 0000 sp 0000 error 4 in nginx[55d1+12]", "segv nginx pid=5678"},
		{"structured core dump", map[string]string{"ident": "systemd-coredump", "comm": "systemd-coredump", "uid": "0",
			"COREDUMP_PID": "7003", "COREDUMP_COMM": "java", "COREDUMP_UID": "998", "COREDUMP_UNIT": "jira.service", "COREDUMP_SIGNAL_NAME": "SIGSEGV"},
			"Process 7003 (java) of user 998 dumped core.", "core java unit=jira.service signal=SEGV uid=998"},
		{"pid 1", map[string]string{"ident": "systemd", "pid": "1", "uid": "0", "unit": "init.scope"}, "nginx.service: Main process exited, code=killed, status=11/SEGV", "segv nginx unit=nginx.service origin=systemd"},
		{"jvm on stdout", map[string]string{"ident": "java", "unit": "jira.service", "pid": "7004"}, "# A fatal error has been detected by the Java Runtime Environment:", "jvm-fatal java unit=jira.service pid=7004"},
		{"nothing", map[string]string{"ident": "systemd", "pid": "1"}, "Started Session 3 of User root.", ""},
	} {
		evs, err := p.Parse(&model.RawRecord{Tag: "fault", Time: at, Line: tt.line, Meta: tt.meta})
		if err != nil {
			t.Fatal(err)
		}
		check(t, tt.name, evs, tt.want)
		if len(evs) == 1 && !evs[0].Time.Equal(at) {
			t.Errorf("%s: time %s, want the journal's", tt.name, evs[0].Time)
		}
	}
	if p.Accepts(&model.RawRecord{Tag: "sshd"}) {
		t.Fatal("accepted another tag")
	}
}

// Hostile lines: long names and lookalikes do not make events or panics.
func TestHostile(t *testing.T) {
	p := newParser(t)
	for _, line := range []string{
		strings.Repeat("a", 200) + "[1]: segfault at 0 ip 0 sp 0 error 4",
		"Process 1 (" + strings.Repeat("x", 100) + ") of user 0 dumped core.",
		"[pool www] child 1 exited on signal 11",
		strings.Repeat("\x00", 1000),
	} {
		if evs, _ := p.Parse(&model.RawRecord{Tag: "fault", Line: line, Meta: map[string]string{"ident": "kernel", "_TRANSPORT": "kernel"}}); len(evs) != 0 {
			t.Errorf("%.20q: %+v", line, evs[0].Fields)
		}
	}
}

// A journald source configured with tag: fault tags everything it reads; the
// parser still makes kernel, coredump and PID 1 faults only from records
// journald says come from there.
func TestJournalOriginChecked(t *testing.T) {
	p := newParser(t)
	for name, tt := range map[string]struct {
		meta map[string]string
		line string
		want string
	}{
		"logger -t kernel": {map[string]string{"ident": "kernel", "comm": "logger", "uid": "1000", "_TRANSPORT": "syslog"}, "x[1]: segfault at 0 ip 0 sp 0 error 4", ""},
		"real kernel":      {map[string]string{"ident": "kernel", "comm": "", "uid": "", "_TRANSPORT": "kernel"}, "x[1]: segfault at 0 ip 0 sp 0 error 4", "segv x"},
		"fake coredump": {map[string]string{"ident": "systemd-coredump", "comm": "bash", "uid": "1000", "COREDUMP_PID": "5", "COREDUMP_COMM": "nginx"},
			"Process 5 (nginx) of user 33 dumped core.", ""},
		"fake pid 1":     {map[string]string{"ident": "systemd", "comm": "bash", "uid": "1000", "pid": "4242"}, "nginx.service: Main process exited, code=dumped, status=11/SEGV", ""},
		"real pid 1":     {map[string]string{"ident": "systemd", "comm": "systemd", "uid": "0", "pid": "1"}, "nginx.service: Main process exited, code=dumped, status=11/SEGV", "core nginx"},
		"stop with TERM": {map[string]string{"ident": "systemd", "comm": "systemd", "uid": "0", "pid": "1"}, "jira.service: Main process exited, code=killed, status=15/TERM", ""},
		"killed by KILL": {map[string]string{"ident": "systemd", "comm": "systemd", "uid": "0", "pid": "1"}, "jira.service: Main process exited, code=killed, status=9/KILL", "signal jira"},
	} {
		evs, err := p.Parse(&model.RawRecord{Tag: "fault", Line: tt.line, Meta: tt.meta})
		if err != nil {
			t.Fatal(err)
		}
		check(t, name, evs, tt.want)
	}
}
