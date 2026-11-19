package journald

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/module"
)

func TestFields(t *testing.T) {
	prov := func(cfg string) (*Source, error) {
		var n yaml.Node
		if err := yaml.Unmarshal([]byte(cfg), &n); err != nil {
			t.Fatal(err)
		}
		s := &Source{}
		return s, s.Provision(context.Background(), module.Deps{Name: "j"}, &n)
	}
	s, err := prov("fields: [UNIT, COREDUMP_EXE, COREDUMP_SIGNAL_NAME, ABSENT]")
	if err != nil {
		t.Fatal(err)
	}
	line := []byte(`{"MESSAGE":"Process 42 (nginx) dumped core.","SYSLOG_IDENTIFIER":"systemd-coredump","UNIT":"nginx.service","COREDUMP_EXE":[47,117,115,114],"COREDUMP_SIGNAL_NAME":["SIGSEGV","SIGABRT"],"_COMM":"systemd-coredum"}`)
	var e entry
	if err := json.Unmarshal(line, &e); err != nil {
		t.Fatal(err)
	}
	r := s.record(line, &e, time.Time{})
	if r.Meta["UNIT"] != "nginx.service" || r.Meta["COREDUMP_EXE"] != "/usr" || r.Meta["COREDUMP_SIGNAL_NAME"] != "SIGSEGV" ||
		r.Meta["ident"] != "systemd-coredump" || r.Meta["comm"] != "systemd-coredum" || r.Line != "Process 42 (nginx) dumped core." {
		t.Fatalf("meta %v", r.Meta)
	}
	if _, ok := r.Meta["ABSENT"]; ok {
		t.Error("absent field set")
	}
	for _, bad := range []string{"fields: [unit]", "fields: [\"A B\"]", "fields: [" + repeat("F,", 33) + "F]"} {
		if _, err := prov(bad); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}

func repeat(s string, n int) string {
	out := ""
	for range n {
		out += s
	}
	return out
}

func TestMatchesAndFaultTag(t *testing.T) {
	prov := func(yml string) (*Source, error) {
		var n yaml.Node
		if err := yaml.Unmarshal([]byte(yml), &n); err != nil {
			t.Fatal(err)
		}
		s := &Source{}
		return s, s.Provision(context.Background(), module.Deps{Name: "faults"}, n.Content[0])
	}
	s, err := prov("{kernel: true, matches: [[SYSLOG_IDENTIFIER=systemd-coredump], [_PID=1, _UID=0]]}")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(s.args(""), " ")
	if !strings.HasSuffix(got, "SYSLOG_IDENTIFIER=systemd-coredump + _PID=1 _UID=0 + _TRANSPORT=kernel") {
		t.Fatalf("args: %s", got)
	}
	for in, want := range map[string]string{
		"{kernel: true, units: [nginx.service]}": "of their own",
		"{matches: [[nonsense]]}":                "not FIELD=value",
		"{matches: [[A=b c]]}":                   "not FIELD=value",
		"{matches: [[]]}":                        "1 to 8",
	} {
		if _, err := prov(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", in, err, want)
		}
	}

	// Only journald-trusted origins are tagged fault.
	for name, tt := range map[string]struct {
		line string
		tag  string
	}{
		"kernel":           {`{"MESSAGE":"nginx[5678]: segfault at 0","_TRANSPORT":"kernel","__REALTIME_TIMESTAMP":"1"}`, "fault"},
		"coredump as root": {`{"MESSAGE":"Process 5 (java) of user 998 dumped core.","_COMM":"systemd-coredump","_UID":"0","COREDUMP_UNIT":"jira.service","COREDUMP_SIGNAL_NAME":"SIGSEGV"}`, "fault"},
		"pid 1":            {`{"MESSAGE":"nginx.service: Main process exited, code=dumped, status=11/SEGV","_PID":"1","_UID":"0"}`, "fault"},
		"logger -t kernel": {`{"MESSAGE":"nginx[1]: segfault at 0","SYSLOG_IDENTIFIER":"kernel","_COMM":"logger","_UID":"1000","_TRANSPORT":"syslog"}`, ""},
		"fake coredump":    {`{"MESSAGE":"Process 5 (java) of user 998 dumped core.","_COMM":"systemd-coredump","_UID":"1000"}`, ""},
	} {
		var e entry
		if err := json.Unmarshal([]byte(tt.line), &e); err != nil {
			t.Fatal(err)
		}
		r := s.record([]byte(tt.line), &e, time.Time{})
		if r.Tag != tt.tag {
			t.Errorf("%s: tag %q, want %q", name, r.Tag, tt.tag)
		}
		if name == "coredump as root" && (r.Meta["COREDUMP_UNIT"] != "jira.service" || r.Meta["COREDUMP_SIGNAL_NAME"] != "SIGSEGV") {
			t.Errorf("coredump meta: %v", r.Meta)
		}
	}
}
