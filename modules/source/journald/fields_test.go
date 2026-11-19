package journald

import (
	"context"
	"encoding/json"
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
