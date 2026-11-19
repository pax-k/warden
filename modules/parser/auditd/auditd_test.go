package auditd

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func newParser(t *testing.T) (*Parser, map[string]uint64) {
	t.Helper()
	counts := map[string]uint64{}
	p := &Parser{}
	if err := p.Provision(context.Background(), module.Deps{Count: func(n string, v uint64) { counts[n] += v }}, nil); err != nil {
		t.Fatal(err)
	}
	return p, counts
}

func feed(t *testing.T, p *Parser, lines []string) []model.Event {
	t.Helper()
	var out []model.Event
	for _, l := range lines {
		r := model.RawRecord{Tag: "auditd", Line: l}
		if !p.Accepts(&r) {
			t.Fatal("tag auditd not accepted")
		}
		evs, err := p.Parse(&r)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, evs...)
	}
	return out
}

// Recorded on the lab VM (Debian 12, auditd ENRICHED): www-data running
// sh -c id, its child id, and /tmp/x with hostile arguments.
func TestExecFixtures(t *testing.T) {
	b, err := os.ReadFile("testdata/exec.log")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := newParser(t)
	evs := feed(t, p, strings.Split(strings.TrimSpace(string(b)), "\n"))
	if len(evs) != 3 {
		t.Fatalf("%d events: %+v", len(evs), evs)
	}
	sh, id, x := evs[0], evs[1], evs[2]
	want := map[string]string{model.FieldExe: "/usr/bin/dash", model.FieldComm: "sh", model.FieldArgv: "sh -c id", model.FieldUID: "33",
		model.FieldPID: "1172", model.FieldPPID: "1171", model.FieldAUID: "501", model.FieldCwd: "/", model.FieldAuditKey: "warden-exec", "success": "yes"}
	for k, v := range want {
		if sh.Fields[k] != v {
			t.Errorf("sh %s = %q, want %q", k, sh.Fields[k], v)
		}
	}
	if sh.Kind != model.KindProcExec || sh.User != "www-data" || sh.SrcIP.IsValid() || sh.Time.UnixMilli() != 1795073471868 {
		t.Fatalf("sh event %+v", sh)
	}
	if id.Fields[model.FieldParentComm] != "dash" || id.Fields[model.FieldArgv] != "id" {
		t.Fatalf("id event %+v", id.Fields)
	}
	// Hex-encoded arguments decode, then stay quoted text; the long one is
	// cut at 256 bytes.
	a := x.Fields[model.FieldArgv]
	if !strings.HasPrefix(a, `/tmp/x "arg with \"quotes\"" "line\nbreak" `) || strings.Count(a, "A") != maxArg || strings.ContainsAny(a, "\n\x1d") {
		t.Fatalf("argv %q", a)
	}
	if x.Fields[model.FieldExe] != "/tmp/x" || !strings.Contains(x.Raw, "argc=4") {
		t.Fatalf("x event %+v", x)
	}
}

// Hostile and broken input: bounded, never a panic, no event for half a
// record, and a group without its PROCTITLE is still emitted later.
func TestHostile(t *testing.T) {
	p, counts := newParser(t)
	sys := func(serial, exe string) string {
		return `type=SYSCALL msg=audit(1795073500.000:` + serial + `): arch=c000003e syscall=59 success=no exit=-2 ppid=1 pid=2 uid=33 comm="x" exe=` + exe + ` key="warden-exec"`
	}
	many := make([]string, 0, 200)
	for i := range 200 {
		many = append(many, "a"+itoa(i)+`="`+strings.Repeat("B", 100)+`"`)
	}
	evs := feed(t, p, []string{
		"", "garbage", "type=SYSCALL msg=audit(", "type=SYSCALL msg=audit(x:1): a=b", "type=EXECVE msg=audit(1.0:): argc=1",
		sys("10", `2F746D702F7A`), // hex exe, no EXECVE: not an exec, nothing emitted
		"type=PROCTITLE msg=audit(1795073500.000:10): proctitle=78",
		sys("11", `"/usr/bin/curl"`),
		"type=EXECVE msg=audit(1795073500.000:11): argc=500 " + strings.Join(many, " "),
		// a long argument split in parts, then the record that closes 11 never comes
		sys("12", `"/usr/bin/python3"`),
		"type=EXECVE msg=audit(1795073510.000:12): argc=3 a0=\"python3\" a1=\"-c\" a2_len=12 a2[0]=696D706F7274 a2[1]=206F73",
		"type=PROCTITLE msg=audit(1795073510.000:12): proctitle=78",
	})
	if len(evs) != 2 {
		t.Fatalf("%d events %+v", len(evs), evs)
	}
	if a := evs[0].Fields[model.FieldArgv]; len(a) > maxArgv+4 || !strings.HasSuffix(a, " …") || evs[0].Fields["success"] != "no" {
		t.Fatalf("bounded argv %d %q", len(a), a[:40])
	}
	if a := evs[1].Fields[model.FieldArgv]; a != `python3 -c "import os"` {
		t.Fatalf("split arg %q", a)
	}
	// More than 64 arguments: the cut is marked.
	var args []string
	for i := range 70 {
		args = append(args, "a"+itoa(i)+`="x"`)
	}
	more := feed(t, p, []string{sys("13", `"/bin/sh"`), "type=EXECVE msg=audit(1795073511.000:13): argc=70 " + strings.Join(args, " "), "type=EOE msg=audit(1795073511.000:13): "})
	if len(more) != 1 || !strings.HasSuffix(more[0].Fields[model.FieldArgv], "x …") || strings.Count(more[0].Fields[model.FieldArgv], "x") != maxArgs {
		t.Fatalf("70 args: %+v", more)
	}
	// An EXECVE whose SYSCALL never came is counted, not emitted.
	feed(t, p, []string{"type=EXECVE msg=audit(1795073520.000:20): argc=1 a0=\"x\"", "type=PROCTITLE msg=audit(1795073520.000:20): proctitle=78"})
	if counts["warden_parser_auditd_incomplete_total"] != 1 {
		t.Fatalf("counts %v", counts)
	}
	// At most maxPending groups are held.
	for i := range maxPending * 3 {
		feed(t, p, []string{sys(itoa(1000+i), `"/bin/true"`)})
	}
	if len(p.pending) > maxPending || len(p.order) != len(p.pending) {
		t.Fatalf("%d pending, %d ordered", len(p.pending), len(p.order))
	}
}

func FuzzParse(f *testing.F) {
	f.Add(`type=EXECVE msg=audit(1.5:2): argc=2 a0="x" a1=41`)
	f.Add("type=SYSCALL msg=audit(1.5:2): exe=\"/x\" key=\"k\"\x1dUID=\"w\"")
	f.Fuzz(func(t *testing.T, line string) {
		p := &Parser{}
		_ = p.Provision(context.Background(), module.Deps{}, nil)
		for range 3 {
			_, _ = p.Parse(&model.RawRecord{Tag: "auditd", Line: line})
		}
		_, _ = p.Parse(&model.RawRecord{Tag: "auditd", Line: "type=PROCTITLE msg=audit(1.5:2): proctitle=78"})
	})
}

func itoa(i int) string { return strconv.Itoa(i) }
