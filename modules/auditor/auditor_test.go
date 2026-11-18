package auditor_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/modules/auditor/listeners"
	"github.com/pax-k/warden/modules/auditor/lynis"
	"github.com/pax-k/warden/modules/auditor/sshd"
	"github.com/pax-k/warden/modules/auditor/sysctl"
	"github.com/pax-k/warden/modules/auditor/updates"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func node(t *testing.T, s string) module.Config {
	t.Helper()
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(s), &n); err != nil {
		t.Fatal(err)
	}
	return n.Content[0]
}

func ids(fs []model.Finding) map[string]model.Severity {
	out := map[string]model.Severity{}
	for _, f := range fs {
		out[f.CheckID] = f.Severity
	}
	return out
}

func TestSSHD(t *testing.T) {
	a := &sshd.Auditor{}
	if err := a.Provision(context.Background(), module.Deps{}, node(t, "path: sshd/testdata/sshd_config")); err != nil {
		t.Fatal(err)
	}
	fs, err := a.Audit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := ids(fs)
	if got["root-login"] != model.SevHigh || got["x11-forwarding"] != model.SevLow {
		t.Fatalf("missing expected findings: %v", got)
	}
	if _, ok := got["password-auth"]; ok {
		t.Fatal("Include'd file sets PasswordAuthentication no first; must not be flagged")
	}
}

func TestListeners(t *testing.T) {
	a := &listeners.Auditor{}
	_ = a.Provision(context.Background(), module.Deps{}, node(t, "proc_root: listeners/testdata\nexpected: [22, 80]"))
	fs, err := a.Audit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := ids(fs)
	// 3306 on 127.0.0.1 and 631 on ::1 are loopback; 22 and 80 expected; 6379 (0x18EB) is not.
	if len(got) != 1 || got["port-6379"] != model.SevMedium {
		t.Fatalf("got %v", got)
	}
}

func TestSysctl(t *testing.T) {
	root := t.TempDir()
	write := func(key, v string) {
		p := filepath.Join(root, "sys", filepath.FromSlash(key))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte(v+"\n"), 0o644)
	}
	write("net/ipv4/tcp_syncookies", "1")
	write("kernel/randomize_va_space", "0")
	a := &sysctl.Auditor{}
	_ = a.Provision(context.Background(), module.Deps{}, node(t, "proc_root: "+root))
	fs, _ := a.Audit(context.Background())
	if got := ids(fs); len(got) != 1 || got["kernel.randomize_va_space"] != model.SevHigh {
		t.Fatalf("got %v", got)
	}
}

func TestLynisAndApt(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.dat")
	_ = os.WriteFile(p, []byte("warning[]=SSH-7408|Weak SSH setting|-|Harden sshd|\nsuggestion[]=KRNL-6000|Tune sysctl|-|-|\nos=Linux\n"), 0o644)
	fs, err := lynis.ParseReport(p)
	if err != nil || len(fs) != 2 || fs[0].Severity != model.SevMedium || fs[0].Remediation != "Harden sshd" {
		t.Fatalf("lynis: %v %+v", err, fs)
	}
	total, sec := updates.CountApt([]byte("Inst openssl [3.0.2] (3.0.2-1 Ubuntu:22.04/jammy-security [amd64])\nInst vim [1] (2 Ubuntu:22.04/jammy-updates [amd64])\nConf openssl\n"))
	if total != 2 || sec != 1 {
		t.Fatalf("apt: %d %d", total, sec)
	}
}
