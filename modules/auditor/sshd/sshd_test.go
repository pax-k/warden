package sshd

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pax-k/warden/pkg/model"
)

func TestSplitKeyword(t *testing.T) {
	for line, want := range map[string][2]string{
		"PermitRootLogin yes":          {"permitrootlogin", "yes"},
		"PermitRootLogin=yes":          {"permitrootlogin", "yes"},
		"PermitRootLogin = yes":        {"permitrootlogin", "yes"},
		"PermitRootLogin\t yes":        {"permitrootlogin", "yes"},
		"AllowUsers  alice   bob":      {"allowusers", "alice bob"},
		"PermitEmptyPasswords=yes":     {"permitemptypasswords", "yes"},
		"Include sshd_config.d/*.conf": {"include", "sshd_config.d/*.conf"},
	} {
		if k, v := splitKeyword(line); k != want[0] || v != want[1] {
			t.Errorf("%q: got %q %q", line, k, v)
		}
	}
}

// "Keyword=value" is valid sshd syntax and used to hide dangerous settings
// from the audit.
func TestAuditEqualsSyntax(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(p, []byte("PermitEmptyPasswords=yes\nPermitRootLogin = yes\nPasswordAuthentication=no\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs, err := (&Auditor{path: p}).Audit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range fs {
		got[f.CheckID] = true
	}
	if !got["empty-passwords"] || !got["root-login"] || got["password-auth"] {
		t.Fatalf("findings: %v", got)
	}
}

func TestParseTestdata(t *testing.T) {
	cfg, err := Parse("testdata/sshd_config")
	if err != nil {
		t.Fatal(err)
	}
	if cfg["permitrootlogin"] == "" || cfg["x11forwarding"] != "yes" {
		t.Fatalf("parsed: %v", cfg)
	}
}

// Every finding with one setting to change carries a typed fix; the ones
// that can lock someone out are marked risky.
func TestFindingsCarryFixes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(p, []byte("PermitRootLogin yes\nPasswordAuthentication yes\nX11Forwarding yes\nMaxAuthTries 6\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &Auditor{path: p}
	fs, err := a.Audit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range fs {
		if f.Fix == nil || f.Fix.Kind != "sshd" {
			t.Fatalf("%s has no sshd fix", f.CheckID)
		}
		got[f.Fix.Key] = f.Fix.Value + "|" + f.Fix.Risk
	}
	want := map[string]string{
		"PermitRootLogin":        "prohibit-password|",
		"PasswordAuthentication": "no|locks out every account without a working SSH key",
		"X11Forwarding":          "no|",
		"MaxAuthTries":           "3|",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
}

// Keys names exactly the keywords the fixes set.
func TestKeysMatchFixes(t *testing.T) {
	got := map[string]bool{}
	for _, conf := range []string{
		"PermitEmptyPasswords yes\nPermitRootLogin yes\nPasswordAuthentication yes\nX11Forwarding yes\nMaxAuthTries 6\n",
		"PasswordAuthentication no\nUsePAM yes\nKbdInteractiveAuthentication yes\n",
	} {
		p := filepath.Join(t.TempDir(), "sshd_config")
		if err := os.WriteFile(p, []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
		fs, err := (&Auditor{path: p}).Audit(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			if f.Fix != nil {
				got[f.Fix.Key] = true
			}
		}
	}
	for _, k := range Keys {
		if !got[k] {
			t.Errorf("Keys has %s, but no fix sets it", k)
		}
		delete(got, k)
	}
	for k := range got {
		t.Errorf("a fix sets %s, but Keys lacks it", k)
	}
}

// warden's own drop-in: a hand edit, and a fix another file overrides.
func TestDrift(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")
	_ = os.MkdirAll(filepath.Join(dir, "sshd_config.d"), 0o755)
	_ = os.WriteFile(main, []byte("Include "+dir+"/sshd_config.d/*.conf\nPasswordAuthentication no\n"), 0o644)
	lines := []string{"X11Forwarding no"}
	write := func(name string, body []string) {
		b := "# Written by warden harden apply.\n" + model.HardenSumPrefix + model.HardenSum(lines) + "\n" + strings.Join(body, "\n") + "\n"
		_ = os.WriteFile(filepath.Join(dir, "sshd_config.d", name), []byte(b), 0o644)
	}
	a := &Auditor{path: main}
	ids := func() (out []string) {
		fs, _ := a.Audit(context.Background())
		for _, f := range fs {
			out = append(out, f.CheckID)
		}
		return out
	}
	write("10-warden.conf", lines)
	if got := ids(); slices.Contains(got, "warden-fix-lost") || slices.Contains(got, "warden-file-edited") {
		t.Fatalf("clean: %v", got)
	}
	_ = os.WriteFile(filepath.Join(dir, "sshd_config.d", "00-site.conf"), []byte("X11Forwarding yes\n"), 0o644)
	if got := ids(); !slices.Contains(got, "warden-fix-lost") {
		t.Fatalf("overridden: %v", got)
	}
	write("10-warden.conf", []string{"X11Forwarding yes"})
	if got := ids(); !slices.Contains(got, "warden-file-edited") {
		t.Fatalf("edited: %v", got)
	}
}
