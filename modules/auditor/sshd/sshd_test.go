package sshd

import (
	"context"
	"os"
	"path/filepath"
	"testing"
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
