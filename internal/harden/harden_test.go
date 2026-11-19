package harden

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func sshdFix(check, key, value, risk string) model.Finding {
	return model.Finding{Auditor: "auditor.sshd", CheckID: check, Fix: &model.Fix{Kind: model.FixSSHD, Key: key, Value: value, Risk: risk}}
}

func sysctlFix(key, value, risk string) model.Finding {
	return model.Finding{Auditor: "auditor.sysctl", CheckID: key, Fix: &model.Fix{Kind: model.FixSysctl, Key: key, Value: value, Risk: risk}}
}

var now = time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)

func status(p *Plan) map[string]string {
	out := map[string]string{}
	for _, e := range p.Entries {
		out[e.Fix.Key] = e.Status
	}
	return out
}

func TestSSHDPlans(t *testing.T) {
	findings := []model.Finding{
		sshdFix("x11-forwarding", "X11Forwarding", "no", ""),
		sshdFix("password-auth", "PasswordAuthentication", "no", "locks out"),
		sshdFix("max-auth-tries", "MaxAuthTries", "3", ""),
	}
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  map[string]string
		why   string // part of one reason
	}{
		{"debian layout: include first, an earlier drop-in", map[string]string{
			"etc/ssh/sshd_config":                      "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nX11Forwarding yes\n",
			"etc/ssh/sshd_config.d/00-early.conf":      "MaxAuthTries 6\n",
			"etc/ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication yes\n",
		}, map[string]string{"X11Forwarding": StatusApply, "PasswordAuthentication": StatusRisky, "MaxAuthTries": StatusOverridden}, "00-early.conf:1"},
		{"no include", map[string]string{
			"etc/ssh/sshd_config": "X11Forwarding yes\n",
		}, map[string]string{"X11Forwarding": StatusSkipped, "PasswordAuthentication": StatusSkipped, "MaxAuthTries": StatusSkipped}, "does not include"},
		{"include after the setting", map[string]string{
			"etc/ssh/sshd_config": "X11Forwarding yes\nInclude sshd_config.d/*.conf\n",
		}, map[string]string{"X11Forwarding": StatusOverridden, "PasswordAuthentication": StatusRisky, "MaxAuthTries": StatusApply}, "/etc/ssh/sshd_config:1"},
		{"include inside a match block", map[string]string{
			"etc/ssh/sshd_config": "Match User backup\n    Include /etc/ssh/sshd_config.d/*.conf\n",
		}, map[string]string{"X11Forwarding": StatusSkipped, "PasswordAuthentication": StatusSkipped, "MaxAuthTries": StatusSkipped}, "outside a Match block"},
		{"match all ends the block", map[string]string{
			"etc/ssh/sshd_config": "Match User backup\n    X11Forwarding yes\nMatch all\nInclude /etc/ssh/sshd_config.d/*.conf\n",
		}, map[string]string{"X11Forwarding": StatusOverridden, "PasswordAuthentication": StatusRisky, "MaxAuthTries": StatusApply}, "Match block"},
		{"a match block sets it", map[string]string{
			"etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nMatch User backup\n    X11Forwarding yes\n",
		}, map[string]string{"X11Forwarding": StatusOverridden, "PasswordAuthentication": StatusRisky, "MaxAuthTries": StatusApply}, "Match block"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := tree(t, tc.files)
			p, err := Build(root, findings, now)
			if err != nil {
				t.Fatal(err)
			}
			got := status(p)
			for k, v := range tc.want {
				if got[k] != v {
					t.Errorf("%s: %s, want %s (%+v)", k, got[k], v, p.Entries)
				}
			}
			var reasons []string
			for _, e := range p.Entries {
				reasons = append(reasons, e.Reason)
			}
			if !strings.Contains(strings.Join(reasons, "|"), tc.why) {
				t.Errorf("no reason mentions %q: %v", tc.why, reasons)
			}
			if _, err := os.Stat(filepath.Join(root, SSHDDropIn)); err == nil {
				t.Fatal("planning wrote the drop-in")
			}
		})
	}
}

// The diff adds the effective lines under warden's header; overridden ones
// are left out. Sources hash every file read.
func TestSSHDDiffAndSources(t *testing.T) {
	root := tree(t, map[string]string{
		"etc/ssh/sshd_config":                 "Include /etc/ssh/sshd_config.d/*.conf\nX11Forwarding yes\n",
		"etc/ssh/sshd_config.d/00-early.conf": "MaxAuthTries 6\n",
	})
	p, err := Build(root, []model.Finding{sshdFix("x11-forwarding", "X11Forwarding", "no", ""), sshdFix("max-auth-tries", "MaxAuthTries", "3", "")}, now)
	if err != nil {
		t.Fatal(err)
	}
	d := p.Diffs[SSHDDropIn]
	if !strings.Contains(d, "--- /dev/null") || !strings.Contains(d, "+X11Forwarding no") || strings.Contains(d, "MaxAuthTries") || !strings.Contains(d, "+# Written by warden harden apply") {
		t.Fatalf("diff:\n%s", d)
	}
	if len(p.Sources["/etc/ssh/sshd_config"]) != 64 || p.Sources[SSHDDropIn] != "absent" || len(p.Sources["/etc/ssh/sshd_config.d/00-early.conf"]) != 64 {
		t.Fatalf("sources %v", p.Sources)
	}
}

// A fix already in warden's file takes effect and changes nothing.
func TestAlreadyRight(t *testing.T) {
	root := tree(t, map[string]string{
		"etc/ssh/sshd_config":                  "Include /etc/ssh/sshd_config.d/*.conf\nX11Forwarding yes\n",
		"etc/ssh/sshd_config.d/10-warden.conf": strings.Join(Header, "\n") + "\nX11Forwarding no\n",
	})
	p, err := Build(root, []model.Finding{sshdFix("x11-forwarding", "X11Forwarding", "no", "")}, now)
	if err != nil {
		t.Fatal(err)
	}
	if got := status(p)["X11Forwarding"]; got != StatusApply || p.Diffs[SSHDDropIn] != "" {
		t.Fatalf("status %s, diff %q", got, p.Diffs[SSHDDropIn])
	}
}

// Risky fixes are listed but not in the diff: a plain apply leaves them out.
func TestRiskyNotInDiff(t *testing.T) {
	root := tree(t, map[string]string{"etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n"})
	p, err := Build(root, []model.Finding{sshdFix("password-auth", "PasswordAuthentication", "no", "locks out")}, now)
	if err != nil {
		t.Fatal(err)
	}
	if status(p)["PasswordAuthentication"] != StatusRisky || p.Diffs[SSHDDropIn] != "" {
		t.Fatalf("%+v %q", p.Entries, p.Diffs[SSHDDropIn])
	}
}

// An unreadable sshd_config is an error, not an empty plan.
func TestUnreadableMainConfig(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	root := tree(t, map[string]string{"etc/ssh/sshd_config": "X11Forwarding yes\n"})
	if err := os.Chmod(filepath.Join(root, "etc/ssh/sshd_config"), 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := Build(root, []model.Finding{sshdFix("x11-forwarding", "X11Forwarding", "no", "")}, now); err == nil {
		t.Fatal("no error")
	}
}

func TestSysctlPlans(t *testing.T) {
	root := tree(t, map[string]string{
		"etc/sysctl.conf":              "kernel.dmesg_restrict = 0\n",
		"etc/sysctl.d/99-zz-site.conf": "fs.suid_dumpable=2\n",
		"etc/sysctl.d/10-early.conf":   "kernel.randomize_va_space = 0\n", // read before warden's: no override
	})
	p, err := Build(root, []model.Finding{
		sysctlFix("kernel.randomize_va_space", "2", ""),
		sysctlFix("kernel.dmesg_restrict", "1", ""),
		sysctlFix("fs.suid_dumpable", "0", ""),
		sysctlFix("kernel.unprivileged_bpf_disabled", "1", "1 cannot be undone until a reboot"),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"kernel.randomize_va_space": StatusApply, "kernel.dmesg_restrict": StatusOverridden,
		"fs.suid_dumpable": StatusOverridden, "kernel.unprivileged_bpf_disabled": StatusRisky}
	got := status(p)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %s, want %s", k, got[k], v)
		}
	}
	d := p.Diffs[SysctlFile]
	if !strings.Contains(d, "+kernel.randomize_va_space = 2") || strings.Contains(d, "dmesg_restrict") {
		t.Fatalf("diff:\n%s", d)
	}
}

// An unreadable include makes the plan partial instead of silently wrong.
func TestPartialWhenUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	root := tree(t, map[string]string{
		"etc/ssh/sshd_config":                      "Include /etc/ssh/sshd_config.d/*.conf\n",
		"etc/ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication yes\n",
	})
	if err := os.Chmod(filepath.Join(root, "etc/ssh/sshd_config.d/50-cloud-init.conf"), 0o000); err != nil {
		t.Fatal(err)
	}
	p, err := Build(root, []model.Finding{sshdFix("x11-forwarding", "X11Forwarding", "no", "")}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Partial) != 1 || p.Partial[0] != "/etc/ssh/sshd_config.d/50-cloud-init.conf" {
		t.Fatalf("partial %v", p.Partial)
	}
}
