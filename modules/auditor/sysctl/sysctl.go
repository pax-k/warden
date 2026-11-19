// Package sysctl checks kernel hardening settings under /proc/sys.
package sysctl

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("auditor.sysctl", func() module.Module { return &Auditor{} })
	module.DeclareSends("auditor.sysctl", module.SendsNothing, "")
}

// Check is one expected kernel setting.
type Check struct {
	Key      string
	Want     []string // any of these values passes
	Severity model.Severity
	Why      string
}

// risky marks settings whose fix needs care (harden plan, F1): they are
// applied only when named.
var risky = map[string]string{
	"kernel.unprivileged_bpf_disabled": "1 cannot be undone until a reboot",
	"net.ipv4.conf.all.rp_filter":      "breaks some multi-homed, Docker and Kubernetes hosts",
}

// Checks are conservative defaults suitable for a typical server.
var Checks = []Check{
	{"net.ipv4.tcp_syncookies", []string{"1"}, model.SevMedium, "SYN flood protection"},
	{"net.ipv4.conf.all.rp_filter", []string{"1", "2"}, model.SevLow, "reverse path filtering (anti-spoofing)"},
	{"net.ipv4.conf.all.accept_redirects", []string{"0"}, model.SevLow, "ignore ICMP redirects"},
	{"net.ipv6.conf.all.accept_redirects", []string{"0"}, model.SevLow, "ignore ICMPv6 redirects"},
	{"net.ipv4.conf.all.send_redirects", []string{"0"}, model.SevLow, "do not send ICMP redirects"},
	{"net.ipv4.conf.all.accept_source_route", []string{"0"}, model.SevMedium, "reject source-routed packets"},
	{"net.ipv4.conf.all.log_martians", []string{"1"}, model.SevInfo, "log impossible source addresses"},
	{"kernel.kptr_restrict", []string{"1", "2"}, model.SevLow, "hide kernel pointers"},
	{"kernel.dmesg_restrict", []string{"1"}, model.SevLow, "restrict dmesg to root"},
	{"kernel.randomize_va_space", []string{"2"}, model.SevHigh, "full ASLR"},
	{"kernel.yama.ptrace_scope", []string{"1", "2", "3"}, model.SevLow, "restrict ptrace"},
	{"kernel.unprivileged_bpf_disabled", []string{"1", "2"}, model.SevLow, "block unprivileged eBPF"},
	{"fs.protected_hardlinks", []string{"1"}, model.SevMedium, "hardlink protection"},
	{"fs.protected_symlinks", []string{"1"}, model.SevMedium, "symlink protection"},
	{"fs.suid_dumpable", []string{"0"}, model.SevLow, "no core dumps from setuid programs"},
}

// Title names the setting, its value and the value wanted, then what the
// wanted value gives: "kernel.randomize_va_space = 0, want 2 (full ASLR)".
// Without the wanted value it read as if the current one gave that.
func Title(c Check, got string) string {
	return c.Key + " = " + got + ", want " + strings.Join(c.Want, " or ") + " (" + c.Why + ")"
}

type config struct {
	ProcRoot string   `yaml:"proc_root"`
	Skip     []string `yaml:"skip"`
}

type Auditor struct {
	cfg        config
	wardenFile string // warden harden's file (a field so tests can move it)
}

func (a *Auditor) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	a.cfg = config{ProcRoot: "/proc"}
	a.wardenFile = "/etc/sysctl.d/99-warden.conf"
	return c.Decode(&a.cfg)
}

func (a *Auditor) Audit(context.Context) ([]model.Finding, error) {
	var fs []model.Finding
	for _, c := range Checks {
		if slices.Contains(a.cfg.Skip, c.Key) {
			continue
		}
		p := filepath.Join(a.cfg.ProcRoot, "sys", strings.ReplaceAll(c.Key, ".", "/"))
		b, err := os.ReadFile(p)
		if err != nil {
			continue // not present on this kernel, or not readable
		}
		v := strings.TrimSpace(string(b))
		if slices.Contains(c.Want, v) {
			continue
		}
		fs = append(fs, model.Finding{
			CheckID: c.Key, Severity: c.Severity,
			Title:       Title(c, v),
			Remediation: "sysctl -w " + c.Key + "=" + c.Want[0] + " and persist it in /etc/sysctl.d/",
			Fix:         &model.Fix{Kind: model.FixSysctl, Key: c.Key, Value: c.Want[0], Risk: risky[c.Key]},
		})
	}
	return append(fs, a.drift()...), nil
}

// drift reports warden's own sysctl file edited by hand, and a value in it
// the kernel no longer has.
func (a *Auditor) drift() []model.Finding {
	b, err := os.ReadFile(a.wardenFile)
	if err != nil {
		return nil
	}
	lines, edited, ok := model.HardenLines(b)
	if !ok {
		return nil
	}
	var fs []model.Finding
	if edited {
		fs = append(fs, model.Finding{CheckID: "warden-file-edited", Severity: model.SevMedium,
			Title: a.wardenFile + " was changed by hand since warden harden apply wrote it", Remediation: "Run warden harden plan to see what it would write now, or warden harden rollback"})
	}
	for _, l := range lines {
		k, v, found := strings.Cut(l, "=")
		if !found {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		got, err := os.ReadFile(filepath.Join(a.cfg.ProcRoot, "sys", strings.ReplaceAll(k, ".", "/")))
		if err != nil {
			continue
		}
		if g := strings.Join(strings.Fields(string(got)), " "); g != v {
			fs = append(fs, model.Finding{CheckID: "warden-fix-lost", Severity: model.SevMedium,
				Title: "warden's fix " + k + " = " + v + " no longer holds: the kernel has " + g, Remediation: "Run warden harden plan to see which file overrides it"})
		}
	}
	return fs
}
