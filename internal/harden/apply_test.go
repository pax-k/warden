package harden

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/setup"
	"github.com/pax-k/warden/pkg/model"
)

// fakeHost is a root tree with scripted sshd, systemctl, sysctl and
// systemd-run. sshd -T reports the first value in sshd's read order.
type fakeHost struct {
	t        *testing.T
	root     string
	calls    []string
	badTest  bool              // sshd -t fails
	override map[string]string // sshd -T reports these instead (a read back mismatch)
	refuse   []string          // sysctl keys the kernel refuses
	unitDown bool              // ssh.service inactive (socket activation)
}

func newFakeHost(t *testing.T, files map[string]string) (*fakeHost, setup.System) {
	h := &fakeHost{t: t, root: tree(t, files)}
	env := map[string]string{"SUDO_USER": "ops"}
	return h, setup.System{Root: h.root, UID: 0, Getenv: func(k string) string { return env[k] }, Run: h.run}
}

func (h *fakeHost) run(name string, args ...string) ([]byte, error) {
	cmd := strings.Join(append([]string{name}, args...), " ")
	h.calls = append(h.calls, cmd)
	switch {
	case cmd == "sshd -t":
		if h.badTest {
			return nil, errors.New("line 3: Bad configuration option")
		}
	case cmd == "sshd -T":
		p := &planner{root: h.root, sources: map[string]string{}}
		order, _, err := p.sshdOrder(nil)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		var b strings.Builder
		b.WriteString("authorizedkeysfile .ssh/authorized_keys\n")
		for k, v := range h.override {
			seen[k] = true
			b.WriteString(k + " " + v + "\n")
		}
		for _, s := range order {
			if !s.inMatch && !seen[s.key] {
				seen[s.key] = true
				raw, _ := os.ReadFile(filepath.Join(h.root, s.file))
				line := strings.Split(string(raw), "\n")[s.line-1]
				_, v := splitKeyword(strings.TrimSpace(line))
				b.WriteString(s.key + " " + strings.ToLower(v) + "\n")
			}
		}
		return []byte(b.String()), nil
	case strings.HasPrefix(cmd, "systemctl show") && strings.HasSuffix(cmd, "ssh.service"):
		state := "active"
		if h.unitDown {
			state = "inactive"
		}
		return []byte("LoadState=loaded\nActiveState=" + state + "\n"), nil
	case strings.HasPrefix(cmd, "systemctl show"):
		return []byte("LoadState=not-found\nActiveState=inactive\n"), nil
	case cmd == "sysctl --load "+SysctlFile:
		b, _ := os.ReadFile(filepath.Join(h.root, SysctlFile))
		for _, l := range strings.Split(string(b), "\n") {
			if k := sysctlKey(l); k != "" {
				_, v, _ := strings.Cut(l, "=")
				h.setProc(k, strings.TrimSpace(v))
			}
		}
	case name == "sysctl" && args[0] == "-w":
		k, v, _ := strings.Cut(args[1], "=")
		h.setProc(k, v)
	}
	return nil, nil
}

func (h *fakeHost) setProc(k, v string) {
	if slices.Contains(h.refuse, k) {
		return
	}
	if err := os.WriteFile(filepath.Join(h.root, procPath(k)), []byte(v+"\n"), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *fakeHost) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(h.root, name))
	return string(b)
}

func (h *fakeHost) ran(prefix string) bool {
	return slices.ContainsFunc(h.calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

var hostFiles = map[string]string{
	"etc/ssh/sshd_config":                   "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nX11Forwarding yes\n",
	"etc/passwd":                            "root:x:0:0:root:/root:/bin/bash\nops:x:1000:1000::/home/ops:/bin/bash\n",
	"home/ops/.ssh/authorized_keys":         "ssh-ed25519 AAAA ops@laptop\n",
	"proc/sys/kernel/randomize_va_space":    "0\n",
	"proc/sys/kernel/kptr_restrict":         "0\n",
	"etc/sysctl.d/10-early.conf":            "vm.swappiness = 10\n",
	"etc/ssh/sshd_config.d/00-cloud.conf.x": "", // not a .conf: ignored
}

var hostFindings = []model.Finding{
	sshdFix("x11-forwarding", "X11Forwarding", "no", ""),
	sshdFix("password-auth", "PasswordAuthentication", "no", "locks out"),
	sysctlFix("kernel.randomize_va_space", "2", ""),
	sysctlFix("kernel.kptr_restrict", "1", ""),
}

var t0 = time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)

func opts(confirm time.Duration, only ...string) ApplyOptions {
	return ApplyOptions{Only: only, Confirm: confirm, Now: t0, Rollback: []string{"/usr/bin/warden", "-c", "/etc/warden/warden.yaml"}}
}

func TestApplyClean(t *testing.T) {
	ctx := context.Background()
	h, s := newFakeHost(t, hostFiles)
	p, err := Build(h.root, hostFindings, t0)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Apply(ctx, s, p, true, opts(120*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	drop := h.read(SSHDDropIn)
	if !strings.Contains(drop, "X11Forwarding no") || strings.Contains(drop, "PasswordAuthentication") || !strings.Contains(drop, model.HardenSumPrefix) {
		t.Fatalf("drop-in:\n%s", drop)
	}
	if v, _ := readProc(s, "kernel.randomize_va_space"); v != "2" || len(res.Refused) != 0 {
		t.Fatalf("sysctl %s, refused %v", v, res.Refused)
	}
	if !h.ran("sshd -t") || !h.ran("systemctl reload ssh.service") || !h.ran("sshd -T") {
		t.Fatalf("calls %v", h.calls)
	}
	// The confirm timer only runs rollback of this backup.
	want := "systemd-run --unit warden-harden-20261119t120000z --on-active=120s --timer-property=AccuracySec=1s -- /usr/bin/warden -c /etc/warden/warden.yaml harden rollback --to 20261119T120000Z --expired"
	if !slices.Contains(h.calls, want) {
		t.Fatalf("no confirm timer %q in %v", want, h.calls)
	}
	// Backup: both files absent before, live values saved.
	m, err := loadManifest(s, res.Backup)
	if err != nil || m.Files[SSHDDropIn] || m.Files[SysctlFile] || m.Sysctl["kernel.randomize_va_space"] != "0" || m.State != StateApplied {
		t.Fatalf("%v %+v", err, m)
	}
	// A second apply waits for the window.
	if _, err := Apply(ctx, s, p, false, ApplyOptions{Now: t0.Add(time.Minute)}); err == nil || !strings.Contains(err.Error(), "confirm window is open") {
		t.Fatalf("second apply: %v", err)
	}
	// confirm closes it and stops the timer.
	if _, err := Confirm(ctx, s, t0.Add(time.Minute)); err != nil || !h.ran("systemctl stop warden-harden-20261119t120000z.timer") {
		t.Fatalf("%v %v", err, h.calls)
	}
	// The timer firing after a confirm does nothing.
	if m, err := Rollback(ctx, s, res.Backup, true); err != nil || m.State != StateConfirmed {
		t.Fatalf("%v %+v", err, m)
	}
	// rollback restores: files removed, sysctl back to 0.
	m, err = Rollback(ctx, s, "", false)
	if err != nil || m.State != StateRolledBack {
		t.Fatalf("%v %+v", err, m)
	}
	if _, err := os.Stat(filepath.Join(h.root, SSHDDropIn)); !os.IsNotExist(err) {
		t.Fatal("drop-in left after rollback")
	}
	if v, _ := readProc(s, "kernel.randomize_va_space"); v != "0" {
		t.Fatalf("randomize_va_space %s after rollback", v)
	}
}

func TestApplyRefusals(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		setup func(h *fakeHost, s *setup.System)
		opt   ApplyOptions
		saved bool
		want  string
	}{
		{"not root", func(_ *fakeHost, s *setup.System) { s.UID = 1000 }, opts(0), false, "need root"},
		{"stale saved plan", func(h *fakeHost, _ *setup.System) {
			os.WriteFile(filepath.Join(h.root, "etc/ssh/sshd_config"), []byte("X11Forwarding no\n"), 0o644)
		}, opts(0), true, "stale"},
		{"partial saved plan", func(_ *fakeHost, _ *setup.System) {}, opts(0), true, "partial"},
		{"overridden named", nil, opts(0, "max-auth-tries"), false, "no fix in the plan for max-auth-tries"},
		{"no key for password-auth", func(h *fakeHost, _ *setup.System) {
			os.Remove(filepath.Join(h.root, "home/ops/.ssh/authorized_keys"))
		}, opts(0, "password-auth"), false, "ops has no key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, s := newFakeHost(t, hostFiles)
			p, err := Build(h.root, hostFindings, t0)
			if err != nil {
				t.Fatal(err)
			}
			if tc.setup != nil {
				tc.setup(h, &s)
			}
			if tc.name == "partial saved plan" {
				p.Partial = []string{"/etc/ssh/sshd_config.d/50-cloud-init.conf"}
			}
			_, err = Apply(ctx, s, p, tc.saved, tc.opt)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(filepath.Join(h.root, SSHDDropIn)); !os.IsNotExist(err) {
				t.Fatal("a refused apply wrote the drop-in")
			}
		})
	}
}

// A risky fix goes in only when named, after the key check passes.
func TestApplyRiskyOnly(t *testing.T) {
	h, s := newFakeHost(t, hostFiles)
	p, _ := Build(h.root, hostFindings, t0)
	res, err := Apply(context.Background(), s, p, false, opts(0, "password-auth"))
	if err != nil {
		t.Fatal(err)
	}
	if drop := h.read(SSHDDropIn); !strings.Contains(drop, "PasswordAuthentication no") || strings.Contains(drop, "X11Forwarding") {
		t.Fatalf("drop-in:\n%s", drop)
	}
	if res.Window != "" || h.ran("systemd-run") {
		t.Fatal("--confirm 0 started a window")
	}
}

func TestApplyFailuresRestore(t *testing.T) {
	ctx := context.Background()
	old := "# Written by warden harden apply.\nMaxAuthTries 3\n"
	files := map[string]string{SSHDDropIn[1:]: old}
	for k, v := range hostFiles {
		files[k] = v
	}
	for _, tc := range []struct {
		name   string
		break_ func(h *fakeHost)
		reload bool // the restore reloads sshd
		want   string
	}{
		{"sshd -t fails", func(h *fakeHost) { h.badTest = true }, false, "sshd -t rejected"},
		{"read back differs", func(h *fakeHost) { h.override = map[string]string{"x11forwarding": "yes"} }, true, "sshd -T shows X11Forwarding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, s := newFakeHost(t, files)
			p, _ := Build(h.root, hostFindings[:1], t0)
			tc.break_(h)
			_, err := Apply(ctx, s, p, false, opts(120*time.Second))
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "restored") {
				t.Fatalf("err %v", err)
			}
			if got := h.read(SSHDDropIn); got != old {
				t.Fatalf("drop-in not restored:\n%s", got)
			}
			reloads := 0
			for _, c := range h.calls {
				if c == "systemctl reload ssh.service" {
					reloads++
				}
			}
			if tc.reload && reloads != 2 || !tc.reload && reloads != 0 {
				t.Fatalf("%d reloads: %v", reloads, h.calls)
			}
			if h.ran("systemd-run") {
				t.Fatal("a failed apply started a window")
			}
		})
	}
}

// A socket-activated sshd isn't reloaded; a refused sysctl key is reported
// and the rest stay.
func TestApplySocketAndRefusedKey(t *testing.T) {
	h, s := newFakeHost(t, hostFiles)
	h.unitDown, h.refuse = true, []string{"kernel.kptr_restrict"}
	p, _ := Build(h.root, hostFindings, t0)
	res, err := Apply(context.Background(), s, p, false, opts(0))
	if err != nil {
		t.Fatal(err)
	}
	if h.ran("systemctl reload") || !slices.ContainsFunc(res.Notes, func(n string) bool { return strings.Contains(n, "socket activation") }) {
		t.Fatalf("calls %v notes %v", h.calls, res.Notes)
	}
	if !slices.Equal(res.Refused, []string{"kernel.kptr_restrict"}) {
		t.Fatalf("refused %v", res.Refused)
	}
	if v, _ := readProc(s, "kernel.randomize_va_space"); v != "2" {
		t.Fatalf("randomize_va_space %s", v)
	}
}

// An unconfirmed window: the timer's rollback restores.
func TestExpiredWindowRollsBack(t *testing.T) {
	ctx := context.Background()
	h, s := newFakeHost(t, hostFiles)
	p, _ := Build(h.root, hostFindings, t0)
	res, err := Apply(ctx, s, p, false, opts(120*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	m, err := Rollback(ctx, s, res.Backup, true)
	if err != nil || m.State != StateRolledBack || !slices.Contains(m.Notes, "the confirm window expired") {
		t.Fatalf("%v %+v", err, m)
	}
	if _, err := os.Stat(filepath.Join(h.root, SSHDDropIn)); !os.IsNotExist(err) {
		t.Fatal("drop-in left")
	}
	if _, err := Rollback(ctx, s, res.Backup, false); err == nil {
		t.Fatal("rolled back twice")
	}
	// An apply in the same second as the last one gets the next name.
	res2, err := Apply(ctx, s, p, false, opts(0))
	if err != nil || res2.Backup != "20261119T120001Z" {
		t.Fatalf("%v %+v", err, res2)
	}
}
