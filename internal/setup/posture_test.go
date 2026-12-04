package setup

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
)

func postureConfig(t *testing.T, extra string) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(`
sources: [{ name: auth, module: source.file, tag: sshd, config: { path: /var/log/auth.log } }]
policy: { mode: dryrun` + extra + ` }
enforcer: { actuators: [ { module: actuator.dryrun } ] }
`))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func (h *fakeHost) systemd() {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Join(h.root, "/run/systemd/system"), 0o755); err != nil {
		h.t.Fatal(err)
	}
}

// one checks rs holds a single result with this status and every word.
func one(t *testing.T, rs []Result, status string, words ...string) {
	t.Helper()
	if status == "" {
		if len(rs) != 0 {
			t.Fatalf("want no line, got %v", rs)
		}
		return
	}
	if len(rs) != 1 || rs[0].Status != status {
		t.Fatalf("want one %s line, got %v", status, rs)
	}
	for _, w := range words {
		if !strings.Contains(rs[0].Detail, w) {
			t.Errorf("%q lacks %q", rs[0].Detail, w)
		}
	}
}

func TestCheckFail2ban(t *testing.T) {
	for _, tc := range []struct {
		name   string
		active bool
		uid    int
		jail   string // bantime output; "" means fail2ban-client fails with out and stderr
		policy string
		status string
		words  []string
		out    string // stdout of a failed fail2ban-client
		stderr string
		not    string // a word the detail must not hold
	}{
		{"jail present", true, 0, "600\n", "", Info, []string{"sshd jail bans for 10m", "first block_ip ban lasts at least 1h", "overlap but differ"}, "", "", ""},
		{"jail forever", true, 0, "-1\n", "", Info, []string{"bans for forever"}, "", "", ""},
		{"jail absent", true, 0, "", "", Info, []string{"no sshd jail", "1h"}, "Sorry but the jail 'sshd' does not exist\n", "", ""},
		{"server not up", true, 0, "", "", Info, []string{"cannot read its sshd jail (Failed to access socket path: /var/run/fail2ban/fail2ban.sock. Is fail2ban running?)", "1h", "overlap but differ"},
			"", "2026-12-04 10:00:00,000 fail2ban                [1]: ERROR   Failed to access socket path: /var/run/fail2ban/fail2ban.sock. Is fail2ban running?\n", "no sshd jail"},
		{"other server error", true, 0, "", "", Info, []string{"cannot read its sshd jail (Invalid command)"}, "Invalid command\n", "NOK: ('Invalid command',)\n", "no sshd jail"},
		{"client missing", true, 0, "", "", Info, []string{"cannot read its sshd jail (exec: not found)"}, "", "", "no sshd jail"},
		{"not root", true, 1000, "600\n", "", Info, []string{"run as root", "1h"}, "", "", ""},
		{"escalation off", true, 0, "600\n", ", escalation: { block_ip: [] }", Info, []string{"10m", "escalation is off"}, "", "", ""},
		{"custom first step", true, 0, "600\n", ", escalation: { block_ip: [90m, 24h] }", Info, []string{"first block_ip ban lasts at least 1h30m"}, "", "", ""},
		{"max_ttl below the first step", true, 0, "600\n", ", max_ttl: 30m", Info, []string{"lasts at least 30m"}, "", "", ""},
		{"inactive", false, 0, "600\n", "", "", nil, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, "Debian")
			h.systemd()
			if tc.active {
				h.cmds["systemctl is-active fail2ban"] = "active\n"
			} else {
				h.cmds["systemctl is-active fail2ban"] = "inactive\n"
			}
			if tc.jail != "" {
				h.cmds["fail2ban-client get sshd bantime"] = tc.jail
			}
			s := h.sys()
			s.UID = tc.uid
			if tc.jail == "" {
				run := s.Run
				s.Run = func(name string, args ...string) ([]byte, error) {
					if name+" "+strings.Join(args, " ") != "fail2ban-client get sshd bantime" {
						return run(name, args...)
					}
					if tc.out == "" && tc.stderr == "" {
						return nil, errors.New("exec: not found")
					}
					return []byte(tc.out), &exec.ExitError{Stderr: []byte(tc.stderr)}
				}
			}
			rs := checkFail2ban(s, postureConfig(t, tc.policy))
			one(t, rs, tc.status, tc.words...)
			if tc.not != "" && strings.Contains(rs[0].Detail, tc.not) {
				t.Errorf("%q holds %q", rs[0].Detail, tc.not)
			}
		})
	}
}

func TestCheckOtherTables(t *testing.T) {
	own := NFTChain{"inet", "warden", "prerouting", "prerouting"}
	vps := NFTChain{"inet", "vps_apps", "input", "input"}
	nat := NFTChain{"ip", "nat", "PREROUTING", "prerouting"}
	netdev := NFTChain{"netdev", "edge", "ingress", "ingress"}
	regular := NFTChain{"inet", "other", "helper", ""}
	output := NFTChain{"ip6", "out", "output", "output"}
	for _, tc := range []struct {
		name   string
		chains []NFTChain
		uid    int
		none   bool // NFTChains nil
		err    error
		status string
		words  []string
	}{
		{"vps_apps input chain", []NFTChain{own, vps, netdev, regular}, 0, false, nil, Info, []string{"inet vps_apps also have chains on the input or prerouting hook", "inet warden"}},
		{"firewalld left to checkFirewalls", []NFTChain{own, {"inet", "firewalld", "filter_INPUT", "input"}}, 0, false, nil, "", nil},
		{"two tables, one line", []NFTChain{vps, nat, {"inet", "vps_apps", "pre", "prerouting"}}, 0, false, nil, Info, []string{"inet vps_apps, ip nat"}},
		{"only warden's table", []NFTChain{own}, 0, false, nil, "", nil},
		{"netdev ingress, a regular chain and output ignored", []NFTChain{own, netdev, regular, output}, 0, false, nil, "", nil},
		{"not root", []NFTChain{vps}, 1000, false, nil, Info, []string{"run as root"}},
		{"not Linux", nil, 0, true, nil, Info, []string{"needs Linux"}},
		{"list fails", nil, 0, false, errors.New("operation not permitted"), Info, []string{"operation not permitted"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newHost(t, "Debian").sys()
			s.UID = tc.uid
			if !tc.none {
				s.NFTChains = func() ([]NFTChain, error) { return tc.chains, tc.err }
			}
			rs := checkOtherTables(s, "warden")
			one(t, rs, tc.status, tc.words...)
			if len(rs) == 1 && strings.Contains(rs[0].Detail, "inet warden also") {
				t.Errorf("warden's own table named: %q", rs[0].Detail)
			}
		})
	}
}

func TestHookName(t *testing.T) {
	for _, tc := range []struct {
		family string
		n      uint32
		want   string
	}{
		{"ip", 0, "prerouting"},
		{"inet", 1, "input"},
		{"ip6", 1, "input"},
		{"netdev", 0, "ingress"},
		{"arp", 0, "input"},
		{"ip", 9, "hook 9"},
	} {
		if got := hookName(tc.family, tc.n); got != tc.want {
			t.Errorf("%s %d = %q, want %q", tc.family, tc.n, got, tc.want)
		}
	}
}

func TestCheckSSHDDropIns(t *testing.T) {
	const include = "Include /etc/ssh/sshd_config.d/*.conf\n"
	for _, tc := range []struct {
		name   string
		files  map[string]string
		status string
		words  []string
	}{
		{"vps-apps drop-in before warden's", map[string]string{
			"/etc/ssh/sshd_config":                      include + "X11Forwarding yes\n",
			"/etc/ssh/sshd_config.d/10-vps-apps.conf":   "Port 22\nPasswordAuthentication yes\n",
			"/etc/ssh/sshd_config.d/50-cloud-init.conf": "PermitRootLogin yes\n",
		}, Warn, []string{"/etc/ssh/sshd_config.d/10-vps-apps.conf:2", "PasswordAuthentication yes", "overridden"}},
		{"with warden's drop-in present", map[string]string{
			"/etc/ssh/sshd_config":                    include,
			"/etc/ssh/sshd_config.d/10-vps-apps.conf": "PasswordAuthentication=yes\n",
			WardenSSHDDropIn:                          "PasswordAuthentication no\n",
		}, Warn, []string{"10-vps-apps.conf:1", "PasswordAuthentication yes"}},
		{"main config before the Include", map[string]string{
			"/etc/ssh/sshd_config": "MaxAuthTries 6\n" + include,
		}, Warn, []string{"/etc/ssh/sshd_config:1", "MaxAuthTries 6"}},
		{"secure values first", map[string]string{
			"/etc/ssh/sshd_config":                    include,
			"/etc/ssh/sshd_config.d/10-vps-apps.conf": "PermitRootLogin prohibit-password\nPasswordAuthentication no\nMaxAuthTries 3\n",
		}, "", nil},
		{"read after warden's", map[string]string{
			"/etc/ssh/sshd_config":                      include,
			"/etc/ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication yes\n",
		}, "", nil},
		{"not one of the keys", map[string]string{
			"/etc/ssh/sshd_config":                    include,
			"/etc/ssh/sshd_config.d/10-vps-apps.conf": "Port 2222\n",
		}, "", nil},
		{"inside a Match block", map[string]string{
			"/etc/ssh/sshd_config":                 include,
			"/etc/ssh/sshd_config.d/05-match.conf": "Match User git\n  PasswordAuthentication yes\n",
		}, "", nil},
		{"drop-in not included", map[string]string{
			"/etc/ssh/sshd_config": "PasswordAuthentication yes\n",
		}, "", nil},
		{"no sshd", nil, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, "Debian")
			for p, c := range tc.files {
				h.file(p, 0o644, c)
			}
			one(t, checkSSHDDropIns(h.sys()), tc.status, tc.words...)
		})
	}
}

func TestCheckSSHDDropInsUnreadableConfig(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads a 0000 file")
	}
	h := newHost(t, "Debian")
	h.file("/etc/ssh/sshd_config", 0o000, "PasswordAuthentication yes\n")
	s := h.sys()
	s.UID = 1000
	one(t, checkSSHDDropIns(s), Info, "cannot read /etc/ssh/sshd_config", "run as root")
}

func TestCheckDockerMask(t *testing.T) {
	const show = "systemctl show -p MainPID -p InaccessiblePaths warden"
	unit := "MainPID=4242\nInaccessiblePaths=-/var/lib/docker -/run/docker.sock -/run/containerd\n"
	masked := "22 1 0:21 / /proc rw - proc proc rw\n" +
		"30 22 0:5 /null /var/lib/docker ro - devtmpfs udev rw\n" +
		"31 22 0:5 /null /run/docker.sock ro - devtmpfs udev rw\n"
	for _, tc := range []struct {
		name      string
		link      bool // /var/lib/docker links to /mnt/data/docker
		docker    string
		unit      string
		mountinfo string
		uid       int
		status    string
		words     []string
	}{
		{"mask present", false, "active", unit, masked, 0, "", nil},
		{"symlinked path masked at its target", true, "active", unit,
			"30 22 0:5 /null /mnt/data/docker ro - devtmpfs udev rw\n31 22 0:5 /null /run/docker.sock ro - devtmpfs udev rw\n", 0, "", nil},
		{"symlinked path not masked", true, "active", unit, masked, 0, Warn, []string{"/var/lib/docker is not masked"}},
		{"mask missing", false, "active", unit, "22 1 0:21 / /proc rw - proc proc rw\n", 0, Warn, []string{"/var/lib/docker, /run/docker.sock", "restart warden"}},
		{"one missing, dash stripped", false, "active", unit, "30 22 0:5 /null /var/lib/docker ro - devtmpfs udev rw\n", 0, Warn, []string{"/run/docker.sock is not masked", "recreated after warden started"}},
		{"warden not running", false, "active", "MainPID=0\nInaccessiblePaths=-/var/lib/docker\n", "", 0, Info, []string{"not running"}},
		{"not root", false, "active", unit, masked, 1000, Info, []string{"run as root"}},
		{"docker inactive", false, "inactive", unit, "", 0, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, "Debian")
			h.systemd()
			h.cmds["systemctl is-active docker"] = tc.docker + "\n"
			h.cmds[show] = tc.unit
			// Docker's paths exist; /run/containerd does not, so it is
			// never reported.
			if tc.link {
				h.file("/mnt/data/docker/.keep", 0o644, "")
				if err := os.MkdirAll(filepath.Join(h.root, "/var/lib"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(h.root, "/mnt/data/docker"), filepath.Join(h.root, "/var/lib/docker")); err != nil {
					t.Fatal(err)
				}
			} else {
				h.file("/var/lib/docker/.keep", 0o644, "")
			}
			h.file("/run/docker.sock", 0o644, "")
			if tc.mountinfo != "" {
				h.file("/proc/4242/mountinfo", 0o644, tc.mountinfo)
			}
			s := h.sys()
			s.UID = tc.uid
			rs := checkDockerMask(s)
			one(t, rs, tc.status, tc.words...)
			if len(rs) == 1 && strings.Contains(rs[0].Detail, "-/") {
				t.Errorf("leading - kept: %q", rs[0].Detail)
			}
			if len(rs) == 1 && strings.Contains(rs[0].Detail, "containerd") {
				t.Errorf("a path that does not exist is named: %q", rs[0].Detail)
			}
		})
	}
}

func TestShortDurationAndUnescape(t *testing.T) {
	for d, want := range map[time.Duration]string{time.Hour: "1h", 10 * time.Minute: "10m", 90 * time.Minute: "1h30m", 30 * time.Second: "30s"} {
		if got := shortDuration(d); got != want {
			t.Errorf("%v = %q, want %q", d, got, want)
		}
	}
	if got := unescapeMount(`/mnt/a\040b`); got != "/mnt/a b" {
		t.Errorf("unescape = %q", got)
	}
}
