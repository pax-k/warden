package setup

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/pkg/model"

	_ "github.com/pax-k/warden/modules/actuator/dryrun"
	_ "github.com/pax-k/warden/modules/auditor/listeners"
	_ "github.com/pax-k/warden/modules/auditor/sshd"
	_ "github.com/pax-k/warden/modules/auditor/suid"
	_ "github.com/pax-k/warden/modules/auditor/sysctl"
	_ "github.com/pax-k/warden/modules/auditor/updates"
	_ "github.com/pax-k/warden/modules/detector/pathprobe"
	_ "github.com/pax-k/warden/modules/detector/threshold"
	_ "github.com/pax-k/warden/modules/enricher/cdncheck"
	_ "github.com/pax-k/warden/modules/enricher/cve"
	_ "github.com/pax-k/warden/modules/enricher/geoip"
	_ "github.com/pax-k/warden/modules/enricher/warninglist"
	_ "github.com/pax-k/warden/modules/notifier/stdout"
	_ "github.com/pax-k/warden/modules/notifier/webhook"
	_ "github.com/pax-k/warden/modules/parser/nginx"
	_ "github.com/pax-k/warden/modules/parser/sshd"
	_ "github.com/pax-k/warden/modules/source/file"
	_ "github.com/pax-k/warden/modules/source/journald"
)

// fakeHost lays out a host below a temp dir. The groups the warden daemon
// gets (adm, systemd-journal) carry the test process's gid, so mode bits
// decide readability as they would for the real warden user.
type fakeHost struct {
	t    *testing.T
	root string
	env  map[string]string
	cmds map[string]string
}

func newHost(t *testing.T, osName string) *fakeHost {
	h := &fakeHost{t: t, root: t.TempDir(), env: map[string]string{}, cmds: map[string]string{}}
	gid := os.Getgid()
	h.file("/etc/os-release", 0o644, `PRETTY_NAME="`+osName+`"`+"\n")
	h.file("/etc/passwd", 0o644, fmt.Sprintf("root:x:0:0::/root:/bin/sh\nwarden:x:%d:%d::/nonexistent:/usr/sbin/nologin\n", os.Getuid()+1, gid+1))
	h.file("/etc/group", 0o644, fmt.Sprintf("root:x:0:\nadm:x:%d:\nsystemd-journal:x:%d:\nwarden:x:%d:\n", gid, gid, gid+1))
	return h
}

func (h *fakeHost) file(path string, mode os.FileMode, content string) {
	h.t.Helper()
	p := filepath.Join(h.root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil { // umask
		h.t.Fatal(err)
	}
}

func (h *fakeHost) sys() System {
	return System{
		Root:   h.root,
		Getenv: func(k string) string { return h.env[k] },
		Run: func(name string, args ...string) ([]byte, error) {
			key := strings.Join(append([]string{name}, args...), " ")
			if out, ok := h.cmds[key]; ok {
				return []byte(out), nil
			}
			return nil, errors.New("not found: " + key)
		},
		Addrs: func() ([]Addr, error) {
			return []Addr{
				{"lo", netip.MustParseAddr("127.0.0.1")},
				{"eth0", netip.MustParseAddr("203.0.113.10")},
				{"eth0", netip.MustParseAddr("fe80::1")},
			}, nil
		},
		UID: 0,
	}
}

func prefixes(f Facts) []string {
	var out []string
	for _, s := range f.NeverTouch {
		out = append(out, s.Prefix.String())
	}
	return out
}

func TestDetectDebian(t *testing.T) {
	h := newHost(t, "Debian GNU/Linux 12 (bookworm)")
	h.file("/var/log/auth.log", 0o640, "")
	h.file("/var/log/nginx/access.log", 0o640, "")
	// default route via 192.0.2.1 (little-endian hex), and a v6 default route
	h.file("/proc/net/route", 0o644, "Iface\tDestination\tGateway\tFlags\n"+
		"eth0\t00000000\t010200C0\t0003\n"+
		"eth0\t000200C0\t00000000\t0001\n")
	h.file("/proc/net/ipv6_route", 0o644,
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n")
	// listeners: 0.0.0.0:22 and 127.0.0.1:5432
	h.file("/proc/net/tcp", 0o644, "  sl  local_address rem_address   st\n"+
		"   0: 00000000:0016 00000000:0000 0A\n"+
		"   1: 0100007F:1538 00000000:0000 0A\n")
	h.env["SSH_CONNECTION"] = "198.51.100.9 50000 203.0.113.10 22"
	h.cmds["who --ips"] = "alice    pts/0        2026-11-18 10:00 198.51.100.44\nbob      tty1         2026-11-18 09:00\n"

	f, err := Detect(h.sys(), Options{NeverTouch: []string{"192.0.2.0/24, 2001:db8:1::/48"}})
	if err != nil {
		t.Fatal(err)
	}
	if f.AuthLog != "/var/log/auth.log" || f.Journald {
		t.Errorf("sshd source = %q journald=%v", f.AuthLog, f.Journald)
	}
	if !slices.Equal(f.WebLogs, []string{"/var/log/nginx/access.log"}) {
		t.Errorf("web logs = %v", f.WebLogs)
	}
	if !slices.Equal(f.Listening, []int{22}) {
		t.Errorf("listening = %v, want [22] (loopback excluded)", f.Listening)
	}
	got := prefixes(f)
	for _, want := range []string{"10.0.0.0/8", "169.254.169.254/32", "192.0.2.0/24", "2001:db8:1::/48",
		"198.51.100.9/32", "198.51.100.44/32", "203.0.113.10/32", "2001:db8::1/128"} {
		if !slices.Contains(got, want) {
			t.Errorf("never-touch missing %s: %v", want, got)
		}
	}
	for _, unwanted := range []string{"127.0.0.1/32", "fe80::1/128", "192.0.2.1/32"} {
		if slices.Contains(got, unwanted) {
			t.Errorf("never-touch has %s (loopback, link-local, or already covered): %v", unwanted, got)
		}
	}

	out, err := Render(f, Options{Webhook: "slack", Web: true}, time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	// The rendered policy: low-confidence rules ask, others (and rules
	// without labels) auto-block.
	cfg, err := config.Parse([]byte(strings.ReplaceAll(s, "actuator.nftables", "actuator.dryrun")))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Policy.Mode = policy.ModeEnforce
	for conf, want := range map[int]model.Verdict{1: model.VerdictAsk, 2: model.VerdictAuto, 3: model.VerdictAuto, -1: model.VerdictAuto} {
		p := model.Proposal{Kind: model.ActBlockIP, Target: "198.51.100.50", TTL: time.Hour, By: "rule:x"}
		if conf >= 0 {
			p.Labels = &model.Labels{Confidence: conf}
		}
		if d := cfg.Policy.Decide(p, policy.State{}); d.Verdict != want {
			t.Errorf("confidence %d: %s (%s), want %s", conf, d.Verdict, d.Reason, want)
		}
	}
	for _, want := range []string{`path: "/var/log/auth.log"`, "mode: dryrun", "198.51.100.9/32", "expected: [22]",
		"url_env: WARDEN_WEBHOOK_URL, format: slack", "listen: 127.0.0.1:9478", `rule_files: ["/etc/warden/rules/*.yaml"]`} {
		if !strings.Contains(s, want) {
			t.Errorf("config lacks %q:\n%s", want, s)
		}
	}
}

func TestDetectRockyFallsBackToJournal(t *testing.T) {
	h := newHost(t, "Rocky Linux 9.5")
	h.file("/var/log/secure", 0o600, "") // root-only on RHEL
	h.file("/var/log/httpd/access_log", 0o600, "")
	h.file("/usr/bin/journalctl", 0o755, "")
	h.file("/usr/share/warden/rules/ssh.yaml", 0o644, "")
	f, err := Detect(h.sys(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !f.Journald || f.AuthLog != "" {
		t.Errorf("want journald, got auth=%q journald=%v", f.AuthLog, f.Journald)
	}
	if len(f.WebLogs) != 0 {
		t.Errorf("unreadable httpd log included: %v", f.WebLogs)
	}
	if len(f.Notes) != 2 {
		t.Errorf("want notes about secure and httpd, got %q", f.Notes)
	}
	if f.RulesDir != "/usr/share/warden/rules" {
		t.Errorf("rules dir = %q", f.RulesDir)
	}
	out, err := Render(f, Options{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "module: source.journald") || strings.Contains(string(out), "notifier.webhook") {
		t.Errorf("unexpected config:\n%s", out)
	}
}

func TestNeverTouchRejectsEverything(t *testing.T) {
	h := newHost(t, "x")
	for _, bad := range []string{"0.0.0.0/0", "::/0", "not-an-ip"} {
		if _, err := Detect(h.sys(), Options{NeverTouch: []string{bad}}); err == nil {
			t.Errorf("never-touch %q accepted", bad)
		}
	}
}

func TestRenderRejectsUnknownWebhookFormat(t *testing.T) {
	if _, err := Render(Facts{}, Options{Webhook: "teams"}, time.Now()); err == nil {
		t.Fatal("format teams accepted")
	}
}

func TestWriteConfigAndEnv(t *testing.T) {
	h := newHost(t, "x")
	s := h.sys()
	s.UID = os.Getuid() // no chown in tests
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	if _, err := WriteConfig(s, "/etc/warden/warden.yaml", []byte("a: 1\n"), false, now); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteConfig(s, "/etc/warden/warden.yaml", []byte("a: 2\n"), false, now); !errors.Is(err, ErrExists) {
		t.Fatalf("overwrite without force: %v", err)
	}
	backup, err := WriteConfig(s, "/etc/warden/warden.yaml", []byte("a: 2\n"), true, now)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(s.P(backup)); string(b) != "a: 1\n" {
		t.Errorf("backup = %q", b)
	}
	if st, _ := os.Stat(s.P("/etc/warden/warden.yaml")); st.Mode().Perm() != 0o640 {
		t.Errorf("config mode = %v", st.Mode().Perm())
	}

	env := "/etc/warden/warden.env"
	if added, err := SetEnv(s, env, "WARDEN_WEB_TOKEN", "one"); err != nil || !added {
		t.Fatalf("first SetEnv: %v %v", added, err)
	}
	if added, _ := SetEnv(s, env, "WARDEN_WEB_TOKEN", "two"); added {
		t.Error("SetEnv replaced an existing key")
	}
	if _, err := SetEnv(s, env, "X", "a\nB=c"); err == nil {
		t.Error("newline accepted")
	}
	b, _ := os.ReadFile(s.P(env))
	if string(b) != "WARDEN_WEB_TOKEN=one\n" {
		t.Errorf("env = %q", b)
	}
	if st, _ := os.Stat(s.P(env)); st.Mode().Perm() != 0o600 {
		t.Errorf("env mode = %v", st.Mode().Perm())
	}
}

func status(rs []Result, check string) string {
	for _, r := range rs {
		if r.Check == check {
			return r.Status
		}
	}
	return ""
}

func TestDoctor(t *testing.T) {
	h := newHost(t, "Debian")
	h.file("/var/log/auth.log", 0o600, "") // not readable by warden
	h.env["SSH_CLIENT"] = "198.51.100.9 50000 22"
	h.cmds["timedatectl show -p NTPSynchronized --value"] = "no\n"
	cfg := `
sources:
  - { name: auth, module: source.file, tag: sshd, config: { path: /var/log/auth.log } }
  - { name: web, module: source.file, tag: nginx, config: { path: /var/log/nginx/access.log } }
policy: { mode: dryrun, never_touch: [10.0.0.0/8] }
enforcer: { socket: /run/warden/enforcer.sock, actuators: [ { module: actuator.dryrun } ] }
`
	h.file("/etc/warden/warden.yaml", 0o640, cfg)
	if _, err := config.Parse([]byte(cfg)); err != nil {
		t.Fatal(err)
	}
	health := func(context.Context, string) (core.Health, error) { return core.Health{Status: core.HealthOK}, nil }
	rs := Doctor(context.Background(), h.sys(), "/etc/warden/warden.yaml", health)

	want := map[string]string{
		"config":          OK,
		"user":            OK,
		"source auth":     Fail, // 0600 root file
		"source web":      Warn, // missing
		"never-touch":     Warn, // 198.51.100.9 uncovered
		"services":        Info, // no systemd in the fake root
		"enforcer socket": Fail,
		"daemon":          Fail, // no ctl socket
		"nftables":        Info,
		"clock":           Warn,
	}
	for check, st := range want {
		if got := status(rs, check); got != st {
			t.Errorf("%s = %q, want %q (%v)", check, got, st, rs)
		}
	}
	if !Failed(rs) {
		t.Error("Failed = false")
	}

	missing := Doctor(context.Background(), h.sys(), "/etc/warden/nope.yaml", health)
	if len(missing) != 1 || missing[0].Status != Fail {
		t.Errorf("missing config: %v", missing)
	}
}

func TestDoctorListsSenders(t *testing.T) {
	h := newHost(t, "Debian")
	cfg := `
sources: [{ name: auth, module: source.file, tag: sshd, config: { path: /var/log/auth.log } }]
notifiers: [{ module: notifier.stdout }, { name: hook, module: notifier.webhook, config: { url_env: X } }]
policy: { mode: dryrun }
enforcer: { actuators: [ { module: actuator.dryrun } ] }
`
	h.file("/etc/warden/warden.yaml", 0o640, cfg)
	rs := Doctor(context.Background(), h.sys(), "/etc/warden/warden.yaml", nil)
	if got := status(rs, "sends hook"); got != Info {
		t.Errorf("sends hook = %q (%v)", got, rs)
	}
	for _, r := range rs {
		if strings.HasPrefix(r.Check, "sends ") && r.Check != "sends hook" {
			t.Errorf("a module that sends nothing is listed: %v", r)
		}
	}
}
