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
	_ "github.com/pax-k/warden/modules/analyst/anthropic"
	_ "github.com/pax-k/warden/modules/auditor/listeners"
	_ "github.com/pax-k/warden/modules/auditor/runtime"
	_ "github.com/pax-k/warden/modules/auditor/sshd"
	_ "github.com/pax-k/warden/modules/auditor/suid"
	_ "github.com/pax-k/warden/modules/auditor/sysctl"
	_ "github.com/pax-k/warden/modules/auditor/updates"
	_ "github.com/pax-k/warden/modules/chat/anthropic"
	_ "github.com/pax-k/warden/modules/detector/pathprobe"
	_ "github.com/pax-k/warden/modules/detector/threshold"
	_ "github.com/pax-k/warden/modules/enricher/cdncheck"
	_ "github.com/pax-k/warden/modules/enricher/cve"
	_ "github.com/pax-k/warden/modules/enricher/geoip"
	_ "github.com/pax-k/warden/modules/enricher/warninglist"
	_ "github.com/pax-k/warden/modules/notifier/stdout"
	_ "github.com/pax-k/warden/modules/notifier/webhook"
	_ "github.com/pax-k/warden/modules/parser/auditd"
	_ "github.com/pax-k/warden/modules/parser/fault"
	_ "github.com/pax-k/warden/modules/parser/json"
	_ "github.com/pax-k/warden/modules/parser/nginx"
	_ "github.com/pax-k/warden/modules/parser/sshd"
	_ "github.com/pax-k/warden/modules/scorer/jev"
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
	if !slices.Equal(f.Logs, []LogSource{{"web", "/var/log/nginx/access.log", "nginx"}}) {
		t.Errorf("logs = %v", f.Logs)
	}
	if got := ProfileNames(f); !slices.Equal(got, []string{"ssh", "nginx"}) {
		t.Errorf("profiles = %v (%+v)", got, f.Profiles)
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
	cfg := merged(t, s)
	// Retention is proposed as comments only: nothing is pruned until the
	// operator uncomments it.
	if cfg.Store.Retention != (config.StoreRetention{}) || !strings.Contains(s, "#     incidents: 2160h") {
		t.Errorf("init must propose retention windows as comments only: %+v", cfg.Store.Retention)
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
	if len(f.Logs) != 0 {
		t.Errorf("unreadable httpd log included: %v", f.Logs)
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

// merged parses a rendered config with the profiles it names.
func merged(t *testing.T, s string) *config.Config {
	t.Helper()
	b := []byte(strings.ReplaceAll(s, "actuator.nftables", "actuator.dryrun"))
	ls, err := config.ProfileLayers(b)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ParseLayers(append(ls, config.Layer{Source: "warden.yaml", Data: b}))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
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

	// The hub pull names the hub, and warns without the host's key.
	h.file("/etc/warden/warden.yaml", 0o640, cfg+"hub: { url: \"https://hub.example:9480\" }\n")
	rs = Doctor(context.Background(), h.sys(), "/etc/warden/warden.yaml", nil)
	if got := status(rs, "sends hub"); got != Warn {
		t.Errorf("sends hub without a key = %q (%v)", got, rs)
	}
}

var testNow = time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)

func TestDetectServices(t *testing.T) {
	caddyLine := `{"level":"info","ts":1763546400.25,"logger":"http.log.access","request":{"remote_ip":"203.0.113.7","uri":"/"},"status":200}` + "\n"
	tests := []struct {
		name     string
		setup    func(h *fakeHost)
		profiles []string
		logs     []LogSource
		reason   string // in some profile reason
		note     string // in some note
	}{
		{"ssh only",
			func(h *fakeHost) { h.file("/var/log/auth.log", 0o640, "") },
			[]string{"ssh"}, nil, "sshd: reads /var/log/auth.log", ""},
		{"nginx and apache share a profile",
			func(h *fakeHost) {
				h.file("/var/log/nginx/access.log", 0o640, "")
				h.file("/var/log/apache2/access.log", 0o640, "")
				h.cmds["systemctl list-units --type=service --state=active --no-legend --plain"] = "nginx.service loaded active running nginx\napache2.service loaded active running Apache\n"
			},
			[]string{"nginx"},
			[]LogSource{{"web", "/var/log/nginx/access.log", "nginx"}, {"web1", "/var/log/apache2/access.log", "nginx"}},
			"apache: reads /var/log/apache2/access.log; unit apache2.service is active", ""},
		{"caddy with a JSON log, its unit, package and ports",
			func(h *fakeHost) {
				h.file("/var/log/caddy/access.log", 0o640, caddyLine)
				h.file("/proc/net/tcp", 0o644, "  sl  local_address rem_address   st\n   0: 00000000:01BB 00000000:0000 0A\n")
				h.cmds["systemctl list-units --type=service --state=active --no-legend --plain"] = "caddy.service loaded active running Caddy\n"
				h.cmds["dpkg-query -W -f=${Package} ${Status}\n"] = "caddy install ok installed\nnginx deinstall ok config-files\n"
			},
			[]string{"caddy"}, []LogSource{{"caddy", "/var/log/caddy/access.log", "caddy"}},
			"caddy: reads /var/log/caddy/access.log; unit caddy.service is active; package caddy is installed; listening on 443", ""},
		{"a port two installed services claim is credited to neither",
			func(h *fakeHost) {
				h.file("/var/log/nginx/access.log", 0o640, "")
				h.file("/proc/net/tcp", 0o644, "  sl  local_address rem_address   st\n   0: 00000000:0050 00000000:0000 0A\n")
				h.cmds["systemctl list-units --type=service --state=active --no-legend --plain"] = "nginx.service loaded active running nginx\ncaddy.service loaded active running Caddy\n"
			},
			[]string{"nginx"}, []LogSource{{"web", "/var/log/nginx/access.log", "nginx"}},
			"nginx: reads /var/log/nginx/access.log; unit nginx.service is active", "caddy runs here (unit caddy.service is active) but"},
		{"caddy running without an access log",
			func(h *fakeHost) {
				h.cmds["systemctl list-units --type=service --state=active --no-legend --plain"] = "caddy.service loaded active running Caddy\n"
			},
			nil, nil, "", "caddy runs here (unit caddy.service is active) but no access log was found; Caddy writes access logs only when asked"},
		{"an rpm package counts",
			func(h *fakeHost) { h.cmds["rpm -qa --qf %{NAME}\n"] = "nginx\n" },
			nil, nil, "", "nginx runs here (package nginx is installed)"},
		{"traefik in the common log format",
			func(h *fakeHost) {
				h.file("/var/log/traefik/access.log", 0o640, `198.51.100.1 - - [18/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5`+"\n")
			},
			nil, nil, "", "traefik: /var/log/traefik/access.log is not JSON lines, so the traefik profile is left out: set accessLog.filePath"},
		{"an unreadable log",
			func(h *fakeHost) { h.file("/var/log/nginx/access.log", 0o600, "") },
			nil, nil, "", "nginx: /var/log/nginx/access.log exists but is not readable by the warden user"},
		{"a port alone is not evidence",
			func(h *fakeHost) {
				h.file("/proc/net/tcp", 0o644, "  sl  local_address rem_address   st\n   0: 00000000:0050 00000000:0000 0A\n")
			},
			nil, nil, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t, "Debian")
			tt.setup(h)
			f, err := Detect(h.sys(), Options{})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			var reasons []string
			for _, p := range f.Profiles {
				if p.Profile != "ssh" || len(tt.profiles) > 0 && tt.profiles[0] == "ssh" {
					got = append(got, p.Profile)
				}
				reasons = append(reasons, p.Reasons...)
			}
			if !slices.Equal(got, tt.profiles) {
				t.Errorf("profiles %v, want %v", got, tt.profiles)
			}
			if !slices.Equal(f.Logs, tt.logs) {
				t.Errorf("logs %v, want %v", f.Logs, tt.logs)
			}
			if tt.reason != "" && !slices.ContainsFunc(reasons, func(r string) bool { return r == tt.reason }) {
				t.Errorf("no reason %q in %q", tt.reason, reasons)
			}
			if tt.note != "" && !slices.ContainsFunc(f.Notes, func(n string) bool { return strings.HasPrefix(n, tt.note) }) {
				t.Errorf("no note %q in %q", tt.note, f.Notes)
			}
			if tt.note == "" && slices.ContainsFunc(f.Notes, func(n string) bool { return strings.Contains(n, "runs here") }) {
				t.Errorf("unexpected note: %q", f.Notes)
			}
			out, err := Render(f, Options{}, testNow)
			if err != nil {
				t.Fatal(err)
			}
			merged(t, string(out))
		})
	}
}

// Every profile at once still validates: no two give a module the same name.
func TestRenderEveryProfile(t *testing.T) {
	f := Facts{AuthLog: "/var/log/auth.log", RulesDir: "/usr/share/warden/rules"}
	for _, p := range []string{"ssh", "nginx", "caddy", "traefik"} {
		f.Profiles = append(f.Profiles, Pick{Profile: p, Reasons: []string{p + ": test"}})
	}
	f.Logs = []LogSource{{"nginx", "/var/log/nginx/access.log", "nginx"}, {"caddy", "/var/log/caddy/access.log", "caddy"}, {"traefik", "/var/log/traefik/access.log", "traefik"}}
	out, err := Render(f, Options{}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	cfg := merged(t, string(out))
	var parsers []string
	for _, p := range cfg.Parsers {
		parsers = append(parsers, p.DisplayName())
	}
	if !slices.Equal(parsers, []string{"parser.fault", "parser.sshd", "parser.nginx", "caddy", "traefik"}) {
		t.Errorf("parsers %v", parsers)
	}
	if !strings.Contains(string(out), "profiles: [ssh, nginx, caddy, traefik]") || !strings.Contains(string(out), "#   caddy, because caddy: test.") {
		t.Errorf("profiles or reasons missing:\n%s", out)
	}
	if cfg.Policy.Mode != policy.ModeDryRun || len(cfg.Enrichers) != 4 || len(cfg.Notifiers) != 1 {
		t.Errorf("base profile not merged: mode %s, %d enrichers, %d notifiers", cfg.Policy.Mode, len(cfg.Enrichers), len(cfg.Notifiers))
	}
}

func TestRenderAnalyst(t *testing.T) {
	f := Facts{RulesDir: "/etc/warden/rules"}
	for opt, want := range map[string]bool{"": true, "anthropic": true, "off": false} {
		out, err := Render(f, Options{Analyst: opt}, testNow)
		if err != nil {
			t.Fatal(err)
		}
		cfg := merged(t, string(out))
		if cfg.Analyst.Enabled != want || cfg.Analyst.Module != "analyst.anthropic" {
			t.Errorf("--analyst=%q: enabled %v module %s", opt, cfg.Analyst.Enabled, cfg.Analyst.Module)
		}
		// The agent follows the analyst's rule (ADR 0011): proactive where the
		// analyst is on, off with --analyst=off.
		if cfg.Agent.Proactive() != want || cfg.Agent.Module != "chat.anthropic" {
			t.Errorf("--analyst=%q: agent level %s module %s", opt, cfg.Agent.Level, cfg.Agent.Module)
		}
		if !strings.Contains(string(out), "profiles: [base]") {
			t.Errorf("no detected profile should name base alone:\n%s", out)
		}
	}
	if _, err := Render(f, Options{Analyst: "openai"}, testNow); err == nil {
		t.Error("--analyst=openai accepted")
	}
}

// An enabled scorer is a sender doctor lists, idle without its key.
func TestDoctorListsScorer(t *testing.T) {
	h := newHost(t, "Debian")
	h.file("/etc/warden/warden.yaml", 0o640, `
sources: [{ name: auth, module: source.file, tag: sshd, config: { path: /var/log/auth.log } }]
policy: { mode: dryrun }
enforcer: { actuators: [ { module: actuator.dryrun } ] }
scorer: { enabled: true, module: scorer.jev }
`)
	rs := Doctor(context.Background(), h.sys(), "/etc/warden/warden.yaml", nil)
	var got string
	for _, r := range rs {
		if r.Check == "sends scorer.jev" {
			got = r.Detail
		}
	}
	if !strings.Contains(got, "host data to api.typesafe.ai") || !strings.Contains(got, "idle: no TYPESAFE_API_KEY") {
		t.Fatalf("scorer sends line %q (%v)", got, rs)
	}
	h.file("/etc/warden/warden.env", 0o600, "TYPESAFE_API_KEY=k\n")
	for _, r := range Doctor(context.Background(), h.sys(), "/etc/warden/warden.yaml", nil) {
		if r.Check == "sends scorer.jev" && strings.Contains(r.Detail, "idle") {
			t.Fatalf("with the key in warden.env: %q", r.Detail)
		}
	}
}

func TestCheckFaultSource(t *testing.T) {
	parse := func(yml string) *config.Config {
		t.Helper()
		cfg, err := config.Parse([]byte(yml))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	base := "parsers: [{module: parser.sshd}%s]\nsources: [%s]\nenforcer: {actuators: [{module: actuator.dryrun}]}\n"
	for _, tt := range []struct {
		parsers, sources string
		want             string
	}{
		{"", "{name: a, module: source.file, tag: sshd, config: {path: /x}}", ""},
		{", {module: parser.fault}", "{name: a, module: source.file, tag: sshd, config: {path: /x}}", "info"},
		{", {module: parser.fault}", "{name: f, module: source.journald, config: {kernel: true}}", "ok"},
		{", {module: parser.fault, config: {tags: [crash]}}", "{name: e, module: source.file, tag: crash, config: {path: /x}}", "ok"},
	} {
		rs := checkFaultSource(parse(fmt.Sprintf(base, tt.parsers, tt.sources)))
		got := ""
		if len(rs) == 1 {
			got = rs[0].Status
		}
		if got != tt.want {
			t.Errorf("%s / %s: %+v, want %q", tt.parsers, tt.sources, rs, tt.want)
		}
	}
}

func TestDoctorCascade(t *testing.T) {
	h := newHost(t, "Debian")
	h.file("/etc/warden/warden.yaml", 0o640, `
sources: [{ name: auth, module: source.file, tag: sshd, config: { path: /var/log/auth.log } }]
policy: { mode: dryrun }
enforcer: { actuators: [ { module: actuator.dryrun } ] }
scorer: { enabled: true, module: scorer.jev, shadow: false, thresholds: /var/lib/warden/eval-thresholds.yaml }
`)
	if got := status(Doctor(context.Background(), h.sys(), "/etc/warden/warden.yaml", nil), "cascade"); got != Warn {
		t.Errorf("missing thresholds file: %q", got)
	}
	h.file("/var/lib/warden/eval-thresholds.yaml", 0o644, "model_version: jev-1.13.0\nlabels: 40\nquestions: {intent: {review: 0.1, act: 0.95}}\n")
	if got := status(Doctor(context.Background(), h.sys(), "/etc/warden/warden.yaml", nil), "cascade"); got != OK {
		t.Errorf("a readable file: %q", got)
	}
}

// Doctor explains what exec auditing (E5) still needs.
func TestDoctorExecAudit(t *testing.T) {
	base := `
sources: [{ name: auth, module: source.file, tag: sshd, config: { path: /var/log/auth.log } }]
parsers: [{ module: parser.sshd }, { module: parser.auditd }]
policy: { mode: dryrun }
enforcer: { actuators: [ { module: actuator.dryrun } ] }
`
	run := func(h *fakeHost, cfg string) []Result {
		h.file("/etc/warden/warden.yaml", 0o640, cfg)
		return Doctor(context.Background(), h.sys(), "/etc/warden/warden.yaml", nil)
	}
	detail := func(rs []Result) string {
		var out []string
		for _, r := range rs {
			if r.Check == "exec auditing" {
				out = append(out, r.Status+": "+r.Detail)
			}
		}
		return strings.Join(out, " | ")
	}
	h := newHost(t, "Debian")
	if d := detail(run(h, base)); !strings.Contains(d, "warn: parser.auditd has no source") || !strings.Contains(d, "auditd is not installed") {
		t.Fatalf("no source, no auditd: %s", d)
	}
	withSrc := strings.Replace(base, "config: { path: /var/log/auth.log } }]", "config: { path: /var/log/auth.log } }, { name: audit, module: source.file, tag: auditd, config: { path: /var/log/audit/audit.log } }]", 1)
	h.file("/usr/sbin/auditctl", 0o755, "")
	h.cmds["auditctl -l"] = "-a always,exit -F arch=b64 -S execve -F key=other\n"
	if d := detail(run(h, withSrc)); !strings.HasPrefix(d, "warn: no loaded audit rule has key warden-exec") || !strings.Contains(d, "augenrules --load") {
		t.Fatalf("rule missing: %s", d)
	}
	h.cmds["auditctl -l"] = "-a always,exit -F arch=b64 -S execve -F uid=33 -F key=warden-exec\n"
	if d := detail(run(h, withSrc)); d != "ok: the audit rule with key warden-exec is loaded" {
		t.Fatalf("loaded: %s", d)
	}
	// Not root: the rule file is found instead.
	delete(h.cmds, "auditctl -l")
	h.file("/etc/audit/rules.d/warden-exec.rules", 0o640, "-a always,exit -F arch=b64 -S execve -F uid=www-data -k warden-exec\n")
	if d := detail(run(h, withSrc)); !strings.HasPrefix(d, "info: an audit rule with key warden-exec is in /etc/audit/rules.d/warden-exec.rules") {
		t.Fatalf("file: %s", d)
	}
	// Without parser.auditd, nothing is said.
	if d := detail(run(h, strings.Replace(base, ", { module: parser.auditd }", "", 1))); d != "" {
		t.Fatalf("unused: %s", d)
	}
}
