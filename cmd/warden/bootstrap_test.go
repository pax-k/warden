package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The kit's paths under a test's WARDEN_KIT_ROOT.
const (
	kitBootstrap = "usr/local/lib/warden-kit/bootstrap.sh"
	kitStatus    = "var/lib/vps-apps/public/.well-known/rarecloud-app-status"
	kitLog       = "var/log/warden-install.log"
)

var kitUnits = []string{"warden-kit.service", "warden-kit.timer", "warden-kit.path"}

// kitStubTools are the stub system tools for warden-bootstrap.sh. Each logs
// to $STUB_LOG.<tool> and takes its behaviour from the environment.
var kitStubTools = map[string]string{
	"systemctl": `echo "$*" >> "$STUB_LOG.systemctl"
case "$1 $2" in
"is-enabled warden-kit.timer")
  st=disabled; [ -f "$STUB_LOG.kit-enabled" ] && st=enabled
  echo "$st"; echo "$st"; [ "$st" = enabled ]; exit ;;
"is-enabled "*) echo "$STUB_TIMER"; [ "$STUB_TIMER" = enabled ]; exit ;;
"enable --now") : > "$STUB_LOG.kit-enabled" ;;
"disable --now") rm -f "$STUB_LOG.kit-enabled" ;;
esac`,
	"getent": `exit 0`,
	"curl": `while [ $# -gt 0 ]; do case "$1" in -o) dest=$2; shift ;; http*) url=$1 ;; esac; shift; done
echo "$url" >> "$STUB_LOG.urls"
[ -z "$STUB_DOWNLOAD_FAILS" ] || exit 22
cp "$STUB_INSTALLER" "$dest"`,
	"wget":    `echo "$*" >> "$STUB_LOG.wget"; exit 1`,
	"sleep":   `echo "$*" >> "$STUB_LOG.sleep"`,
	"logger":  `echo "$*" >> "$STUB_LOG.logger"`,
	"apt-get": `echo "$*" >> "$STUB_LOG.apt"`,
}

// kitStubs holds kitStubTools, written once for the package: macOS checks
// each new executable on its first run, which costs a quarter second.
var kitStubs struct {
	once sync.Once
	dir  string
	err  error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if kitStubs.dir != "" {
		_ = os.RemoveAll(kitStubs.dir)
	}
	os.Exit(code)
}

func kitStubDir(t *testing.T) string {
	t.Helper()
	kitStubs.once.Do(func() {
		kitStubs.dir, kitStubs.err = os.MkdirTemp("", "warden-kit-stubs-")
		for name, body := range kitStubTools {
			if kitStubs.err == nil {
				kitStubs.err = os.WriteFile(filepath.Join(kitStubs.dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
			}
		}
	})
	if kitStubs.err != nil {
		t.Fatal(kitStubs.err)
	}
	return kitStubs.dir
}

// kitHost is a fake host for warden-bootstrap.sh: every path under root
// (WARDEN_KIT_ROOT), and PATH = the stub tools, bin (where the stub
// install.sh puts warden) and /usr/bin:/bin.
// The stubs log to dir/log.<tool>. The stub install.sh logs its run and the
// settings it was given, and can put a warden binary on PATH.
type kitHost struct {
	t                 *testing.T
	dir, root, bin    string
	stubs             string
	timer             string // what systemctl is-enabled vps-apps-install.timer prints
	downloadFails     bool
	installExit       int
	installPutsWarden bool // the stub install.sh adds bin/warden
	installWritesYAML bool // and /etc/warden/warden.yaml
}

func newKitHost(t *testing.T, vpsapps bool) *kitHost {
	t.Helper()
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("needs /bin/sh")
	}
	dir := t.TempDir()
	h := &kitHost{t: t, dir: dir, root: filepath.Join(dir, "root"), bin: filepath.Join(dir, "bin"), stubs: kitStubDir(t), timer: "enabled"}
	for _, d := range []string{h.bin, filepath.Join(h.root, "var/log"), filepath.Join(dir, "tmp")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if vpsapps {
		h.write("etc/vps-apps/env", "APP=n8n\n")
	}
	writeFile(t, filepath.Join(dir, "install.sh"), `echo ran >> "$STUB_LOG.installer"
for v in WARDEN_WEBHOOK_URL WARDEN_ANTHROPIC_API_KEY WARDEN_NEVER_TOUCH; do
  eval "printf '%s' \"\$$v\"" > "$STUB_LOG.env.$v"
done
if [ -n "$STUB_PUT_WARDEN" ]; then
  printf '#!/bin/sh\necho warden 9.9.9\n' > "$STUB_BIN/warden"
  chmod 0755 "$STUB_BIN/warden"
fi
if [ -n "$STUB_WRITE_YAML" ]; then
  mkdir -p "$WARDEN_KIT_ROOT/etc/warden"
  echo "mode: dry-run" > "$WARDEN_KIT_ROOT/etc/warden/warden.yaml"
fi
exit "$STUB_INSTALL_EXIT"
`, 0o644)
	return h
}

func (h *kitHost) path(rel string) string { return filepath.Join(h.root, rel) }

func (h *kitHost) write(rel, body string) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(h.path(rel)), 0o755); err != nil {
		h.t.Fatal(err)
	}
	writeFile(h.t, h.path(rel), body, 0o644)
}

func (h *kitHost) exists(rel string) bool {
	_, err := os.Stat(h.path(rel))
	return err == nil
}

// read returns a file under root, or "" when it is missing.
func (h *kitHost) read(rel string) string {
	b, _ := os.ReadFile(h.path(rel))
	return string(b)
}

// stubLog returns a stub's log, or "" when the stub never ran.
func (h *kitHost) stubLog(name string) string {
	b, _ := os.ReadFile(filepath.Join(h.dir, "log."+name))
	return string(b)
}

func (h *kitHost) env() []string {
	flag := func(b bool) string {
		if b {
			return "1"
		}
		return ""
	}
	return []string{
		"PATH=" + h.stubs + ":" + h.bin + ":/usr/bin:/bin",
		"HOME=" + h.dir,
		"TMPDIR=" + filepath.Join(h.dir, "tmp"),
		"WARDEN_KIT_ROOT=" + h.root,
		"STUB_LOG=" + filepath.Join(h.dir, "log"),
		"STUB_BIN=" + h.bin,
		"STUB_INSTALLER=" + filepath.Join(h.dir, "install.sh"),
		"STUB_TIMER=" + h.timer,
		"STUB_DOWNLOAD_FAILS=" + flag(h.downloadFails),
		"STUB_INSTALL_EXIT=" + strconv.Itoa(h.installExit),
		"STUB_PUT_WARDEN=" + flag(h.installPutsWarden),
		"STUB_WRITE_YAML=" + flag(h.installWritesYAML),
	}
}

// installBootstrap copies warden-bootstrap.sh to rel under root.
func (h *kitHost) installBootstrap(rel string) {
	h.t.Helper()
	h.write(rel, readRepoFile(h.t, "deploy/rarecloud/warden-bootstrap.sh"))
}

// run runs the script at rel under root with /bin/sh, as the tail and
// warden-kit.service do, and returns its exit code.
func (h *kitHost) run(rel string) int {
	h.t.Helper()
	return h.runAs(h.dir, h.path(rel))
}

// runAs runs /bin/sh arg from dir, so $0 is arg as written.
func (h *kitHost) runAs(dir, arg string) int {
	h.t.Helper()
	cmd := exec.Command("/bin/sh", arg)
	cmd.Dir = dir
	cmd.Env = h.env()
	out, err := cmd.CombinedOutput()
	if len(out) > 0 {
		h.t.Errorf("the bootstrap wrote to its caller, not its log: %s", out)
	}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		h.t.Fatal(err)
	}
	return 0
}

// TestBootstrapKit checks the vps-apps kit in warden-bootstrap.sh: run from
// the kit path on a vps-apps host, it waits until vps-apps is done, then
// installs warden and removes itself.
func TestBootstrapKit(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		vpsapps  bool   // /etc/vps-apps/env exists
		plain    bool   // run from another path, as a plain recipe
		arg      string // run as sh ARG from the kit directory; "" for the full path
		status   string // the vps-apps status file; "-" for none
		timer    string // vps-apps-install.timer: enabled or disabled
		stampAge time.Duration
		warden   bool // warden is already on PATH, with no config
		// the stub installer's behaviour
		downloadFails bool
		installExit   int
		check         func(t *testing.T, h *kitHost, code int)
	}{
		{name: "no status file waits", vpsapps: true, status: "-", timer: "enabled", check: wantWait},
		{name: "installing waits", vpsapps: true, status: "installing", timer: "enabled", check: wantWait},
		{name: "failed with the timer enabled waits", vpsapps: true, status: "failed:download", timer: "enabled", check: wantWait},
		{name: "ready installs", vpsapps: true, status: "ready", timer: "enabled", check: wantKitInstalled},
		{name: "final failure installs", vpsapps: true, status: "failed:docker", timer: "disabled", check: wantKitInstalled},
		{name: "3h budget installs", vpsapps: true, status: "installing", timer: "enabled", stampAge: 4 * time.Hour,
			check: func(t *testing.T, h *kitHost, code int) {
				wantKitInstalled(t, h, code)
				if log := h.read(kitLog); !strings.Contains(log, "installing anyway") {
					t.Errorf("log does not say it installs anyway:\n%s", log)
				}
			}},
		{name: "stamp under 3h waits", vpsapps: true, status: "installing", timer: "enabled", stampAge: 2 * time.Hour, check: wantWait},
		{name: "plain run installs at once", vpsapps: true, plain: true, status: "installing", timer: "enabled",
			check: func(t *testing.T, h *kitHost, code int) {
				if code != 0 || h.stubLog("installer") != "ran\n" {
					t.Fatalf("exit %d, installer log %q; want one install", code, h.stubLog("installer"))
				}
				if h.exists("etc/systemd/system/warden-kit.timer") || h.exists("var/lib/warden-kit") {
					t.Error("a plain run wrote kit files")
				}
				if !strings.HasPrefix(h.read(kitLog), "=== warden bootstrap ") {
					t.Errorf("a plain run lost its header:\n%s", h.read(kitLog))
				}
			}},
		{name: "kit path without vps-apps installs at once", vpsapps: false, status: "-", timer: "enabled",
			check: func(t *testing.T, h *kitHost, code int) {
				if code != 0 || h.stubLog("installer") != "ran\n" {
					t.Fatalf("exit %d, installer log %q; want one install", code, h.stubLog("installer"))
				}
				if h.exists("usr/local/lib/warden-kit") {
					t.Error("the kit, which holds the settings, was not removed")
				}
			}},
		{name: "kit path without vps-apps, already installed, removes the kit", vpsapps: false, status: "-", timer: "enabled", warden: true,
			check: func(t *testing.T, h *kitHost, code int) {
				if code != 0 || h.stubLog("installer") != "" {
					t.Fatalf("exit %d, installer log %q; want no install", code, h.stubLog("installer"))
				}
				if h.exists("usr/local/lib/warden-kit") {
					t.Error("the kit, which holds the settings, was not removed")
				}
			}},
		{name: "kit path without vps-apps, failed install, says the kit holds the settings", vpsapps: false, status: "-", timer: "enabled", installExit: 1,
			check: func(t *testing.T, h *kitHost, code int) {
				if code != 1 {
					t.Fatalf("exit %d, want 1", code)
				}
				if !h.exists(kitBootstrap) {
					t.Error("a failed install removed the kit")
				}
				want := "/usr/local/lib/warden-kit/bootstrap.sh (root, 0700) holds the settings"
				if !strings.Contains(h.read(kitLog), want) {
					t.Errorf("the log does not say the kit holds the settings:\n%s", h.read(kitLog))
				}
				if !strings.Contains(h.stubLog("logger"), want) {
					t.Errorf("the journal does not say the kit holds the settings: %q", h.stubLog("logger"))
				}
				if h.exists("var/lib/warden-kit") || h.exists("etc/systemd/system/warden-kit.timer") {
					t.Error("a run without vps-apps wrote kit state or units")
				}
			}},
		{name: "relative kit path waits", vpsapps: true, arg: "bootstrap.sh", status: "installing", timer: "enabled", check: wantWait},
		{name: "./ kit path, ready, installs and removes the kit", vpsapps: true, arg: "./bootstrap.sh", status: "ready", timer: "enabled", check: wantKitInstalled},
		{name: "ready, then a failed download, sets up the retry", vpsapps: true, status: "ready", timer: "enabled", downloadFails: true,
			check: func(t *testing.T, h *kitHost, code int) {
				if code == 0 {
					t.Fatal("exit 0 after a failed download")
				}
				if log := h.read(kitLog); !strings.Contains(log, "failed run 1 of 30") {
					t.Errorf("log:\n%s", log)
				}
				wantUnits(t, h)
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newKitHost(t, tc.vpsapps)
			h.timer = tc.timer
			h.downloadFails = tc.downloadFails
			h.installExit = tc.installExit
			if tc.warden {
				writeFile(t, filepath.Join(h.bin, "warden"), "#!/bin/sh\necho warden 9.9.9\n", 0o755)
			}
			if tc.status != "-" {
				h.write(kitStatus, tc.status+"\n")
			}
			if tc.stampAge > 0 {
				h.write("var/lib/warden-kit/first-run", "")
				old := time.Now().Add(-tc.stampAge)
				if err := os.Chtimes(h.path("var/lib/warden-kit/first-run"), old, old); err != nil {
					t.Fatal(err)
				}
			}
			rel := kitBootstrap
			if tc.plain {
				rel = "root/warden-bootstrap.sh"
			}
			h.installBootstrap(rel)
			if tc.arg != "" {
				tc.check(t, h, h.runAs(filepath.Dir(h.path(kitBootstrap)), tc.arg))
				return
			}
			tc.check(t, h, h.run(rel))
		})
	}
}

// wantWait checks a run that found vps-apps not done: no download, the kit
// units and the needrestart file written, the timer and path enabled.
func wantWait(t *testing.T, h *kitHost, code int) {
	t.Helper()
	if code != 0 {
		t.Errorf("exit %d, want 0", code)
	}
	if u := h.stubLog("urls"); u != "" {
		t.Errorf("downloaded while vps-apps is not done: %s", u)
	}
	wantUnits(t, h)
	if !h.exists("var/lib/warden-kit/first-run") {
		t.Error("no first-run stamp")
	}
	if log := h.read(kitLog); strings.Count(log, "=== warden bootstrap") != 1 || !strings.Contains(log, "waiting for vps-apps") {
		t.Errorf("log:\n%s", log)
	}
}

// wantUnits checks that the kit units and the needrestart file are
// written, and the timer and path enabled, so a later run comes.
func wantUnits(t *testing.T, h *kitHost) {
	t.Helper()
	svc := h.read("etc/systemd/system/warden-kit.service")
	if !strings.Contains(svc, "Type=oneshot") || !strings.Contains(svc, "ExecStart=/bin/sh /usr/local/lib/warden-kit/bootstrap.sh") {
		t.Errorf("warden-kit.service:\n%s", svc)
	}
	timer := h.read("etc/systemd/system/warden-kit.timer")
	for _, l := range []string{"OnBootSec=1min", "OnUnitInactiveSec=1min", "AccuracySec=1s"} {
		if !strings.Contains(timer, l+"\n") {
			t.Errorf("warden-kit.timer has no %s:\n%s", l, timer)
		}
	}
	path := h.read("etc/systemd/system/warden-kit.path")
	for _, l := range []string{"PathChanged=/" + kitStatus, "Unit=warden-kit.service"} {
		if !strings.Contains(path, l+"\n") {
			t.Errorf("warden-kit.path has no %s:\n%s", l, path)
		}
	}
	if nr := h.read("etc/needrestart/conf.d/warden-kit.conf"); !strings.Contains(nr, `qr(^warden-kit\.service$)} = 0;`) {
		t.Errorf("needrestart file:\n%s", nr)
	}
	sc := h.stubLog("systemctl")
	if !strings.Contains(sc, "daemon-reload\n") || !strings.Contains(sc, "enable --now warden-kit.timer warden-kit.path\n") {
		t.Errorf("systemctl calls:\n%s", sc)
	}
}

// wantKitInstalled checks a run that installed warden and removed the kit.
func wantKitInstalled(t *testing.T, h *kitHost, code int) {
	t.Helper()
	if code != 0 {
		t.Fatalf("exit %d, want 0; log:\n%s", code, h.read(kitLog))
	}
	if got := h.stubLog("installer"); got != "ran\n" {
		t.Fatalf("installer log %q, want one run", got)
	}
	for _, f := range []string{"usr/local/lib/warden-kit", "var/lib/warden-kit", "etc/needrestart/conf.d/warden-kit.conf"} {
		if h.exists(f) {
			t.Errorf("%s is still there", f)
		}
	}
	for _, u := range kitUnits {
		if h.exists("etc/systemd/system/" + u) {
			t.Errorf("%s is still there", u)
		}
	}
	if sc := h.stubLog("systemctl"); !strings.Contains(sc, "disable --now warden-kit.timer warden-kit.path\n") {
		t.Errorf("systemctl calls:\n%s", sc)
	}
	if h.read("etc/warden/init.env") == "" {
		t.Error("no init.env")
	}
}

// TestBootstrapKitRuns checks the kit across several runs: a second wait
// adds nothing, a failed download counts toward the 30-run budget, and a
// failed install.sh keeps the kit for the next run.
func TestBootstrapKitRuns(t *testing.T) {
	t.Parallel()
	t.Run("second wait is quiet", func(t *testing.T) {
		t.Parallel()
		h := newKitHost(t, true)
		h.write(kitStatus, "installing\n")
		h.installBootstrap(kitBootstrap)
		h.run(kitBootstrap)
		log := h.read(kitLog)
		// An operator's edit to a unit survives: units are written only once.
		h.write("etc/systemd/system/warden-kit.timer", "edited\n")
		h.write("etc/needrestart/conf.d/warden-kit.conf", "edited\n")
		h.write(kitStatus, "failed:download\n")
		if code := h.run(kitBootstrap); code != 0 {
			t.Fatalf("exit %d", code)
		}
		if got := h.read(kitLog); got != log {
			t.Errorf("the second wait changed the log:\n%s\nwas:\n%s", got, log)
		}
		if got := h.read("etc/systemd/system/warden-kit.timer"); got != "edited\n" {
			t.Errorf("warden-kit.timer was rewritten:\n%s", got)
		}
		if got := h.read("etc/needrestart/conf.d/warden-kit.conf"); got != "edited\n" {
			t.Errorf("the needrestart file was rewritten:\n%s", got)
		}
		// Nothing was written and both are enabled: no reload, no enable.
		if sc := h.stubLog("systemctl"); strings.Count(sc, "daemon-reload") != 1 || strings.Count(sc, "enable --now") != 1 {
			t.Errorf("the second wait reloaded or enabled again:\n%s", sc)
		}
	})

	t.Run("download fails 30 times", func(t *testing.T) {
		t.Parallel()
		h := newKitHost(t, true)
		h.write(kitStatus, "ready\n")
		h.downloadFails = true
		h.installBootstrap(kitBootstrap)
		for i := 1; i <= 30; i++ {
			if code := h.run(kitBootstrap); code == 0 {
				t.Fatalf("run %d exited 0", i)
			}
			if gaveUp := strings.Contains(h.read(kitLog), "giving up"); gaveUp != (i == 30) {
				t.Fatalf("run %d: giving up = %v\n%s", i, gaveUp, h.read(kitLog))
			}
		}
		if got := strings.TrimSpace(h.read("var/lib/warden-kit/failures")); got != "30" {
			t.Errorf("failures = %q, want 30", got)
		}
		if !h.exists(kitBootstrap) {
			t.Error("giving up removed the kit")
		}
		if !strings.Contains(h.read(kitLog), "/usr/local/lib/warden-kit (root, 0700) still holds the settings") {
			t.Errorf("the log does not say the kit is kept:\n%s", h.read(kitLog))
		}
		if sc := h.stubLog("systemctl"); !strings.Contains(sc, "disable --now warden-kit.timer warden-kit.path\n") {
			t.Errorf("giving up did not disable the kit:\n%s", sc)
		}
		if lg := h.stubLog("logger"); !strings.Contains(lg, "giving up") {
			t.Errorf("giving up is not in the journal: %q", lg)
		}
		if strings.Count(h.read(kitLog), "vps-apps is ready") != 1 {
			t.Errorf("the done line is logged more than once:\n%s", h.read(kitLog))
		}
		if got := strings.TrimSpace(h.read("var/lib/warden-kit/state")); got != "gave-up" {
			t.Errorf("state = %q, want gave-up", got)
		}

		// Run by hand after giving up, still failing: counts from 0 and sets
		// up the retry again instead of giving up at once.
		if code := h.run(kitBootstrap); code == 0 {
			t.Fatal("run 31 exited 0")
		}
		log := h.read(kitLog)
		if got := strings.TrimSpace(h.read("var/lib/warden-kit/failures")); got != "1" {
			t.Errorf("after a run by hand failures = %q, want 1", got)
		}
		if strings.Count(log, "giving up") != 1 || strings.Count(log, "failed run 1 of 30") != 2 {
			t.Errorf("a run by hand after giving up did not count from 0:\n%s", log)
		}
		if _, err := os.Stat(filepath.Join(h.dir, "log.kit-enabled")); err != nil {
			t.Error("a run by hand after giving up did not enable the timer and path again")
		}

		// And once the cause is fixed, the next run installs and cleans up.
		h.downloadFails = false
		h.installPutsWarden = true
		h.installWritesYAML = true
		if code := h.run(kitBootstrap); code != 0 {
			t.Fatalf("run after the fix exited %d\n%s", code, h.read(kitLog))
		}
		if h.exists("usr/local/lib/warden-kit") || h.exists("var/lib/warden-kit") {
			t.Error("the kit is still there after a good install")
		}
	})

	t.Run("install.sh fails after the package went in", func(t *testing.T) {
		t.Parallel()
		h := newKitHost(t, true)
		h.write(kitStatus, "ready\n")
		h.installExit = 1
		h.installPutsWarden = true
		h.installBootstrap(kitBootstrap)
		if code := h.run(kitBootstrap); code != 1 {
			t.Fatalf("exit %d, want 1", code)
		}
		if !h.exists(kitBootstrap) {
			t.Fatal("a failed install removed the kit")
		}
		// warden is on PATH now, with no config: the next run installs again.
		h.installExit = 0
		h.installWritesYAML = true
		if code := h.run(kitBootstrap); code != 0 {
			t.Fatalf("second run exit %d\n%s", code, h.read(kitLog))
		}
		if got := h.stubLog("installer"); got != "ran\nran\n" {
			t.Errorf("installer log %q, want two runs", got)
		}
		if h.exists("usr/local/lib/warden-kit") {
			t.Error("the kit is still there after a good install")
		}
	})

	t.Run("install.sh fails after the config was written", func(t *testing.T) {
		t.Parallel()
		h := newKitHost(t, true)
		h.write(kitStatus, "ready\n")
		h.installExit = 1
		h.installPutsWarden = true
		h.installWritesYAML = true
		h.installBootstrap(kitBootstrap)
		if code := h.run(kitBootstrap); code != 1 {
			t.Fatalf("exit %d, want 1", code)
		}
		if !h.exists(kitBootstrap) {
			t.Fatal("a failed install removed the kit")
		}
		// warden and its config are in place: the next run does not install
		// again, says the install did not finish, and removes the kit.
		h.installExit = 0
		if code := h.run(kitBootstrap); code != 0 {
			t.Fatalf("second run exit %d\n%s", code, h.read(kitLog))
		}
		if got := h.stubLog("installer"); got != "ran\n" {
			t.Errorf("installer log %q, want one run", got)
		}
		if h.exists("usr/local/lib/warden-kit") || h.exists("var/lib/warden-kit") {
			t.Error("the kit is still there")
		}
		if !strings.Contains(h.read(kitLog), "did not finish") || !strings.Contains(h.stubLog("logger"), "did not finish") {
			t.Errorf("the unfinished install is not reported; log:\n%s\njournal: %q", h.read(kitLog), h.stubLog("logger"))
		}
	})

	t.Run("already installed cleans up", func(t *testing.T) {
		t.Parallel()
		h := newKitHost(t, true)
		h.write(kitStatus, "ready\n")
		h.write("etc/warden/warden.yaml", "mode: dry-run\n")
		h.write("etc/systemd/system/warden-kit.timer", "x\n")
		writeFile(t, filepath.Join(h.bin, "warden"), "#!/bin/sh\necho warden 9.9.9\n", 0o755)
		h.installBootstrap(kitBootstrap)
		if code := h.run(kitBootstrap); code != 0 {
			t.Fatalf("exit %d", code)
		}
		if h.stubLog("installer") != "" || h.stubLog("urls") != "" {
			t.Error("installed again")
		}
		if strings.Contains(h.read(kitLog), "did not finish") {
			t.Error("an install the kit did not start is reported as unfinished")
		}
		if h.exists("usr/local/lib/warden-kit") || h.exists("etc/systemd/system/warden-kit.timer") {
			t.Error("the kit is still there")
		}
	})
}
