package runtime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/intel/usnoval"
	"github.com/pax-k/warden/modules/enricher/cve"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

var (
	boot    = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	upgrade = time.Date(2026, 11, 18, 10, 2, 3, 0, time.UTC)
)

func put(t *testing.T, root, name, body string) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// fixture is a host: /proc with nginx (master and a worker, started before
// nginx's upgrade), PHP-FPM (started after its own), a Jira with a bundled
// JRE, a shell, and a kernel thread; and the root filesystem with dpkg's
// database and log.
type fixture struct{ proc, root, intel string }

func newFixture(t *testing.T, nginxStart time.Time) fixture {
	t.Helper()
	f := fixture{proc: t.TempDir(), root: t.TempDir(), intel: t.TempDir()}
	put(t, f.proc, "stat", fmt.Sprintf("cpu  1 2 3\nbtime %d\nprocesses 99\n", boot.Unix()))
	ticks := func(at time.Time) uint64 { return uint64(at.Sub(boot) / time.Second * clkTck) }
	pr := func(pid int, comm, cmdline, cgroup string, start time.Time) {
		put(t, f.proc, fmt.Sprintf("%d/comm", pid), comm+"\n")
		put(t, f.proc, fmt.Sprintf("%d/cmdline", pid), cmdline)
		put(t, f.proc, fmt.Sprintf("%d/cgroup", pid), cgroup)
		// pid (comm) state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime stime cutime cstime priority nice threads itreal starttime
		put(t, f.proc, fmt.Sprintf("%d/stat", pid), fmt.Sprintf("%d (%s) S 1 1 1 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 %d 1000 1", pid, comm, ticks(start)))
	}
	pr(100, "nginx", "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;\x00", "0::/system.slice/nginx.service\n", nginxStart)
	pr(101, "nginx", "nginx: worker process\x00\x00\x00", "0::/system.slice/nginx.service\n", nginxStart.Add(time.Second))
	pr(200, "php-fpm8.2", "php-fpm: master process (/etc/php/8.2/fpm/php-fpm.conf)\x00", "0::/system.slice/php8.2-fpm.service\n", upgrade.Add(time.Hour))
	pr(300, "java", "/opt/atlassian/jira/jre/bin/java\x00-Xms1g\x00-jar\x00jira.jar\x00", "0::/system.slice/jira.service\n", boot.Add(time.Hour))
	pr(400, "bash (login)", "-bash\x00", "0::/user.slice/user-1000.slice/user@1000.service/app.slice\n", boot.Add(2*time.Hour))
	pr(2, "kthreadd", "", "0::/\n", boot)
	// An interpreter running a script: the script is not the executable.
	pr(500, "python3", "python3\x00/opt/app/run.py\x00--token=secret\x00", "0::/system.slice/app.service\n", boot.Add(time.Hour))

	put(t, f.root, "/usr/sbin/nginx", "elf")
	put(t, f.root, "/usr/sbin/php-fpm8.2", "elf")
	put(t, f.root, "/opt/atlassian/jira/jre/bin/java", "elf")
	put(t, f.root, "/usr/bin/python3", "elf")
	put(t, f.root, "/opt/app/run.py", "print()")
	py := put(t, f.root, "/var/lib/dpkg/info/python3-minimal.list", "/usr/bin/python3\n")
	os.Chtimes(py, boot.Add(-time.Hour), boot.Add(-time.Hour))
	put(t, f.root, "/opt/atlassian/jira/jre/release", "IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"17.0.9\"\n")
	nl := put(t, f.root, "/var/lib/dpkg/info/nginx.list", "/usr/sbin/nginx\n")
	os.Chtimes(nl, upgrade, upgrade)
	pl := put(t, f.root, "/var/lib/dpkg/info/php8.2-fpm.list", "/usr/sbin/php-fpm8.2\n")
	os.Chtimes(pl, upgrade, upgrade)
	put(t, f.root, "/var/lib/dpkg/status", "Package: nginx\nStatus: install ok installed\nVersion: 1.24.0-2ubuntu7.4\n\nPackage: php8.2-fpm\nStatus: install ok installed\nVersion: 8.2.12-1\n")
	put(t, f.root, "/var/log/dpkg.log", upgrade.Format("2006-01-02 15:04:05")+" upgrade nginx:amd64 1.24.0-2ubuntu7.1 1.24.0-2ubuntu7.4\n")
	return f
}

func (f fixture) auditor(t *testing.T) *Auditor {
	t.Helper()
	var n yaml.Node
	yaml.Unmarshal([]byte(fmt.Sprintf("{proc_root: %s, root_fs: %s, intel_dir: %s}", f.proc, f.root, f.intel)), &n)
	a := &Auditor{}
	if err := a.Provision(context.Background(), module.Deps{}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	a.pkgs.Loc = time.UTC
	// The Ubuntu feed: the nginx upgrade fixes two CVEs, one known exploited.
	feed := &usnoval.DB{Fixes: map[string][]usnoval.Fix{"nginx": {
		{Version: "1.24.0-2ubuntu7.3", CVEs: []string{"CVE-2026-1001"}},
		{Version: "1.24.0-2ubuntu7.4", CVEs: []string{"CVE-2026-1002"}},
	}}}
	st, _ := feed.Store()
	put(t, f.intel, "ubuntu-security.json.gz", string(st))
	put(t, f.intel, "cisa-kev.json", `{"CVE-2026-1002":{"added":"2026-11-15"}}`)
	a.loadCVE = func() *cve.DB {
		db, err := cve.LoadConfig(cve.Config{Dir: f.intel, DebianRelease: "none", UbuntuRelease: "noble"})
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	return a
}

func TestStaleAndInventory(t *testing.T) {
	a := newFixture(t, boot.Add(3*time.Hour)).auditor(t)
	fs, err := a.Audit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]model.Finding{}
	for _, f := range fs {
		byID[f.CheckID] = f
	}
	stale, ok := byID["runtime-stale:nginx.service"]
	if !ok || stale.Severity != model.SevHigh || stale.Remediation != "systemctl restart nginx.service" ||
		!strings.Contains(stale.Title, "(the update fixes 1 known exploited CVE, CISA KEV)") {
		t.Fatalf("stale nginx: %+v", stale)
	}
	if !strings.Contains(stale.Detail, "it runs 1.24.0-2ubuntu7.1") || !strings.Contains(stale.Detail, "fixes 2 CVEs: CVE-2026-1002 (KEV since 2026-11-15); CVE-2026-1001") {
		t.Fatalf("stale detail: %s", stale.Detail)
	}
	if _, ok := byID["runtime-stale:php8.2-fpm.service"]; ok {
		t.Fatal("php-fpm started after its upgrade but was reported stale")
	}
	if b, ok := byID["runtime-bundled:/opt/atlassian/jira/jre/bin/java"]; !ok || b.Severity != model.SevInfo || !strings.Contains(b.Title, "Java runtime 17.0.9") {
		t.Fatalf("bundled JRE: %+v", b)
	}
	if len(fs) != 2 {
		t.Fatalf("findings: %+v", fs)
	}

	inv := map[string]model.Runtime{}
	for _, r := range a.Runtimes() {
		inv[r.Kind] = r
	}
	if n := inv["nginx"]; n.PID != 100 || !n.Stale || n.Package != "nginx" || n.Version != "1.24.0-2ubuntu7.4" || n.Unit != "nginx.service" || !n.Started.Equal(boot.Add(3*time.Hour)) {
		t.Fatalf("nginx: %+v", n)
	}
	if p := inv["php-fpm"]; p.Exe != "/usr/sbin/php-fpm8.2" || p.Stale || p.Package != "php8.2-fpm" {
		t.Fatalf("php-fpm: %+v", p)
	}
	if j := inv["jvm"]; !j.Bundled || j.Version != "17.0.9" || j.Package != "" {
		t.Fatalf("jvm: %+v", j)
	}
	if py := inv["python"]; py.Exe != "/usr/bin/python3" || py.Package != "python3-minimal" || py.Bundled {
		t.Fatalf("python: %+v (the script path must not be taken as the executable)", py)
	}
	for _, r := range a.Runtimes() {
		if strings.Contains(r.Exe, "run.py") || strings.Contains(fmt.Sprint(r), "secret") {
			t.Fatalf("command line in the inventory: %+v", r)
		}
	}
	if len(inv) != 4 {
		t.Fatalf("inventory: %+v", a.Runtimes())
	}
}

func TestRestartResolves(t *testing.T) {
	a := newFixture(t, upgrade.Add(time.Minute)).auditor(t) // nginx restarted after the upgrade
	fs, err := a.Audit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if strings.HasPrefix(f.CheckID, "runtime-stale:") {
			t.Fatalf("still stale after a restart: %+v", f)
		}
	}
}

func TestNoProc(t *testing.T) {
	a := &Auditor{}
	var n yaml.Node
	yaml.Unmarshal([]byte(fmt.Sprintf("{proc_root: %s/none, root_fs: /}", t.TempDir())), &n)
	if err := a.Provision(context.Background(), module.Deps{}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	if fs, err := a.Audit(context.Background()); err != nil || len(fs) != 0 {
		t.Fatalf("without /proc: %v %v", fs, err)
	}
	yaml.Unmarshal([]byte("{proc_root: proc}"), &n)
	if err := (&Auditor{}).Provision(context.Background(), module.Deps{}, n.Content[0]); err == nil {
		t.Fatal("a relative proc_root was accepted")
	}
}

func TestUnitOf(t *testing.T) {
	for in, want := range map[string]string{
		"0::/system.slice/nginx.service\n":                                         "nginx.service",
		"12:pids:/x\n1:name=systemd:/system.slice/ssh.service\n":                   "ssh.service",
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/foo.service\n": "",
		"0::/init.scope\n": "",
		"":                 "",
	} {
		if got := unitOf(in); got != want {
			t.Errorf("unitOf(%q) = %q, want %q", in, got, want)
		}
	}
}
