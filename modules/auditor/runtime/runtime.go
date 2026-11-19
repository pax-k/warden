// Package runtime takes an inventory of the long-running programs on the
// host (nginx, PHP-FPM, JVMs, Node, …) and reports the ones that still run
// code their package has since replaced: started before the package's last
// upgrade, so the fix is on disk but not in memory until a restart (E1a).
//
// It runs as the unprivileged warden user and reads only what any user can:
// /proc/PID/{comm,cmdline,stat,cgroup}, /proc/stat, and dpkg's database and
// log (rpm is asked). It cannot read another user's /proc/PID/exe or maps,
// so it judges by start time against install time, not by the replaced
// file itself, and it does not see replaced shared libraries; that is the
// root check (E1c). It is read-only and changes nothing.
package runtime

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pax-k/warden/internal/pkgdb"
	"github.com/pax-k/warden/modules/auditor/internal/cvefind"
	"github.com/pax-k/warden/modules/enricher/cve"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("auditor.runtime", func() module.Module { return &Auditor{} })
	module.DeclareSends("auditor.runtime", module.SendsNothing, "")
}

// Bounds.
const (
	maxProcs = 20000
	clkTck   = 100 // USER_HZ: 100 on every Linux architecture warden ships for
)

type config struct {
	ProcRoot string `yaml:"proc_root"` // default /proc
	RootFS   string `yaml:"root_fs"`   // default /: where executables and the package database are read
	IntelDir string `yaml:"intel_dir"` // enricher.cve's dir, for the CVEs an update fixed
}

// Auditor implements module.Auditor and module.RuntimeReporter.
type Auditor struct {
	cfg  config
	pkgs *pkgdb.DB
	// loadCVE reads the CVE data (tests set it; default cve.Load of IntelDir).
	loadCVE func() *cve.DB

	mu   sync.Mutex
	last []model.Runtime
}

func (a *Auditor) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	a.cfg = config{ProcRoot: "/proc", RootFS: "/", IntelDir: "/var/lib/warden/intel"}
	if c != nil {
		if err := c.Decode(&a.cfg); err != nil {
			return err
		}
	}
	for k, v := range map[string]string{"proc_root": a.cfg.ProcRoot, "root_fs": a.cfg.RootFS} {
		if !filepath.IsAbs(v) {
			return fmt.Errorf("auditor.runtime: %s must be an absolute path", k)
		}
	}
	a.pkgs = &pkgdb.DB{Root: a.cfg.RootFS}
	a.loadCVE = func() *cve.DB { db, _ := cve.Load(a.cfg.IntelDir); return db }
	return nil
}

// Runtimes implements module.RuntimeReporter: the last audit's inventory.
func (a *Auditor) Runtimes() []model.Runtime {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]model.Runtime(nil), a.last...)
}

// proc is one process, as far as an unprivileged user can tell.
type proc struct {
	pid   int
	comm  string
	args  []string
	start time.Time
	unit  string
}

// kinds maps an executable name to a runtime kind.
func kindOf(name string) string {
	switch {
	case name == "nginx":
		return "nginx"
	case strings.HasPrefix(name, "php-fpm"):
		return "php-fpm"
	case name == "java":
		return "jvm"
	case name == "node" || name == "nodejs":
		return "node"
	case strings.HasPrefix(name, "python"):
		return "python"
	case name == "ruby":
		return "ruby"
	case name == "httpd" || name == "apache2":
		return "httpd"
	case name == "mysqld" || name == "mariadbd":
		return "mysql"
	case name == "postgres" || name == "postmaster":
		return "postgres"
	case name == "redis-server":
		return "redis"
	case name == "sshd":
		return "sshd"
	}
	return ""
}

var stdDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"}

func (a *Auditor) fs(p string) string { return filepath.Join(a.cfg.RootFS, filepath.FromSlash(p)) }

func (a *Auditor) exists(p string) bool {
	fi, err := os.Stat(a.fs(p))
	return err == nil && fi.Mode().IsRegular()
}

// exe guesses the executable from the first argument only (nginx and
// PHP-FPM rewrite it as "nginx: master process /usr/sbin/nginx …", keeping
// the path), else the name in the usual directories. Later arguments are
// never read: for an interpreter they name a script, not the executable,
// and the inventory must not carry the command line.
func (a *Auditor) exe(p proc) string {
	if len(p.args) > 0 {
		for _, tok := range strings.Fields(p.args[0]) {
			if strings.HasPrefix(tok, "/") && a.exists(tok) {
				return tok
			}
		}
	}
	names := []string{p.comm}
	if len(p.args) > 0 {
		if f := strings.Fields(p.args[0]); len(f) > 0 {
			names = append(names, strings.TrimSuffix(filepath.Base(f[0]), ":"))
		}
	}
	for _, n := range names {
		for _, d := range stdDirs {
			if c := d + "/" + n; a.exists(c) {
				return c
			}
		}
	}
	return ""
}

// Audit implements module.Auditor.
func (a *Auditor) Audit(ctx context.Context) ([]model.Finding, error) {
	procs, err := a.processes()
	if err != nil {
		return nil, err
	}
	// One per unit (or per executable outside units): the oldest process,
	// the master, is the one that matters.
	type group struct {
		p    proc
		exe  string
		kind string
	}
	groups := map[string]*group{}
	for _, p := range procs {
		exe := a.exe(p)
		kind := kindOf(p.comm)
		if kind == "" && exe != "" {
			kind = kindOf(filepath.Base(exe))
		}
		if kind == "" && (p.unit == "" || exe == "") {
			continue // not a runtime we inventory, and not a service we can judge
		}
		key := p.unit
		if key == "" {
			key = "exe:" + exe + "|" + kind
		}
		if g, ok := groups[key]; !ok || p.start.Before(g.p.start) {
			groups[key] = &group{p: p, exe: exe, kind: kind}
		}
	}
	var paths []string
	for _, g := range groups {
		if g.exe != "" {
			paths = append(paths, g.exe)
		}
	}
	owners, err := a.pkgs.Owners(ctx, paths)
	if err != nil && !errors.Is(err, pkgdb.ErrNoDatabase) {
		return nil, err
	}
	db := a.loadCVE()

	var fs []model.Finding
	var inv []model.Runtime
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		g := groups[k]
		info, owned := owners[g.exe]
		r := model.Runtime{Kind: g.kind, Unit: g.p.unit, PID: g.p.pid, Exe: g.exe, Started: g.p.start.UTC()}
		if owned {
			r.Package, r.Version, r.Installed = info.Package, info.Version, info.Installed
			r.Stale = g.p.start.Before(info.Installed)
		} else if g.kind != "" && g.exe != "" && err == nil {
			r.Bundled = true
			if g.kind == "jvm" {
				r.Version = a.jvmVersion(g.exe)
			}
			fs = append(fs, bundledFinding(r))
		}
		if r.Stale {
			fs = append(fs, a.staleFinding(r, db))
		}
		if g.kind != "" {
			inv = append(inv, r)
		}
	}
	a.mu.Lock()
	a.last = inv
	a.mu.Unlock()
	return fs, nil
}

func name(r model.Runtime) string {
	if r.Unit != "" {
		return r.Unit
	}
	if r.Kind != "" {
		return r.Kind
	}
	return filepath.Base(r.Exe)
}

// staleFinding reports a process that started before its package's last
// upgrade, with the CVEs that upgrade fixed (dpkg's log names the version
// it replaced) and KEV ones first.
func (a *Auditor) staleFinding(r model.Runtime, db *cve.DB) model.Finding {
	n := name(r)
	f := model.Finding{CheckID: "runtime-stale:" + n, Severity: model.SevMedium,
		Title:       n + " runs code its package (" + r.Package + ") has since replaced; restart it",
		Remediation: "systemctl restart " + n}
	if r.Unit == "" {
		f.Remediation = "restart " + n + " (pid " + strconv.Itoa(r.PID) + ")"
	}
	detail := fmt.Sprintf("started %s, %s %s installed %s", r.Started.Format("2006-01-02 15:04 UTC"), r.Package, r.Version, r.Installed.Format("2006-01-02 15:04 UTC"))
	if old, ok := a.pkgs.VersionAt(r.Package, r.Started); ok {
		detail += " (it runs " + old + ")"
		if ids := db.Fixes(r.Package, old, r.Version); len(ids) > 0 {
			facts, kev := cvefind.Facts(ids, db)
			detail += "; the update fixes " + cvefind.Count(len(facts)) + ": " + cvefind.Detail(facts)
			if kev > 0 {
				f.Severity = model.SevHigh
				f.Title += fmt.Sprintf(" (the update fixes %d known exploited CVE", kev)
				if kev > 1 {
					f.Title += "s"
				}
				f.Title += ", CISA KEV)"
			}
		}
	}
	f.Detail = detail
	return f
}

func bundledFinding(r model.Runtime) model.Finding {
	what := r.Kind
	if r.Kind == "jvm" {
		what = "Java runtime"
	}
	if r.Version != "" {
		what += " " + r.Version
	}
	return model.Finding{CheckID: "runtime-bundled:" + r.Exe, Severity: model.SevInfo,
		Title:       "Bundled " + what + " at " + r.Exe + ": no package update reaches it",
		Detail:      fmt.Sprintf("run by %s (pid %d); not owned by any installed package", name(r), r.PID),
		Remediation: "update it with the application that ships it"}
}

// jvmVersion reads JAVA_VERSION from the release file of a JRE or JDK
// (<home>/release next to <home>/bin/java).
func (a *Auditor) jvmVersion(exe string) string {
	b, err := os.ReadFile(a.fs(filepath.Join(filepath.Dir(filepath.Dir(exe)), "release")))
	if err != nil || len(b) > 64<<10 {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "JAVA_VERSION="); ok {
			return strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return ""
}

// processes reads every process this user can see.
func (a *Auditor) processes() ([]proc, error) {
	btime, err := a.bootTime()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil // no /proc here (not Linux): nothing to report
		}
		return nil, err
	}
	ents, err := os.ReadDir(a.cfg.ProcRoot)
	if err != nil {
		return nil, err
	}
	var out []proc
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		if len(out) >= maxProcs {
			break
		}
		if p, ok := a.process(pid, btime); ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func (a *Auditor) read(pid int, name string) string {
	b, err := os.ReadFile(filepath.Join(a.cfg.ProcRoot, strconv.Itoa(pid), name))
	if err != nil || len(b) > 64<<10 {
		return ""
	}
	return string(b)
}

func (a *Auditor) process(pid int, btime time.Time) (proc, bool) {
	stat := a.read(pid, "stat")
	// "pid (comm) state ppid …": comm may hold spaces and parentheses, so
	// the fields start after the last ")".
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return proc{}, false
	}
	fields := strings.Fields(stat[i+1:])
	if len(fields) < 20 {
		return proc{}, false
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64) // field 22, starttime
	if err != nil {
		return proc{}, false
	}
	p := proc{pid: pid, comm: strings.TrimSpace(a.read(pid, "comm")),
		start: btime.Add(time.Duration(ticks) * time.Second / clkTck)}
	for _, arg := range strings.Split(strings.TrimRight(a.read(pid, "cmdline"), "\x00"), "\x00") {
		if arg != "" {
			p.args = append(p.args, arg)
		}
	}
	if len(p.args) == 0 {
		return proc{}, false // kernel threads
	}
	p.unit = unitOf(a.read(pid, "cgroup"))
	return p, true
}

// unitOf is the systemd service a process runs in, from /proc/PID/cgroup
// ("0::/system.slice/nginx.service", or the name=systemd line of cgroup v1).
func unitOf(cgroup string) string {
	sc := bufio.NewScanner(strings.NewReader(cgroup))
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), ":", 3)
		if len(parts) != 3 || (parts[1] != "" && parts[1] != "name=systemd") {
			continue
		}
		if strings.Contains(parts[2], "/user@") {
			return "" // a user's own processes, not a system service
		}
		segs := strings.Split(parts[2], "/")
		for j := len(segs) - 1; j >= 0; j-- {
			if strings.HasSuffix(segs[j], ".service") {
				return segs[j]
			}
		}
	}
	return ""
}

func (a *Auditor) bootTime() (time.Time, error) {
	b, err := os.ReadFile(filepath.Join(a.cfg.ProcRoot, "stat"))
	if err != nil {
		return time.Time{}, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "btime "); ok {
			sec, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return time.Time{}, err
			}
			return time.Unix(sec, 0).UTC(), nil
		}
	}
	return time.Time{}, errors.New("auditor.runtime: no btime in /proc/stat")
}

var (
	_ module.Auditor         = (*Auditor)(nil)
	_ module.RuntimeReporter = (*Auditor)(nil)
)
