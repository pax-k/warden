// Package pkgdb says which installed package owns a file, its version, when
// it was last installed or upgraded, and (dpkg) which version it replaced.
// Read-only and unprivileged: dpkg's database files and log are readable by
// any user; rpm is asked with a timeout and an output cap. Everything is read
// under a root directory, so tests run against a fixture tree (E1a).
package pkgdb

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Info is what the package database knows about the owner of a file.
type Info struct {
	Package   string
	Version   string
	Installed time.Time // last install or upgrade
}

// DB answers for one root filesystem.
type DB struct {
	Root string
	// Loc is the time zone of dpkg.log's timestamps (the host's local
	// time). Default time.Local.
	Loc *time.Location
	// RPM runs `rpm` with args and returns its output; nil uses the rpm
	// binary on PATH, with rpmTimeout and maxRPMOutput.
	RPM func(ctx context.Context, args ...string) ([]byte, error)
}

// Bounds on what the database may make us read.
const (
	rpmTimeout   = 30 * time.Second
	maxRPMOutput = 1 << 20
	maxListBytes = 64 << 20 // all dpkg .list files together
	maxLogBytes  = 32 << 20 // dpkg.log and dpkg.log.1
)

// ErrNoDatabase means the root has neither dpkg's database nor rpm.
var ErrNoDatabase = errors.New("no package database (dpkg or rpm)")

func (d *DB) path(p string) string { return filepath.Join(d.Root, filepath.FromSlash(p)) }

// Owners returns, for each of paths that an installed package owns, that
// package's details. Paths are absolute in the root. /bin and /usr/bin (and
// the sbin pair) are treated as one, as on merged-/usr systems.
func (d *DB) Owners(ctx context.Context, paths []string) (map[string]Info, error) {
	if _, err := os.Stat(d.path("/var/lib/dpkg/info")); err == nil {
		return d.dpkgOwners(paths)
	}
	if d.RPM != nil || lookPath("rpm") {
		return d.rpmOwners(ctx, paths)
	}
	return nil, ErrNoDatabase
}

func lookPath(bin string) bool { _, err := exec.LookPath(bin); return err == nil }

// aliases are the spellings of p on a merged-/usr system.
func aliases(p string) []string {
	out := []string{p}
	if rest, ok := strings.CutPrefix(p, "/usr"); ok && (strings.HasPrefix(rest, "/bin/") || strings.HasPrefix(rest, "/sbin/") || strings.HasPrefix(rest, "/lib")) {
		out = append(out, rest)
	} else if strings.HasPrefix(p, "/bin/") || strings.HasPrefix(p, "/sbin/") || strings.HasPrefix(p, "/lib") {
		out = append(out, "/usr"+p)
	}
	return out
}

func (d *DB) dpkgOwners(paths []string) (map[string]Info, error) {
	want := map[string]string{} // spelling -> the path asked for
	for _, p := range paths {
		for _, a := range aliases(p) {
			want[a] = p
		}
	}
	lists, err := filepath.Glob(d.path("/var/lib/dpkg/info/*.list"))
	if err != nil {
		return nil, err
	}
	owner := map[string]string{} // asked path -> package
	installed := map[string]time.Time{}
	read := 0
	for _, l := range lists {
		if len(owner) == len(paths) {
			break
		}
		fi, err := os.Stat(l)
		if err != nil {
			continue
		}
		if read += int(fi.Size()); read > maxListBytes {
			return nil, fmt.Errorf("pkgdb: dpkg file lists larger than %d MiB", maxListBytes>>20)
		}
		b, err := os.ReadFile(l)
		if err != nil {
			continue
		}
		pkg, _, _ := strings.Cut(strings.TrimSuffix(filepath.Base(l), ".list"), ":")
		for _, line := range strings.Split(string(b), "\n") {
			if p, ok := want[line]; ok {
				if _, seen := owner[p]; !seen {
					owner[p] = pkg
					installed[pkg] = fi.ModTime().UTC() // dpkg rewrites the list on every install and upgrade
				}
			}
		}
	}
	versions, err := d.dpkgVersions()
	if err != nil {
		return nil, err
	}
	out := map[string]Info{}
	for p, pkg := range owner {
		out[p] = Info{Package: pkg, Version: versions[pkg], Installed: installed[pkg]}
	}
	return out, nil
}

// dpkgVersions reads the installed packages' versions from dpkg's status.
func (d *DB) dpkgVersions() (map[string]string, error) {
	f, err := os.Open(d.path("/var/lib/dpkg/status"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(io.LimitReader(f, maxListBytes))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var pkg, ver string
	var ok bool
	flush := func() {
		if pkg != "" && ver != "" && ok {
			out[pkg] = ver
		}
		pkg, ver, ok = "", "", false
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "Package: "):
			pkg = strings.TrimPrefix(line, "Package: ")
		case strings.HasPrefix(line, "Version: "):
			ver = strings.TrimPrefix(line, "Version: ")
		case strings.HasPrefix(line, "Status: "):
			ok = strings.HasSuffix(line, " installed")
		}
	}
	flush()
	return out, sc.Err()
}

func (d *DB) rpmOwners(ctx context.Context, paths []string) (map[string]Info, error) {
	run := d.RPM
	if run == nil {
		run = func(ctx context.Context, args ...string) ([]byte, error) {
			ctx, cancel := context.WithTimeout(ctx, rpmTimeout)
			defer cancel()
			cmd := exec.CommandContext(ctx, "rpm", args...)
			var out bytes.Buffer
			cmd.Stdout = &limitWriter{w: &out, n: maxRPMOutput}
			err := cmd.Run()
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				err = nil // rpm exits 1 when one of the paths has no owner
			}
			return out.Bytes(), err
		}
	}
	out := map[string]Info{}
	for _, p := range paths {
		b, err := run(ctx, "-qf", "--qf", `%{NAME}\t%{VERSION}-%{RELEASE}\t%{INSTALLTIME}\n`, p)
		if err != nil {
			return out, fmt.Errorf("pkgdb: rpm -qf %s: %w", p, err)
		}
		f := strings.Split(strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0]), "\t")
		if len(f) != 3 {
			continue // "file … is not owned by any package"
		}
		sec, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			continue
		}
		out[p] = Info{Package: f[0], Version: f[1], Installed: time.Unix(sec, 0).UTC()}
	}
	return out, nil
}

type limitWriter struct {
	w io.Writer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) > l.n {
		p = p[:l.n]
	}
	l.n -= len(p)
	if _, err := l.w.Write(p); err != nil {
		return 0, err
	}
	return n, nil // report all of p written: the output is capped, not failed
}

// Upgrade is one dpkg.log upgrade of a package.
type Upgrade struct {
	Time     time.Time
	From, To string
}

// Upgrades reads the upgrades dpkg.log and dpkg.log.1 record for pkg,
// oldest first. A system without the log gives none.
func (d *DB) Upgrades(pkg string) []Upgrade {
	loc := d.Loc
	if loc == nil {
		loc = time.Local
	}
	var out []Upgrade
	budget := maxLogBytes
	for _, name := range []string{"/var/log/dpkg.log.1", "/var/log/dpkg.log"} {
		f, err := os.Open(d.path(name))
		if err != nil {
			continue
		}
		lr := &io.LimitedReader{R: f, N: int64(budget)}
		sc := bufio.NewScanner(lr)
		for sc.Scan() {
			// 2026-11-18 10:02:03 upgrade nginx:amd64 1.22.1-9 1.22.1-9+deb12u1
			fs := strings.Fields(sc.Text())
			if len(fs) != 6 || fs[2] != "upgrade" {
				continue
			}
			if name, _, _ := strings.Cut(fs[3], ":"); name != pkg {
				continue
			}
			t, err := time.ParseInLocation("2006-01-02 15:04:05", fs[0]+" "+fs[1], loc)
			if err != nil {
				continue
			}
			out = append(out, Upgrade{Time: t.UTC(), From: fs[4], To: fs[5]})
		}
		budget -= int(int64(budget) - lr.N)
		f.Close()
	}
	slices.SortStableFunc(out, func(a, b Upgrade) int { return a.Time.Compare(b.Time) })
	return out
}

// VersionAt returns the version pkg had at time t, from dpkg.log: the From of
// the first upgrade after t. ok is false when the log shows none.
func (d *DB) VersionAt(pkg string, t time.Time) (string, bool) {
	for _, u := range d.Upgrades(pkg) {
		if u.Time.After(t) {
			return u.From, true
		}
	}
	return "", false
}
