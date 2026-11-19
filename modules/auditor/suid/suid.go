// Package suid finds unexpected setuid/setgid binaries and world-writable
// files in sensitive locations.
package suid

import (
	"context"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("auditor.suid", func() module.Module { return &Auditor{} })
	module.DeclareSends("auditor.suid", module.SendsNothing, "")
}

// KnownSUID are common, expected setuid/setgid programs (basename).
var KnownSUID = []string{
	"su", "sudo", "sudoedit", "passwd", "chsh", "chfn", "gpasswd", "newgrp", "mount", "umount",
	"pkexec", "ping", "ping6", "fusermount", "fusermount3", "crontab", "ssh-agent", "ssh-keysign",
	"unix_chkpwd", "pam_extrausers_chkpwd", "chage", "expiry", "wall", "write", "dbus-daemon-launch-helper",
	"polkit-agent-helper-1", "Xorg.wrap", "at", "newuidmap", "newgidmap", "utempter", "mount.nfs",
	"snap-confine", "staprun", "dotlockfile", "bsd-write", "mlocate", "plocate", "locate", "screen",
}

type config struct {
	SUIDPaths     []string `yaml:"suid_paths"`
	WritablePaths []string `yaml:"writable_paths"`
	Allow         []string `yaml:"allow"` // extra allowed suid basenames or full paths
	MaxFiles      int      `yaml:"max_files"`
}

type Auditor struct {
	cfg     config
	sysDirs []string // nil: systemDirs (tests point it at a temp tree)
}

func (a *Auditor) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	a.cfg = config{
		SUIDPaths:     []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/lib", "/usr/libexec", "/opt", "/home", "/tmp", "/var/tmp", "/dev/shm"},
		WritablePaths: []string{"/etc", "/usr", "/bin", "/sbin", "/boot"},
		MaxFiles:      500_000,
	}
	return c.Decode(&a.cfg)
}

// systemDirs are where the known setuid programs live. A known name is only
// expected there: /dev/shm/sudo or /home/u/passwd is a backdoor, not sudo.
var systemDirs = []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/",
	"/usr/local/bin/", "/usr/local/sbin/", "/usr/local/lib/"}

func (a *Auditor) inSystemDir(p string) bool {
	dirs := a.sysDirs
	if dirs == nil {
		dirs = systemDirs
	}
	for _, d := range dirs {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

// highRisk are places any user can write; a setuid file there is High, and
// they are scanned first so a budget spent on /usr cannot skip them.
func highRisk(p string) bool {
	for _, d := range []string{"/tmp", "/var/tmp", "/dev/shm", "/home"} {
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

func (a *Auditor) allowed(p string) bool {
	if slices.Contains(a.cfg.Allow, p) {
		return true // an operator-allowed full path, anywhere
	}
	base := filepath.Base(p)
	return a.inSystemDir(p) && (slices.Contains(KnownSUID, base) || slices.Contains(a.cfg.Allow, base))
}

func (a *Auditor) Audit(ctx context.Context) ([]model.Finding, error) {
	var out []model.Finding
	seen := map[string]bool{}
	incomplete := func(root string) {
		out = append(out, model.Finding{CheckID: "scan-incomplete:" + root, Severity: model.SevLow,
			Title:       "Scan of " + root + " stopped after " + strconv.Itoa(a.cfg.MaxFiles) + " files",
			Remediation: "Raise auditor.suid max_files, or narrow suid_paths, so every file is checked"})
	}
	walk := func(root string, visit func(p string, info fs.FileInfo)) {
		count := 0 // each root has its own budget
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable: skip
			}
			if ctx.Err() != nil {
				return filepath.SkipAll
			}
			if count >= a.cfg.MaxFiles {
				incomplete(root)
				return filepath.SkipAll
			}
			if d.IsDir() {
				if p != root && (strings.HasPrefix(p, "/proc") || strings.HasPrefix(p, "/sys")) {
					return filepath.SkipDir
				}
				return nil
			}
			count++
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			if info, err := d.Info(); err == nil {
				visit(p, info)
			}
			return nil
		})
	}
	roots := slices.Clone(a.cfg.SUIDPaths)
	slices.SortStableFunc(roots, func(x, y string) int {
		switch hx, hy := highRisk(x), highRisk(y); {
		case hx && !hy:
			return -1
		case hy && !hx:
			return 1
		}
		return 0
	})
	for _, root := range roots {
		walk(root, func(p string, info fs.FileInfo) {
			m := info.Mode()
			if m&(fs.ModeSetuid|fs.ModeSetgid) == 0 || seen[p] || a.allowed(p) {
				return
			}
			seen[p] = true
			sev := model.SevMedium
			if highRisk(p) {
				sev = model.SevHigh
			}
			kind := "setuid"
			if m&fs.ModeSetuid == 0 {
				kind = "setgid"
			}
			out = append(out, model.Finding{CheckID: "suid:" + p, Severity: sev, Title: "Unexpected " + kind + " file " + p,
				Remediation: "Verify it; remove the bit with chmod u-s,g-s, or allow it in auditor.suid allow"})
		})
	}
	for _, root := range a.cfg.WritablePaths {
		walk(root, func(p string, info fs.FileInfo) {
			if info.Mode()&0o002 == 0 || !info.Mode().IsRegular() {
				return
			}
			out = append(out, model.Finding{CheckID: "world-writable:" + p, Severity: model.SevHigh, Title: "World-writable file " + p,
				Remediation: "chmod o-w " + p})
		})
	}
	return out, nil
}
