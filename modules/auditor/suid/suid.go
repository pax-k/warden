// Package suid finds unexpected setuid/setgid binaries and world-writable
// files in sensitive locations.
package suid

import (
	"context"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() { module.Register("auditor.suid", func() module.Module { return &Auditor{} }) }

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

type Auditor struct{ cfg config }

func (a *Auditor) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	a.cfg = config{
		SUIDPaths:     []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/lib", "/usr/libexec", "/opt", "/home", "/tmp", "/var/tmp", "/dev/shm"},
		WritablePaths: []string{"/etc", "/usr", "/bin", "/sbin", "/boot"},
		MaxFiles:      500_000,
	}
	return c.Decode(&a.cfg)
}

func (a *Auditor) allowed(p string) bool {
	return slices.Contains(KnownSUID, filepath.Base(p)) || slices.Contains(a.cfg.Allow, filepath.Base(p)) || slices.Contains(a.cfg.Allow, p)
}

func (a *Auditor) Audit(ctx context.Context) ([]model.Finding, error) {
	var out []model.Finding
	seen := map[string]bool{}
	count := 0
	walk := func(root string, visit func(p string, info fs.FileInfo)) {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable: skip
			}
			if ctx.Err() != nil || count >= a.cfg.MaxFiles {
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
	for _, root := range a.cfg.SUIDPaths {
		walk(root, func(p string, info fs.FileInfo) {
			m := info.Mode()
			if m&(fs.ModeSetuid|fs.ModeSetgid) == 0 || seen[p] || a.allowed(p) {
				return
			}
			seen[p] = true
			sev := model.SevMedium
			if strings.HasPrefix(p, "/tmp") || strings.HasPrefix(p, "/var/tmp") || strings.HasPrefix(p, "/dev/shm") || strings.HasPrefix(p, "/home") {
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
