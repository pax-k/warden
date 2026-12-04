// Package harden turns the typed fixes on sshd and sysctl findings into a
// plan: the exact lines warden would write, in the two files it may write,
// and whether each would take effect (harden plan, F1; ADR 0012). It reads
// files and writes nothing; `warden harden apply` (F2) is the only writer.
package harden

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pax-k/warden/internal/setup"
	"github.com/pax-k/warden/pkg/model"
)

// The only files apply may write. They are fixed in code (ADR 0012, "Keep
// hardcoded" in the extensibility map).
const (
	SSHDDropIn = "/etc/ssh/sshd_config.d/10-warden.conf"
	SysctlFile = "/etc/sysctl.d/99-warden.conf"
	sysctlConf = "/etc/sysctl.conf"
)

// sysctlDirs are read by systemd-sysctl in file-name order across them.
var sysctlDirs = []string{"/etc/sysctl.d", "/run/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d"}

// Entry statuses.
const (
	StatusApply      = "apply"      // written and takes effect
	StatusRisky      = "risky"      // takes effect, but apply needs --only
	StatusOverridden = "overridden" // another file or a Match block wins
	StatusSkipped    = "skipped"    // can't take effect (not included, unreadable)
)

// Entry is one fix in the plan.
type Entry struct {
	Check  string    `json:"check"` // auditor/check id
	Fix    model.Fix `json:"fix"`
	File   string    `json:"file"`
	Line   string    `json:"line"`
	Status string    `json:"status" tstype:"'apply' | 'risky' | 'overridden' | 'skipped'"`
	Reason string    `json:"reason,omitempty"`
}

// Plan is what apply would do.
type Plan struct {
	Created time.Time         `json:"created"`
	Entries []Entry           `json:"entries"`
	Diffs   map[string]string `json:"diffs"`   // target file → unified diff
	Sources map[string]string `json:"sources"` // every file read → SHA-256, for apply's stale check
	// Partial lists files that could not be read; the plan may then miss
	// an override. Run it as root to read them all.
	Partial []string `json:"partial,omitempty"`
}

// planner reads files under root ("/" on a host).
type planner struct {
	root    string
	sources map[string]string
	partial []string
}

func (p *planner) read(name string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(p.root, name))
	switch {
	case err == nil:
		sum := sha256.Sum256(b)
		p.sources[name] = hex.EncodeToString(sum[:])
	case errors.Is(err, fs.ErrNotExist):
		p.sources[name] = "absent"
	default:
		p.partial = append(p.partial, name)
	}
	return b, err
}

// Build makes the plan for findings' fixes. now stamps it.
func Build(root string, findings []model.Finding, now time.Time) (*Plan, error) {
	if root == "" {
		root = "/"
	}
	p := &planner{root: root, sources: map[string]string{}}
	var sshdFixes, sysctlFixes []Entry
	for _, f := range findings {
		if f.Fix == nil {
			continue
		}
		e := Entry{Check: f.Auditor + "/" + f.CheckID, Fix: *f.Fix}
		switch f.Fix.Kind {
		case model.FixSSHD:
			e.File, e.Line = SSHDDropIn, f.Fix.Key+" "+f.Fix.Value
			sshdFixes = append(sshdFixes, e)
		case model.FixSysctl:
			e.File, e.Line = SysctlFile, f.Fix.Key+" = "+f.Fix.Value
			sysctlFixes = append(sysctlFixes, e)
		}
	}
	plan := &Plan{Created: now.UTC(), Diffs: map[string]string{}}
	if len(sshdFixes) > 0 {
		entries, diff, err := p.sshd(sshdFixes)
		if err != nil {
			return nil, err
		}
		plan.Entries = append(plan.Entries, entries...)
		if diff != "" {
			plan.Diffs[SSHDDropIn] = diff
		}
	}
	if len(sysctlFixes) > 0 {
		entries, diff := p.sysctl(sysctlFixes)
		plan.Entries = append(plan.Entries, entries...)
		if diff != "" {
			plan.Diffs[SysctlFile] = diff
		}
	}
	plan.Sources, plan.Partial = p.sources, p.partial
	sort.Strings(plan.Partial)
	return plan, nil
}

// sshdOrder is setup.SSHDOrder below the planner's root, with warden's
// drop-in holding dropIn. Every file it reaches goes through p.read, so
// the plan's Sources and Partial list them.
func (p *planner) sshdOrder(dropIn []string) ([]setup.SSHDSetting, bool, error) {
	return setup.SSHDOrder(p.root, p.read, filepath.Glob, SSHDDropIn, dropIn)
}

func (p *planner) sshd(fixes []Entry) ([]Entry, string, error) {
	current := p.currentLines(SSHDDropIn)
	want := map[string]string{}
	for _, e := range fixes {
		want[strings.ToLower(e.Fix.Key)] = e.Line
	}
	newLines := mergeLines(current, want, func(l string) string { k, _ := splitKeyword(l); return k })
	order, reached, err := p.sshdOrder(newLines)
	if err != nil {
		return nil, "", fmt.Errorf("read %s: %w", setup.SSHDConfig, err)
	}
	var applied []string
	for i := range fixes {
		e := &fixes[i]
		key := strings.ToLower(e.Fix.Key)
		if !reached {
			e.Status, e.Reason = StatusSkipped, "sshd_config does not include "+SSHDDropIn+" outside a Match block; add \"Include /etc/ssh/sshd_config.d/*.conf\" at its top"
			continue
		}
		var first *setup.SSHDSetting
		var match *setup.SSHDSetting
		for j := range order {
			s := &order[j]
			if s.Key != key {
				continue
			}
			if s.InMatch {
				if match == nil {
					match = s
				}
				continue
			}
			if first == nil {
				first = s
			}
		}
		switch {
		case first != nil && first.File != SSHDDropIn:
			e.Status, e.Reason = StatusOverridden, fmt.Sprintf("%s:%d sets %s first, and sshd keeps the first value", first.File, first.Line, e.Fix.Key)
		case match != nil:
			e.Status, e.Reason = StatusOverridden, fmt.Sprintf("a Match block at %s:%d also sets %s for some users", match.File, match.Line, e.Fix.Key)
		case e.Fix.Risk != "":
			e.Status, e.Reason = StatusRisky, e.Fix.Risk
		default:
			e.Status = StatusApply
			applied = append(applied, key)
		}
	}
	// The diff is what a plain apply writes: the fixes that take effect.
	// Risky ones are written only when named with --only, so they are
	// listed in the entries but not in the diff.
	keep := map[string]string{}
	for _, k := range applied {
		keep[k] = want[k]
	}
	final := mergeLines(current, keep, func(l string) string { k, _ := splitKeyword(l); return k })
	return fixes, diff(SSHDDropIn, withHeader(current), withHeader(final)), nil
}

func (p *planner) sysctl(fixes []Entry) ([]Entry, string) {
	current := p.currentLines(SysctlFile)
	type setBy struct {
		file string
		line int
	}
	later := map[string]setBy{}
	base := path.Base(SysctlFile)
	for _, dir := range sysctlDirs {
		entries, err := os.ReadDir(filepath.Join(p.root, dir))
		if err != nil {
			continue
		}
		for _, de := range entries {
			name := de.Name()
			if !strings.HasSuffix(name, ".conf") || name <= base {
				continue
			}
			f := path.Join(dir, name)
			b, err := p.read(f)
			if err != nil {
				continue
			}
			for i, l := range strings.Split(string(b), "\n") {
				if k := sysctlKey(l); k != "" {
					later[k] = setBy{f, i + 1}
				}
			}
		}
	}
	conf := map[string]int{}
	if b, err := p.read(sysctlConf); err == nil {
		for i, l := range strings.Split(string(b), "\n") {
			if k := sysctlKey(l); k != "" {
				conf[k] = i + 1
			}
		}
	}
	want := map[string]string{}
	for i := range fixes {
		e := &fixes[i]
		switch {
		case later[e.Fix.Key].file != "":
			s := later[e.Fix.Key]
			e.Status, e.Reason = StatusOverridden, fmt.Sprintf("%s:%d sets it and is read after %s", s.file, s.line, SysctlFile)
		case conf[e.Fix.Key] > 0:
			e.Status, e.Reason = StatusOverridden, fmt.Sprintf("%s:%d sets it, and sysctl --system applies that file last", sysctlConf, conf[e.Fix.Key])
		case e.Fix.Risk != "":
			e.Status, e.Reason = StatusRisky, e.Fix.Risk
		default:
			e.Status = StatusApply
			want[e.Fix.Key] = e.Line
		}
	}
	final := mergeLines(current, want, sysctlKey)
	return fixes, diff(SysctlFile, withHeader(current), withHeader(final))
}

// currentLines is the warden file's setting lines (its header dropped).
func (p *planner) currentLines(name string) []string {
	b, err := p.read(name)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			out = append(out, t)
		}
	}
	return out
}

// mergeLines replaces or adds the wanted lines (by key) and sorts by key.
func mergeLines(current []string, want map[string]string, key func(string) string) []string {
	byKey := map[string]string{}
	for _, l := range current {
		if k := key(l); k != "" {
			byKey[strings.ToLower(k)] = l
		}
	}
	for k, l := range want {
		byKey[strings.ToLower(k)] = l
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, byKey[k])
	}
	return out
}

// Header is the first lines of both files: who wrote them and how to undo.
var Header = []string{
	"# Written by warden harden apply. Do not edit: warden rewrites this file.",
	"# Undo with: sudo warden harden rollback (backups in /var/lib/warden/harden).",
}

// withHeader is a warden file's full text: the header, a checksum of the
// setting lines (so the auditors can tell a hand edit), then the lines.
func withHeader(lines []string) []string {
	if len(lines) == 0 {
		return nil
	}
	out := append(append([]string{}, Header...), model.HardenSumPrefix+model.HardenSum(lines))
	return append(out, lines...)
}

// render is the bytes apply writes for these setting lines.
func render(lines []string) []byte {
	return []byte(strings.Join(withHeader(lines), "\n") + "\n")
}

func sysctlKey(l string) string {
	l = strings.TrimSpace(l)
	if l == "" || l[0] == '#' || l[0] == ';' {
		return ""
	}
	k, _, ok := strings.Cut(l, "=")
	if !ok {
		return ""
	}
	return strings.ReplaceAll(strings.TrimSpace(strings.TrimPrefix(k, "-")), "/", ".")
}

// splitKeyword is sshd's "Keyword value" / "Keyword=value", lower-cased key.
func splitKeyword(line string) (string, string) { return setup.SSHDKeyword(line) }
