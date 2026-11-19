package harden

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pax-k/warden/internal/setup"
	"github.com/pax-k/warden/pkg/model"
)

// Apply, confirm and rollback (F2; ADR 0012). Only the operator's own
// `sudo warden harden …` runs these: never the daemon, the enforcer, a job
// or an API. Every file and command goes through setup.System, so tests run
// them on a fake root with scripted sshd, systemctl and sysctl.

// BackupDir holds one directory per apply: the old files and a manifest.
const BackupDir = "/var/lib/warden/harden"

// Manifest states.
const (
	StateApplying   = "applying"
	StateApplied    = "applied"
	StateConfirmed  = "confirmed"
	StateRolledBack = "rolled_back"
)

var (
	ErrNotRoot = errors.New("warden harden apply, confirm and rollback need root (sudo)")
	ErrStale   = errors.New("the saved plan is stale")
)

// Manifest describes one backup.
type Manifest struct {
	Name    string            `json:"name"` // the backup's time, 20061102T150405Z
	Files   map[string]bool   `json:"files"`
	Sysctl  map[string]string `json:"sysctl,omitempty"` // key → live value before apply
	Entries []Entry           `json:"entries"`
	State   string            `json:"state"`
	Window  string            `json:"window,omitempty"` // the rollback timer's unit while a confirm window is open
	Until   time.Time         `json:"until,omitzero"`
	Notes   []string          `json:"notes,omitempty"`
}

// ApplyOptions are apply's flags.
type ApplyOptions struct {
	Only    []string      // check ids (password-auth or auditor.sshd/password-auth)
	Confirm time.Duration // the confirm window for sshd changes; 0 for none
	Now     time.Time
	// Rollback is the command the confirm timer runs, without its
	// "harden rollback --to T --expired" arguments: the warden binary and
	// its -c flag.
	Rollback []string
}

// Result is what apply did.
type Result struct {
	Backup  string
	Applied []Entry
	Refused []string // sysctl keys the kernel refused
	Window  string
	Until   time.Time
	Notes   []string
}

func backupPath(name string, file ...string) string {
	return path.Join(append([]string{BackupDir, name}, file...)...)
}

// Apply writes the chosen fixes of a plan. saved is true for a plan read
// from a file: it is refused when any file it read has changed since.
func Apply(ctx context.Context, s setup.System, p *Plan, saved bool, opt ApplyOptions) (*Result, error) {
	if s.UID != 0 {
		return nil, ErrNotRoot
	}
	if err := NoOpenWindow(s, opt.Now); err != nil {
		return nil, err
	}
	if saved {
		if len(p.Partial) > 0 {
			return nil, fmt.Errorf("the saved plan is partial (it could not read %s): run sudo warden harden plan -o again", strings.Join(p.Partial, ", "))
		}
		if err := checkSources(s, p); err != nil {
			return nil, err
		}
	}
	chosen, err := Choose(p, opt.Only)
	if err != nil {
		return nil, err
	}
	res := &Result{}
	var sshdE, sysE []Entry
	for _, e := range chosen {
		if e.Fix.Kind == model.FixSSHD {
			sshdE = append(sshdE, e)
		} else {
			sysE = append(sysE, e)
		}
	}
	if len(sshdE) > 0 && slices.ContainsFunc(sshdE, func(e Entry) bool {
		return strings.EqualFold(e.Fix.Key, "PasswordAuthentication") && strings.EqualFold(e.Fix.Value, "no")
	}) {
		if err := preflightKeys(s); err != nil {
			return nil, err
		}
	}
	if len(sysE) > 0 && !procWritable(s, sysE[0].Fix.Key) {
		res.Notes = append(res.Notes, "/proc/sys is read-only here (a container?): the sysctl fixes were not written")
		sysE = nil
	}
	if len(sshdE)+len(sysE) == 0 {
		return res, errors.New("nothing to apply")
	}

	// Backup first: the old files and the live sysctl values.
	m := &Manifest{Name: opt.Now.UTC().Format("20060102T150405Z"), Files: map[string]bool{}, Sysctl: map[string]string{}, State: StateApplying}
	targets := map[string][]Entry{}
	if len(sshdE) > 0 {
		targets[SSHDDropIn] = sshdE
	}
	if len(sysE) > 0 {
		targets[SysctlFile] = sysE
	}
	if err := os.MkdirAll(s.P(BackupDir), 0o700); err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	// Names are times; one taken (an apply right after a rollback) moves
	// to the next free second.
	for i := 1; ; i++ {
		err := os.Mkdir(s.P(backupPath(m.Name)), 0o700)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) || i == 60 {
			return nil, fmt.Errorf("backup %s: %w", m.Name, err)
		}
		m.Name = opt.Now.UTC().Add(time.Duration(i) * time.Second).Format("20060102T150405Z")
	}
	for t := range targets {
		b, err := os.ReadFile(s.P(t))
		switch {
		case err == nil:
			m.Files[t] = true
			if err := os.WriteFile(s.P(backupPath(m.Name, path.Base(t))), b, 0o600); err != nil {
				return nil, fmt.Errorf("backup: %w", err)
			}
		case errors.Is(err, os.ErrNotExist):
			m.Files[t] = false
		default:
			return nil, fmt.Errorf("backup: %w", err)
		}
	}
	for _, e := range sysE {
		if v, err := readProc(s, e.Fix.Key); err == nil {
			m.Sysctl[e.Fix.Key] = v
		}
	}
	m.Entries = append(append([]Entry{}, sshdE...), sysE...)
	if err := saveManifest(s, m); err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	res.Backup = m.Name
	fail := func(err error) (*Result, error) {
		notes := restore(ctx, s, m)
		m.State, m.Notes = StateRolledBack, append(notes, "apply failed: "+err.Error())
		_ = saveManifest(s, m)
		res.Notes = append(res.Notes, notes...)
		return res, fmt.Errorf("%w; backup %s restored", err, m.Name)
	}

	if len(sshdE) > 0 {
		if err := writeFixes(s, SSHDDropIn, sshdE, func(l string) string { k, _ := splitKeyword(l); return k }); err != nil {
			return fail(err)
		}
		if out, err := s.Run("sshd", "-t"); err != nil {
			return fail(fmt.Errorf("sshd -t rejected the new config: %s", cmdErr(out, err)))
		}
		unit, active := sshdUnit(s)
		switch {
		case unit == "":
			res.Notes = append(res.Notes, "no ssh or sshd systemd unit: reload sshd yourself")
		case !active:
			res.Notes = append(res.Notes, unit+" is not running (socket activation): new connections start sshd with the new file")
		default:
			if out, err := s.Run("systemctl", "reload", unit); err != nil {
				return fail(fmt.Errorf("systemctl reload %s: %s", unit, cmdErr(out, err)))
			}
		}
		eff, err := sshdEffective(s)
		if err != nil {
			return fail(err)
		}
		for _, e := range sshdE {
			if got := eff[strings.ToLower(e.Fix.Key)]; !strings.EqualFold(got, e.Fix.Value) {
				return fail(fmt.Errorf("sshd -T shows %s %q after the reload, not %q", e.Fix.Key, got, e.Fix.Value))
			}
		}
	}
	if len(sysE) > 0 {
		if err := writeFixes(s, SysctlFile, sysE, sysctlKey); err != nil {
			return fail(err)
		}
		_, _ = s.Run("sysctl", "--load", SysctlFile) // a refused key fails the command; the read back names it
		for _, e := range sysE {
			if v, err := readProc(s, e.Fix.Key); err != nil || v != e.Fix.Value {
				res.Refused = append(res.Refused, e.Fix.Key)
			}
		}
	}
	m.State = StateApplied
	if len(sshdE) > 0 && opt.Confirm > 0 {
		m.Window = "warden-harden-" + strings.ToLower(m.Name)
		m.Until = opt.Now.Add(opt.Confirm)
		args := append([]string{"--unit", m.Window, "--on-active=" + strconv.Itoa(int(opt.Confirm.Seconds())) + "s",
			"--timer-property=AccuracySec=1s", "--"}, opt.Rollback...)
		args = append(args, "harden", "rollback", "--to", m.Name, "--expired")
		if out, err := s.Run("systemd-run", args...); err != nil {
			m.Window, m.Until = "", time.Time{}
			return fail(fmt.Errorf("could not start the confirm window (systemd-run: %s); use --confirm 0 to apply without one", cmdErr(out, err)))
		}
		res.Window, res.Until = m.Window, m.Until
	}
	m.Notes = res.Notes
	if err := saveManifest(s, m); err != nil {
		res.Notes = append(res.Notes, "manifest: "+err.Error())
	}
	res.Applied = m.Entries
	return res, nil
}

// Choose picks the entries apply writes: every "apply" entry, or with only
// exactly the named ones, which may be risky.
func Choose(p *Plan, only []string) ([]Entry, error) {
	named := map[string]bool{}
	for _, id := range only {
		if id = strings.TrimSpace(id); id != "" {
			named[id] = false
		}
	}
	var out []Entry
	for _, e := range p.Entries {
		id := e.Check[strings.LastIndex(e.Check, "/")+1:]
		_, a := named[id]
		_, b := named[e.Check]
		if len(named) > 0 && !a && !b {
			continue
		}
		if a {
			named[id] = true
		}
		if b {
			named[e.Check] = true
		}
		switch e.Status {
		case StatusApply:
			out = append(out, e)
		case StatusRisky:
			if len(named) > 0 {
				out = append(out, e)
			}
		default:
			if len(named) > 0 {
				return nil, fmt.Errorf("%s is %s: %s", e.Check, e.Status, e.Reason)
			}
		}
	}
	var unknown []string
	for id, seen := range named {
		if !seen {
			unknown = append(unknown, id)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("no fix in the plan for %s", strings.Join(unknown, ", "))
	}
	return out, nil
}

// checkSources refuses a saved plan when a file it read has changed.
func checkSources(s setup.System, p *Plan) error {
	q := &planner{root: s.Root, sources: map[string]string{}}
	for name, sum := range p.Sources {
		_, _ = q.read(name)
		if q.sources[name] != sum {
			return fmt.Errorf("%w: %s changed since it was planned; run warden harden plan again", ErrStale, name)
		}
	}
	return nil
}

func writeFixes(s setup.System, target string, es []Entry, key func(string) string) error {
	q := &planner{root: s.Root, sources: map[string]string{}}
	want := map[string]string{}
	for _, e := range es {
		want[strings.ToLower(e.Fix.Key)] = e.Line
	}
	lines := mergeLines(q.currentLines(target), want, key)
	if err := setup.WriteAtomic(s, target, render(lines), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", target, err)
	}
	return nil
}

// restore puts the backed-up files back (removing ones that didn't exist),
// reloads sshd if its file was involved, and sets the saved live sysctl
// values. It returns notes on what it could not undo.
func restore(_ context.Context, s setup.System, m *Manifest) []string {
	var notes []string
	for _, t := range []string{SSHDDropIn, SysctlFile} { // only warden's own two files
		existed, ok := m.Files[t]
		if !ok {
			continue
		}
		var err error
		if existed {
			var b []byte
			if b, err = os.ReadFile(s.P(backupPath(m.Name, path.Base(t)))); err == nil {
				err = setup.WriteAtomic(s, t, b, 0o644)
			}
		} else if err = os.Remove(s.P(t)); errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		if err != nil {
			notes = append(notes, "restore "+t+": "+err.Error())
		}
	}
	if _, ok := m.Files[SSHDDropIn]; ok {
		if out, err := s.Run("sshd", "-t"); err != nil {
			notes = append(notes, "sshd -t fails on the restored config, so sshd was not reloaded: "+cmdErr(out, err))
		} else if unit, active := sshdUnit(s); active {
			if out, err := s.Run("systemctl", "reload", unit); err != nil {
				notes = append(notes, "systemctl reload "+unit+": "+cmdErr(out, err))
			}
		}
	}
	keys := make([]string, 0, len(m.Sysctl))
	for k := range m.Sysctl {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		_, _ = s.Run("sysctl", "-w", k+"="+m.Sysctl[k])
		if v, err := readProc(s, k); err != nil || v != m.Sysctl[k] {
			notes = append(notes, fmt.Sprintf("%s stays %s: the kernel cannot set it back to %s until a reboot", k, v, m.Sysctl[k]))
		}
	}
	return notes
}

// Rollback restores a backup (the latest applied one when to is empty).
// expired is set by the confirm timer: then a confirmed apply is left alone.
func Rollback(ctx context.Context, s setup.System, to string, expired bool) (*Manifest, error) {
	if s.UID != 0 {
		return nil, ErrNotRoot
	}
	var m *Manifest
	if to != "" {
		var err error
		if m, err = loadManifest(s, to); err != nil {
			return nil, err
		}
	} else {
		ms, err := Backups(s)
		if err != nil {
			return nil, err
		}
		for i := range ms {
			if ms[i].State == StateApplied || ms[i].State == StateConfirmed {
				m = &ms[i]
				break
			}
		}
		if m == nil {
			return nil, errors.New("no applied backup to roll back")
		}
	}
	switch {
	case m.State == StateRolledBack:
		return m, fmt.Errorf("backup %s was already rolled back", m.Name)
	case expired && m.State != StateApplied:
		return m, nil // confirmed in time
	}
	if m.Window != "" && !expired {
		_, _ = s.Run("systemctl", "stop", m.Window+".timer")
	}
	m.Notes = append(m.Notes, restore(ctx, s, m)...)
	if expired {
		m.Notes = append(m.Notes, "the confirm window expired")
	}
	m.State, m.Window = StateRolledBack, ""
	return m, saveManifest(s, m)
}

// Confirm closes the open confirm window: the fixes stay.
func Confirm(_ context.Context, s setup.System, now time.Time) (*Manifest, error) {
	if s.UID != 0 {
		return nil, ErrNotRoot
	}
	m, err := OpenWindow(s, now)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("no confirm window is open")
	}
	if out, err := s.Run("systemctl", "stop", m.Window+".timer"); err != nil {
		return nil, fmt.Errorf("stop %s.timer: %s", m.Window, cmdErr(out, err))
	}
	m.State, m.Window = StateConfirmed, ""
	return m, saveManifest(s, m)
}

// Backups lists the manifests, newest first.
func Backups(s setup.System) ([]Manifest, error) {
	des, err := os.ReadDir(s.P(BackupDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Manifest
	for _, de := range des {
		if m, err := loadManifest(s, de.Name()); err == nil {
			out = append(out, *m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

// NoOpenWindow is an error while an apply waits for its confirm.
func NoOpenWindow(s setup.System, now time.Time) error {
	m, err := OpenWindow(s, now)
	if err != nil || m == nil {
		return err
	}
	return fmt.Errorf("a confirm window is open for backup %s until %s: run warden harden confirm or rollback first", m.Name, m.Until.Local().Format(time.TimeOnly))
}

// OpenWindow is the applied backup whose confirm window is still open.
func OpenWindow(s setup.System, now time.Time) (*Manifest, error) {
	ms, err := Backups(s)
	if err != nil {
		return nil, err
	}
	for i := range ms {
		if ms[i].State == StateApplied && ms[i].Window != "" && now.Before(ms[i].Until.Add(time.Minute)) {
			return &ms[i], nil
		}
	}
	return nil, nil
}

func loadManifest(s setup.System, name string) (*Manifest, error) {
	if name != filepath.Base(name) || strings.HasPrefix(name, ".") {
		return nil, fmt.Errorf("bad backup name %q", name)
	}
	b, err := os.ReadFile(s.P(backupPath(name, "manifest.json")))
	if err != nil {
		return nil, fmt.Errorf("backup %s: %w", name, err)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("backup %s: %w", name, err)
	}
	return &m, nil
}

func saveManifest(s setup.System, m *Manifest) error {
	b, _ := json.MarshalIndent(m, "", "  ")
	return os.WriteFile(s.P(backupPath(m.Name, "manifest.json")), append(b, '\n'), 0o600)
}

// sshdUnit finds sshd's unit: ssh on Debian and Ubuntu, sshd elsewhere.
func sshdUnit(s setup.System) (unit string, active bool) {
	for _, u := range []string{"ssh.service", "sshd.service"} {
		out, err := s.Run("systemctl", "show", "-p", "LoadState", "-p", "ActiveState", u)
		if err != nil {
			continue
		}
		props := map[string]string{}
		for _, l := range strings.Split(string(out), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
				props[k] = v
			}
		}
		if props["LoadState"] == "loaded" {
			return u, props["ActiveState"] == "active" || props["ActiveState"] == "reloading"
		}
	}
	return "", false
}

// sshdEffective is `sshd -T`: the effective value of every keyword.
func sshdEffective(s setup.System) (map[string]string, error) {
	out, err := s.Run("sshd", "-T")
	if err != nil {
		return nil, fmt.Errorf("sshd -T: %s", cmdErr(out, err))
	}
	m := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if k, v := splitKeyword(strings.TrimSpace(l)); k != "" {
			if _, set := m[k]; !set {
				m[k] = v
			}
		}
	}
	return m, nil
}

// preflightKeys refuses PasswordAuthentication no when the operator (and
// root, if root may still log in with a password today) has no key.
func preflightKeys(s setup.System) error {
	eff, err := sshdEffective(s)
	if err != nil {
		return err
	}
	var users []string
	if u := s.Getenv("SUDO_USER"); u != "" && u != "root" {
		users = append(users, u)
	}
	if len(users) == 0 || eff["permitrootlogin"] == "yes" {
		users = append(users, "root")
	}
	files := strings.Fields(eff["authorizedkeysfile"])
	if len(files) == 0 {
		files = []string{".ssh/authorized_keys"}
	}
	for _, u := range users {
		home, ok := homeOf(s, u)
		if !ok {
			return fmt.Errorf("refusing PasswordAuthentication no: no home directory for %s in /etc/passwd", u)
		}
		if !hasKey(s, u, home, files) {
			return fmt.Errorf("refusing PasswordAuthentication no: %s has no key in %s; add one and test a key login first", u, strings.Join(files, " or "))
		}
	}
	return nil
}

func hasKey(s setup.System, user, home string, files []string) bool {
	for _, f := range files {
		f = strings.NewReplacer("%%", "%", "%h", home, "%u", user).Replace(f)
		if !path.IsAbs(f) {
			f = path.Join(home, f)
		}
		b, err := os.ReadFile(s.P(f))
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
				return true
			}
		}
	}
	return false
}

func homeOf(s setup.System, user string) (string, bool) {
	b, err := os.ReadFile(s.P("/etc/passwd"))
	if err != nil {
		return "", false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) >= 6 && f[0] == user && f[5] != "" {
			return f[5], true
		}
	}
	return "", false
}

func procPath(key string) string { return "/proc/sys/" + strings.ReplaceAll(key, ".", "/") }

func readProc(s setup.System, key string) (string, error) {
	b, err := os.ReadFile(s.P(procPath(key)))
	return strings.Join(strings.Fields(string(b)), " "), err
}

// procWritable reports whether /proc/sys takes writes (not a read-only
// container mount). It opens the file for writing and writes nothing.
func procWritable(s setup.System, key string) bool {
	f, err := os.OpenFile(s.P(procPath(key)), os.O_WRONLY, 0)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

func cmdErr(out []byte, err error) string {
	msg := strings.TrimSpace(string(out))
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		msg = strings.TrimSpace(msg + " " + string(ee.Stderr))
	}
	if msg == "" {
		return err.Error()
	}
	return msg
}
