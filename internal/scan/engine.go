package scan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// Engines (I7c). A pack's yara section names the engine that runs it:
// yargo, pure Go and in the binary, or yr, the YARA-X command-line tool,
// for rules that need what yargo lacks (modules such as math, hash and elf,
// and most of YARA's syntax). The job runs both; the daemon runs neither
// for a yr pack and reads its rules' names and meta with yrRules.
//
// engine matches the bytes Run read. yr reads files itself, so it matches
// in batches instead (yrEngine.matchFiles), and Run checks afterwards that
// each file is still the one it hashed.
type engine interface {
	match(buf []byte, timeout time.Duration) ([]string, error)
}

type yargoEngine []Pack

func (e yargoEngine) match(buf []byte, timeout time.Duration) ([]string, error) {
	return Match(e, buf, timeout)
}

// YR is the yr binary a run may use: its path and the sha256 it must have.
// The job hashes the file, copies the bytes it hashed into Dir and runs
// that copy, so what runs is what was checked.
type YR struct {
	Path   string
	SHA256 string
	// Dir is a private work dir for the copy, the compiled rules and each
	// file's bytes ("" makes a temporary one).
	Dir string
}

const (
	maxYRBinary = 256 << 20
	maxYROutput = 1 << 20
	yrCompileTO = 2 * time.Minute
	yrBatch     = 500 // files per run of yr scan
)

// CheckYR reads a yr section's rules: the names and meta of the rules yr
// would report. It checks the limits and the meta warden needs, not what yr
// would compile; yr does that in the job, or warden rules check --yr.
func CheckYR(src, author, license string) ([]Rule, error) {
	if strings.TrimSpace(src) == "" {
		return nil, errors.New("source is empty")
	}
	if len(src) > MaxSource {
		return nil, fmt.Errorf("source is %d bytes, more than %d", len(src), MaxSource)
	}
	rs, err := yrRules(src)
	if err != nil {
		return nil, err
	}
	var out []Rule
	seen := map[string]string{}
	for _, r := range rs {
		if r.Private {
			continue
		}
		if !ruleNameRE.MatchString(r.Name) {
			return nil, fmt.Errorf("rule name %q: use letters, digits and _ (at most 64)", r.Name)
		}
		if other, dup := seen[Slug(r.Name)]; dup {
			return nil, fmt.Errorf("rules %q and %q get the same rule id", other, r.Name)
		}
		seen[Slug(r.Name)] = r.Name
		meta := r.Meta
		info, err := metaInfo(r.Name, func(k string) (string, error) {
			v := strings.TrimSpace(meta[k])
			if len(v) > maxMetaText {
				if k != "description" {
					return "", fmt.Errorf("meta %s is longer than %d", k, maxMetaText)
				}
				v = v[:maxMetaText-3] + "..."
			}
			if k == "severity" {
				if _, ok := model.ParseSeverity(v); !ok {
					return "", nil // not warden's scale (a score, a TLP): the default
				}
			}
			return v, nil
		}, author, license)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.Name, err)
		}
		out = append(out, info)
	}
	if len(out) == 0 {
		return nil, errNoRules
	}
	if len(out) > MaxRules {
		return nil, fmt.Errorf("%d rules; a pack holds 1 to %d", len(out), MaxRules)
	}
	return out, nil
}

// yrEngine runs the yr packs of one run, compiled together with one
// namespace per pack.
type yrEngine struct {
	bin, rules, list, dir string
	packs                 map[string]string // namespace -> pack id
	cleanup               bool
}

// newYR checks the binary and compiles the packs. A pack that yr cannot
// compile is left out and returned in notRun; an error means no yr pack
// runs.
func newYR(ctx context.Context, cfg YR, packs []Pack) (e *yrEngine, notRun map[string]string, err error) {
	b, err := readBinary(cfg.Path)
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, cfg.SHA256) {
		if cfg.Dir != "" { // a copy from an earlier run is not used either
			for _, f := range []string{"yr", "rules.yarc", "compiled.json"} {
				_ = os.Remove(filepath.Join(cfg.Dir, f))
			}
		}
		return nil, nil, fmt.Errorf("%s has sha256 %s, not the %s scan.yr.sha256 pins: refused, yr is not run", cfg.Path, got, cfg.SHA256)
	}
	e = &yrEngine{dir: cfg.Dir, packs: map[string]string{}}
	if e.dir == "" {
		if e.dir, err = os.MkdirTemp("", "warden-yr-"); err != nil {
			return nil, nil, err
		}
		e.cleanup = true
	} else if err = os.MkdirAll(e.dir, 0o700); err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*yrEngine, map[string]string, error) {
		e.close()
		return nil, nil, err
	}
	e.bin, e.rules, e.list = filepath.Join(e.dir, "yr"), filepath.Join(e.dir, "rules.yarc"), filepath.Join(e.dir, "files")
	// A work dir kept between runs (the unit's state dir) keeps the copy
	// and the compiled rules while the binary and the packs are the same,
	// so the queue runs each minute don't redo them.
	key := compileKey(cfg.SHA256, packs)
	if !e.cleanup {
		if c, ok := e.loadCompiled(key, sum); ok {
			e.packs = c.Packs
			return e, c.NotRun, nil
		}
	}
	if err := writePrivate(e.bin, b, 0o700); err != nil {
		return fail(err)
	}
	notRun = map[string]string{}
	var args []string
	for i, p := range packs {
		src := filepath.Join(e.dir, fmt.Sprintf("p%d.yar", i))
		if err := writePrivate(src, []byte(p.Source), 0o600); err != nil {
			return fail(err)
		}
		// Each pack alone first, so one that does not compile is named and
		// the others still run.
		if out, err := e.run(ctx, yrCompileTO, "compile", "-w", "-o", filepath.Join(e.dir, "check.yarc"), src); err != nil {
			notRun[p.ID] = "yr compile: " + yrError(out, err)
			continue
		}
		ns := fmt.Sprintf("p%d", i)
		e.packs[ns] = p.ID
		args = append(args, ns+":"+src)
	}
	if len(args) == 0 {
		e.close()
		return nil, notRun, nil
	}
	if out, err := e.run(ctx, yrCompileTO, append([]string{"compile", "-w", "-o", e.rules}, args...)...); err != nil {
		return fail(errors.New("yr compile: " + yrError(out, err)))
	}
	if !e.cleanup {
		if b, err := json.Marshal(compiled{Key: key, Packs: e.packs, NotRun: notRun}); err == nil {
			_ = writePrivate(filepath.Join(e.dir, "compiled.json"), b, 0o600)
		}
	}
	return e, notRun, nil
}

// compiled records what rules.yarc in a kept work dir was compiled from.
type compiled struct {
	Key    string            `json:"key"`
	Packs  map[string]string `json:"packs"`
	NotRun map[string]string `json:"not_run"`
}

func compileKey(binSHA string, packs []Pack) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00", strings.ToLower(binSHA))
	for _, p := range packs {
		fmt.Fprintf(h, "%s\x00%d\x00%s\x00", p.ID, len(p.Source), p.Source)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// loadCompiled reuses the work dir's copy and rules when they were made
// from this key and the copy still has the pinned hash.
func (e *yrEngine) loadCompiled(key string, sum [32]byte) (compiled, bool) {
	var c compiled
	b, err := os.ReadFile(filepath.Join(e.dir, "compiled.json"))
	if err != nil || json.Unmarshal(b, &c) != nil || c.Key != key || len(c.Packs) == 0 {
		return c, false
	}
	if _, err := os.Stat(e.rules); err != nil {
		return c, false
	}
	bin, err := readBinary(e.bin)
	if err != nil || sha256.Sum256(bin) != sum {
		return c, false
	}
	return c, true
}

func readBinary(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxYRBinary+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxYRBinary {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxYRBinary)
	}
	return b, nil
}

func writePrivate(path string, b []byte, mode os.FileMode) error {
	_ = os.Remove(path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// exec runs the checked copy of yr with no environment, in its work dir.
func (e *yrEngine) exec(ctx context.Context, timeout time.Duration, args ...string) (stdout, stderr []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.bin, args...)
	cmd.Dir, cmd.Env = e.dir, []string{}
	var out, errb capped
	out.max, errb.max = maxYROutput, 64<<10
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	return out.Bytes(), errb.Bytes(), err
}

// run is exec for compiling: yr prints errors on stderr and may still exit
// 0, so any "error" line there fails the call. It returns stderr on error.
func (e *yrEngine) run(ctx context.Context, timeout time.Duration, args ...string) ([]byte, error) {
	out, errb, err := e.exec(ctx, timeout, args...)
	if err == nil && bytes.Contains(errb, []byte("error")) {
		err = errors.New("yr reported an error")
	}
	if err != nil {
		return errb, err
	}
	return out, nil
}

// capped keeps the first max bytes written to it.
type capped struct {
	bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.Len(); room > 0 {
		c.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// yrError is the first error line yr printed, or err.
func yrError(stderr []byte, err error) string {
	for _, l := range strings.Split(string(stderr), "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "error") {
			if len(l) > 300 {
				l = l[:300]
			}
			return l
		}
	}
	return err.Error()
}

// matchFiles has yr scan files Run has read, hashed and matched with
// yargo, listed with --scan-list: one run of yr loads the rules once for
// the whole batch. It returns the rule ids per path, and the paths yr
// could not scan (all of them when yr itself failed). Run checks after it
// that each file is still the one it hashed.
func (e *yrEngine) matchFiles(ctx context.Context, paths []string, timeout time.Duration) (ids map[string][]string, failed map[string]bool) {
	ids, failed = map[string][]string{}, map[string]bool{}
	// yr runs in the work dir, so the list has absolute paths; byAbs maps
	// them back to the paths Run walked.
	byAbs := map[string]string{}
	var list strings.Builder
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil || strings.ContainsAny(abs, "\n\r") {
			failed[p] = true // one path per line
			continue
		}
		byAbs[abs] = p
		list.WriteString(abs + "\n")
	}
	failAll := func() (map[string][]string, map[string]bool) {
		for _, p := range paths {
			failed[p] = true
		}
		return map[string][]string{}, failed
	}
	if err := writePrivate(e.list, []byte(list.String()), 0o600); err != nil {
		return failAll()
	}
	secs := max(1, int((timeout+time.Second-1)/time.Second))
	out, stderr, err := e.exec(ctx, time.Duration(len(paths))*timeout+30*time.Second,
		"scan", "-C", "-e", "-w", "--no-mmap", "-o", "ndjson", "-a", strconv.Itoa(secs), "--scan-list", e.rules, e.list)
	if err != nil {
		return failAll()
	}
	// yr names a file it could not scan on stderr and goes on; an error
	// that names no file means the whole batch is in doubt.
	for _, l := range strings.Split(string(stderr), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "error") {
			continue
		}
		named := false
		for _, quoted := range []bool{true, false} { // yr quotes paths in backticks
			for abs, p := range byAbs {
				if quoted && strings.Contains(l, "`"+abs+"`") || !quoted && strings.Contains(l, abs) {
					failed[p], named = true, true
				}
			}
			if named {
				break
			}
		}
		if !named {
			return failAll()
		}
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), maxYROutput)
	for sc.Scan() {
		var line struct {
			Path  string `json:"path"`
			Rules []struct {
				Identifier string `json:"identifier"`
				Namespace  string `json:"namespace"`
			} `json:"rules"`
		}
		if err := json.Unmarshal(sc.Bytes(), &line); err != nil {
			return failAll()
		}
		p, ok := byAbs[line.Path]
		if !ok {
			continue
		}
		for _, r := range line.Rules {
			if id, ok := e.packs[r.Namespace]; ok {
				ids[p] = append(ids[p], RuleID(id, r.Identifier))
			}
		}
	}
	if sc.Err() != nil {
		return failAll()
	}
	return ids, failed
}

func (e *yrEngine) close() {
	if e == nil {
		return
	}
	if e.cleanup {
		_ = os.RemoveAll(e.dir)
		return
	}
	// The copy, rules.yarc and compiled.json stay for the next run.
	for _, f := range []string{e.list, filepath.Join(e.dir, "check.yarc")} {
		_ = os.Remove(f)
	}
	if m, _ := filepath.Glob(filepath.Join(e.dir, "p*.yar")); m != nil {
		for _, f := range m {
			_ = os.Remove(f)
		}
	}
}

// prepare sets up a run's engines. Packs that cannot run are named in
// notRun with the reason, never dropped silently; the rules key covers
// only the packs that run (and yr's hash), so a pack that runs again
// later rescans every file.
func prepare(ctx context.Context, o Options, packs []Pack) (eng engine, yr *yrEngine, notRun map[string]string, key string, done func()) {
	var yargo, yrPacks, ran []Pack
	for _, p := range packs {
		if p.Engine == EngineYR {
			yrPacks = append(yrPacks, p)
		} else {
			yargo = append(yargo, p)
		}
	}
	done = func() {}
	eng = yargoEngine(yargo)
	ran = append(ran, yargo...)
	extra := ""
	if len(yrPacks) > 0 {
		var reason string
		var e *yrEngine
		bad := map[string]string{}
		if o.YR == nil || o.YR.Path == "" {
			reason = "engine yr: scan.yr is not set"
		} else if ye, nr, err := newYR(ctx, *o.YR, yrPacks); err != nil {
			reason = err.Error()
		} else {
			e, bad = ye, nr
		}
		notRun = map[string]string{}
		for _, p := range yrPacks {
			switch {
			case reason != "":
				notRun[p.ID] = reason
			case bad[p.ID] != "":
				notRun[p.ID] = bad[p.ID]
			default:
				ran = append(ran, p)
			}
		}
		if e != nil {
			yr, done = e, e.close
			extra = strings.ToLower(o.YR.SHA256)
		}
	}
	return eng, yr, notRun, rulesKey(ran) + extra, done
}

// CompileYR compiles a yr section's source with the yr binary at bin, for
// warden rules check --yr. It returns yr's first error.
func CompileYR(ctx context.Context, bin, src string) error {
	dir, err := os.MkdirTemp("", "warden-yr-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	f := filepath.Join(dir, "rules.yar")
	if err := writePrivate(f, []byte(src), 0o600); err != nil {
		return err
	}
	abs, err := filepath.Abs(bin)
	if err != nil {
		return err
	}
	e := &yrEngine{bin: abs, dir: dir}
	if out, err := e.run(ctx, yrCompileTO, "compile", "-w", "-o", filepath.Join(dir, "rules.yarc"), f); err != nil {
		return errors.New(yrError(out, err))
	}
	return nil
}
