package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/pax-k/warden/pkg/clock"
)

// Bounds on one report, checked again by the daemon.
const (
	MaxHits = 1000
	MaxPath = 4096
)

// Report is what one run sends to the daemon: counts and the hits. A hit
// names a rule id and a file; the daemon looks up the rule and makes the
// finding and event itself.
type Report struct {
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Roots    []string  `json:"roots"`
	Files    int       `json:"files"`   // regular files seen
	Scanned  int       `json:"scanned"` // read and matched this run
	Cached   int       `json:"cached"`  // unchanged since the last run: not read
	Skipped  int       `json:"skipped"` // larger than max_file_size
	Errors   int       `json:"errors"`  // unreadable files and dirs, scan timeouts
	// Partial is set when the time budget ran out before the walk ended.
	Partial bool `json:"partial,omitempty"`
	// DroppedHits are hits beyond MaxHits, counted and not sent.
	DroppedHits int `json:"dropped_hits,omitempty"`
	// Paths, when set, are the single paths this run scanned (from the
	// daemon's queue) instead of the roots: the daemon merges the findings
	// for them into the last full run's.
	Paths []string `json:"paths,omitempty"`
	// Drafts are the pending YARA drafts this run also matched, by draft
	// id: their clean scan (I8c). Draft hits are never findings or events.
	Drafts map[string]*DraftResult `json:"drafts,omitempty"`
	Hits   []Hit                   `json:"hits"`
	// Clean is the scan of scan.clean_roots, the known-clean copies a new
	// pack is backtested on (I7b). Its hits are false positives, never
	// findings.
	Clean *CleanRun `json:"clean,omitempty"`
	// Previous is set when the job had the previous run's cache, so
	// Hit.Unchanged means something.
	Previous bool `json:"previous_run,omitempty"`
	// NotRun are the packs this run could not match with, and why: a yr
	// pack without scan.yr, with a binary whose sha256 is not the pinned
	// one, or with rules yr does not compile (I7c).
	NotRun map[string]string `json:"not_run,omitempty"`
}

// DraftResult is one draft's clean scan: how many files it matched, and
// a few of them.
type DraftResult struct {
	Matched int      `json:"matched"`
	Paths   []string `json:"paths,omitempty"`
}

// DraftPrefix marks a draft's pack in a run (DraftPack).
const DraftPrefix = "draft:"

const maxDraftPaths = 10

// Draft is a pending YARA draft, as the daemon hands it to the job.
type Draft struct {
	ID      string `json:"id"`
	RuleID  string `json:"rule_id"`
	Author  string `json:"author"`
	License string `json:"license"`
	Source  string `json:"source"`
}

// DraftPack compiles a pending draft to run next to the packs.
func DraftPack(d Draft) (Pack, error) {
	_, compiled, err := Check(d.Source, d.Author, d.License)
	if err != nil {
		return Pack{}, err
	}
	return Pack{ID: DraftPrefix + d.ID, Source: d.Source, rules: compiled}, nil
}

// CleanRun is one run's scan of the clean roots.
type CleanRun struct {
	Roots   []string `json:"roots"`
	Files   int      `json:"files"`
	Scanned int      `json:"scanned"`
	Errors  int      `json:"errors"` // unreadable files and dirs, scan timeouts
	Hits    []Hit    `json:"hits"`
	// DroppedHits are hits beyond MaxHits, counted and not sent.
	DroppedHits int `json:"dropped_hits,omitempty"`
}

// Hit is one file matching one rule.
type Hit struct {
	Rule   string    `json:"rule"`
	Path   string    `json:"path"`
	SHA256 string    `json:"sha256"`
	Size   int64     `json:"size"`
	MTime  time.Time `json:"mtime"`
	// New is set when the file was read this run (new or changed), not
	// taken from the cache. Only new hits become events.
	New bool `json:"new,omitempty"`
	// Unchanged is set when the file is the same as in the previous run,
	// which this rule did not match: only the rules changed. For a new
	// pack, such hits on long-standing files are its likely false
	// positives (the backtest on "the previous clean run").
	Unchanged bool `json:"unchanged,omitempty"`
}

// Options are one run's roots and caps.
type Options struct {
	Roots []string
	// Files, when set, are single paths to scan instead of walking Roots
	// (the daemon's queue). The cache keeps every other file's entry.
	Files       []string
	MaxFileSize int64
	FileTimeout time.Duration
	Budget      time.Duration
	// CachePath is the mtime + hash cache ("" runs without one).
	CachePath string
	// CleanRoots are scanned after Roots; their hits go to Report.Clean.
	CleanRoots []string
	// YR is the yr binary for packs with engine yr (nil: they don't run).
	YR    *YR
	Clock clock.Clock
}

// cache is kept between runs: per file its size, mtime, hash and the rule
// ids that matched, valid while the rules are the same.
type cache struct {
	Rules string                `json:"rules"`
	Files map[string]cacheEntry `json:"files"`
}

type cacheEntry struct {
	Size   int64     `json:"size"`
	MTime  time.Time `json:"mtime"`
	CTime  int64     `json:"ctime"` // ns; set by the kernel on every change
	Inode  uint64    `json:"inode"`
	SHA256 string    `json:"sha256"`
	Hits   []string  `json:"hits,omitempty"`
	// Incomplete is set when a match timed out: the file is read again
	// next run, but its hash still tells whether its hits are new.
	Incomplete bool `json:"incomplete,omitempty"`
}

// unchanged reports whether a file still looks as it did when e was made.
// mtime can be set back by whoever wrote the file; ctime and the inode
// cannot.
func (e cacheEntry) unchanged(fi fs.FileInfo) bool {
	ct, ino := changeID(fi)
	return !e.Incomplete && e.Size == fi.Size() && e.MTime.Equal(fi.ModTime()) && e.CTime == ct && e.Inode == ino
}

// rulesKey identifies a rule set: when it changes, every file is read again.
func rulesKey(packs []Pack) string {
	h := sha256.New()
	for _, p := range packs {
		fmt.Fprintf(h, "%s\x00%d\x00%s\x00", p.ID, len(p.Source), p.Source)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// loadCache returns the cache for these rules, and the previous run's
// entries whatever its rules were (to tell which hits only a rule change
// brought).
func loadCache(path, rules string) (c *cache, prev map[string]cacheEntry) {
	c = &cache{Rules: rules, Files: map[string]cacheEntry{}}
	if path == "" {
		return c, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return c, nil
	}
	var old cache
	if json.Unmarshal(b, &old) != nil || old.Files == nil {
		return c, nil // unreadable: start again
	}
	if old.Rules != rules {
		return c, old.Files // other rules: read every file again
	}
	c.Files = old.Files
	return c, old.Files
}

func (c *cache) save(path string) error {
	if path == "" {
		return nil
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

var errBudget = errors.New("time budget spent")

// Run walks the roots and matches every regular file up to the size cap
// against packs. It follows no symlinks and reads a file again only when
// its size or mtime changed (or the rules did). It never writes outside
// the cache file and never changes a scanned file.
func Run(ctx context.Context, o Options, packs []Pack) (Report, error) {
	clk := o.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	rep := Report{Started: clk.Now(), Roots: o.Roots, Hits: []Hit{}}
	deadline := rep.Started.Add(o.Budget)
	eng, yr, notRun, key, done := prepare(ctx, o, packs)
	defer done()
	rep.NotRun = notRun
	old, prevRun := loadCache(o.CachePath, key)
	rep.Previous = prevRun != nil
	next := &cache{Rules: old.Rules, Files: map[string]cacheEntry{}}
	seen := map[string]bool{}
	for _, p := range packs {
		if id, ok := strings.CutPrefix(p.ID, DraftPrefix); ok {
			if rep.Drafts == nil {
				rep.Drafts = map[string]*DraftResult{}
			}
			rep.Drafts[id] = &DraftResult{}
		}
	}
	// hits is where visit puts hits: the report's, or the clean run's.
	hits, dropped := &rep.Hits, &rep.DroppedHits

	addHit := func(h Hit) {
		if rest, ok := strings.CutPrefix(h.Rule, DraftPrefix); ok {
			// A draft's hit counts toward its clean scan only (I8c), and
			// only in the roots.
			did, _, _ := strings.Cut(rest, "-")
			if dr := rep.Drafts[did]; dr != nil && hits == &rep.Hits {
				dr.Matched++
				if len(dr.Paths) < maxDraftPaths {
					dr.Paths = append(dr.Paths, h.Path)
				}
			}
			return
		}
		if len(*hits) >= MaxHits {
			*dropped++
			return
		}
		*hits = append(*hits, h)
	}
	addHits := func(ids []string, path string, e cacheEntry, isNew bool) {
		for _, id := range ids {
			addHit(Hit{Rule: id, Path: path, SHA256: e.SHA256, Size: e.Size, MTime: e.MTime, New: isNew})
		}
	}
	var pending []pendingFile
	var finish func(pendingFile)
	// flush has yr match the files read since the last flush. Before a
	// hit counts, the file must still be the one that was read and hashed:
	// otherwise yr's hits are dropped and the file is read again next run.
	flush := func() {
		if len(pending) == 0 {
			return
		}
		paths := make([]string, len(pending))
		for i, f := range pending {
			paths[i] = f.path
		}
		// A batch ends with the budget (and a minute's grace) like the walk.
		bctx, cancel := ctx, context.CancelFunc(func() {})
		if o.Budget > 0 {
			bctx, cancel = context.WithTimeout(ctx, max(deadline.Sub(clk.Now()), 0)+time.Minute)
		}
		got, failed := yr.matchFiles(bctx, paths, o.FileTimeout)
		cancel()
		for _, f := range pending {
			if failed[f.path] || !sameFile(f.path, f.e) {
				rep.Errors++
				f.e.Incomplete = true
			} else {
				f.ids = append(f.ids, got[f.path]...)
			}
			finish(f)
		}
		pending = pending[:0]
	}
	visit := func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if o.Budget > 0 && clk.Now().After(deadline) {
			return errBudget
		}
		if err != nil {
			rep.Errors++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || seen[path] || len(path) > MaxPath {
			return nil // dirs, symlinks, devices, sockets; roots that overlap
		}
		seen[path] = true
		rep.Files++
		fi, err := d.Info()
		if err != nil {
			rep.Errors++
			return nil
		}
		if fi.Size() > o.MaxFileSize {
			rep.Skipped++
			return nil
		}
		prev, had := old.Files[path]
		if had && prev.unchanged(fi) {
			rep.Cached++
			next.Files[path] = prev
			addHits(prev.Hits, path, prev, false)
			return nil
		}
		buf, err := readCapped(path, o.MaxFileSize)
		if err != nil {
			rep.Errors++
			return nil
		}
		sum := sha256.Sum256(buf)
		ct, ino := changeID(fi)
		e := cacheEntry{Size: int64(len(buf)), MTime: fi.ModTime(), CTime: ct, Inode: ino, SHA256: hex.EncodeToString(sum[:])}
		ids, err := eng.match(buf, o.FileTimeout)
		if err != nil {
			rep.Errors++ // a timeout: read again next run
			e.Incomplete = true
		}
		rep.Scanned++
		f := pendingFile{path: path, e: e, ids: ids, prev: prev, had: had}
		if yr == nil {
			finish(f)
			return nil
		}
		// yr reads the files itself, many per run of it.
		pending = append(pending, f)
		if len(pending) >= yrBatch {
			flush()
		}
		return nil
	}
	finish = func(f pendingFile) {
		path, e, ids, prev, had := f.path, f.e, f.ids, f.prev, f.had
		e.Hits = ids
		next.Files[path] = e
		// Same content, same rule: the daemon has seen this hit already.
		// Same content, rule that did not match it last run: only the
		// rules changed.
		last, ran := prevRun[path]
		for _, id := range ids {
			h := Hit{Rule: id, Path: path, SHA256: e.SHA256, Size: e.Size, MTime: e.MTime,
				New: !(had && prev.SHA256 == e.SHA256 && slices.Contains(prev.Hits, id))}
			h.Unchanged = ran && !last.Incomplete && last.SHA256 == e.SHA256 && !slices.Contains(last.Hits, id)
			addHit(h)
		}
	}
	var walkErr error
	if len(o.Files) > 0 {
		for p, e := range old.Files {
			next.Files[p] = e
		}
		for _, p := range o.Files {
			fi, err := os.Lstat(p)
			if err != nil {
				delete(next.Files, p) // gone since it was queued
				continue
			}
			if err := visit(p, fs.FileInfoToDirEntry(fi), nil); err != nil {
				if errors.Is(err, errBudget) {
					rep.Partial = true
				} else {
					walkErr = err
				}
				break
			}
		}
		flush()
		rep.Paths = o.Files
		o.Roots = nil
	}
	for _, root := range o.Roots {
		// A trailing slash makes the walk start through a root that is a
		// symlink (/var/www -> /srv/www); below it, no symlink is followed.
		// Paths stay under the root as configured.
		start := root
		if !strings.HasSuffix(start, "/") {
			start += "/"
		}
		err := filepath.WalkDir(start, visit)
		flush()
		if err != nil {
			if errors.Is(err, errBudget) {
				rep.Partial = true
				// What the budget did not reach keeps its cache entry and
				// its last hits, so its findings don't resolve and come back.
				for p, e := range old.Files {
					if _, done := next.Files[p]; !done && UnderRoot(p, o.Roots) {
						next.Files[p] = e
						addHits(e.Hits, p, e, false)
					}
				}
				break
			}
			walkErr = err
			break
		}
	}
	if walkErr == nil && !rep.Partial && len(o.CleanRoots) > 0 && len(o.Files) == 0 {
		// The clean copies, with what the budget left. Their files are
		// counted apart from the roots'.
		c := &CleanRun{Roots: o.CleanRoots, Hits: []Hit{}}
		hits, dropped = &c.Hits, &c.DroppedHits
		files, scanned, cached, skipped, errs := rep.Files, rep.Scanned, rep.Cached, rep.Skipped, rep.Errors
		for _, root := range o.CleanRoots {
			start := root
			if !strings.HasSuffix(start, "/") {
				start += "/"
			}
			err := filepath.WalkDir(start, visit)
			flush()
			if err != nil {
				if errors.Is(err, errBudget) {
					rep.Partial = true
					// The clean files the budget did not reach keep their
					// cache entries.
					for p, e := range old.Files {
						if _, done := next.Files[p]; !done && UnderRoot(p, o.CleanRoots) {
							next.Files[p] = e
						}
					}
				} else {
					walkErr = err
				}
				break
			}
		}
		c.Files, c.Scanned, c.Errors = rep.Files-files, rep.Scanned-scanned, rep.Errors-errs
		rep.Files, rep.Scanned, rep.Cached, rep.Skipped, rep.Errors = files, scanned, cached, skipped, errs
		rep.Clean = c
	}
	sortHits(rep.Hits)
	if rep.Clean != nil {
		sortHits(rep.Clean.Hits)
	}
	rep.Finished = clk.Now()
	if walkErr != nil {
		return rep, walkErr
	}
	if err := next.save(o.CachePath); err != nil {
		return rep, fmt.Errorf("scan cache %s: %w", o.CachePath, err)
	}
	return rep, nil
}

// pendingFile is a file read and matched by yargo, waiting for yr.
type pendingFile struct {
	path string
	e    cacheEntry
	ids  []string
	prev cacheEntry
	had  bool
}

// sameFile reports whether path is still the regular file e describes.
func sameFile(path string, e cacheEntry) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != e.Size || !fi.ModTime().Equal(e.MTime) {
		return false
	}
	ct, ino := changeID(fi)
	return ct == e.CTime && ino == e.Inode
}

func sortHits(hs []Hit) {
	sort.SliceStable(hs, func(i, j int) bool {
		if hs[i].Path != hs[j].Path {
			return hs[i].Path < hs[j].Path
		}
		return hs[i].Rule < hs[j].Rule
	})
}

// readCapped reads at most max bytes of a regular file: one that grew past
// the cap since it was listed is cut, not read whole. A path swapped for a
// symlink or a FIFO after the walk listed it is refused, not followed or
// waited on.
func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is no longer a regular file", path)
	}
	return io.ReadAll(io.LimitReader(f, max))
}

// UnderRoot reports whether path is one of roots or inside one.
func UnderRoot(path string, roots []string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	for _, r := range roots {
		r = filepath.Clean(r)
		if path == r || strings.HasPrefix(path, strings.TrimSuffix(r, "/")+"/") {
			return true
		}
	}
	return false
}

// Lock takes the cache's lock, which the nightly scan and the queue runs
// share. With wait false it fails at once (ok false) when the lock is
// held. Without a cache path there is nothing to lock.
func Lock(cachePath string, wait bool) (unlock func(), ok bool, err error) {
	if cachePath == "" {
		return func() {}, true, nil
	}
	f, err := os.OpenFile(cachePath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, err
	}
	how := syscall.LOCK_EX
	if !wait {
		how |= syscall.LOCK_NB
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, true, nil
}
