// Package filetraffic is detector.filetraffic (I8a): it ties files that a
// YARA rule flagged (file.yara events from warden scan) to the web requests
// around them, which a scanner on its own cannot do.
//
//   - file-request-flagged: a request for a flagged file: a request path
//     that the file's path ends with (at least its folder and name), or the
//     file's name alone when the file sits directly in one of webroots.
//   - upload-then-flagged: a POST to an upload endpoint, then a file flagged
//     in an upload dir whose modification time is within the window after
//     it. The scan may run hours later; the file's mtime dates the upload.
//
// Both are critical, keyed on the requester, and propose block_ip; policy
// decides. The rules start in monitor (mode), like every new rule. The
// flagged files and the recent upload POSTs are kept in the state table, so
// a restart between an upload and the nightly scan loses nothing.
package filetraffic

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Rule ids.
const (
	RuleRequestFlagged = "file-request-flagged"
	RuleUploadFlagged  = "upload-then-flagged"
)

func init() {
	module.Register("detector.filetraffic", func() module.Module { return &Detector{} })
	module.DeclareSends("detector.filetraffic", module.SendsNothing, "")
}

// Bounds that need not be configurable.
const (
	maxFiles   = 10000          // flagged files remembered
	maxPosts   = 10000          // upload POSTs remembered
	postKeep   = 48 * time.Hour // how long an upload POST waits for a scan
	fileKeep   = 30 * 24 * time.Hour
	cooldown   = 10 * time.Minute // per source and file, between request signals
	saveEvery  = time.Minute
	logSlack   = time.Minute // a POST's log line may come after the file it wrote
	maxIDs     = 20
	stateLabel = `warden_detector_state_errors_total{rule="filetraffic"}`
)

type config struct {
	Mode   string        `yaml:"mode"`   // monitor (default) | enforce
	TTL    time.Duration `yaml:"ttl"`    // of the proposed ban
	Window time.Duration `yaml:"window"` // POST → file mtime
	// UploadPaths are lower-case substrings of request paths that accept
	// uploads; UploadDirs of file paths that hold them.
	UploadPaths []string `yaml:"upload_paths"`
	UploadDirs  []string `yaml:"upload_dirs"`
	// Webroots are the directories sites are served from: a file directly
	// in one matches a request for its name alone.
	Webroots []string `yaml:"webroots"`
}

func defaults() config {
	return config{Mode: "monitor", TTL: 24 * time.Hour, Window: 10 * time.Minute,
		UploadPaths: []string{"upload"}, UploadDirs: []string{"/upload", "/tmp/", "/var/tmp/", "/dev/shm/"},
		Webroots: []string{"/var/www/html", "/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html"}}
}

func (c *config) validate() error {
	switch {
	case c.Mode != "monitor" && c.Mode != "enforce":
		return fmt.Errorf("detector.filetraffic: mode is monitor or enforce, not %q", c.Mode)
	case c.TTL < time.Minute || c.TTL > 30*24*time.Hour:
		return errors.New("detector.filetraffic: ttl is between 1m and 720h")
	case c.Window < time.Minute || c.Window > 24*time.Hour:
		return errors.New("detector.filetraffic: window is between 1m and 24h")
	case len(c.UploadPaths) == 0 || slices.Contains(c.UploadPaths, "") || len(c.UploadDirs) == 0 || slices.Contains(c.UploadDirs, ""):
		return errors.New("detector.filetraffic: upload_paths and upload_dirs need at least one non-empty entry each")
	}
	for i := range c.UploadPaths {
		c.UploadPaths[i] = strings.ToLower(c.UploadPaths[i])
	}
	for i, w := range c.Webroots {
		if !strings.HasPrefix(w, "/") {
			return fmt.Errorf("detector.filetraffic: webroots[%d] %q is not an absolute path", i, w)
		}
		c.Webroots[i] = strings.TrimSuffix(strings.ToLower(w), "/")
	}
	return nil
}

// file is one flagged file.
type file struct {
	Path  string    `json:"path"`
	Rules []string  `json:"rules"`
	At    time.Time `json:"at"`
	Event string    `json:"event"`
	// SHA256 is the content hash of the last scan that flagged the file.
	SHA256 string `json:"sha256,omitempty"`
	lower  string // the path in lower case, as request paths are
	top    string // "/<name>", when the file sits directly in a webroot
	inDir  string // "/<folder>/<name>"
}

// post is one request to an upload endpoint.
type post struct {
	At    time.Time `json:"at"`
	SrcIP string    `json:"src_ip"`
	Path  string    `json:"path"`
	Event string    `json:"event"`
}

type state struct {
	Files []*file `json:"files"`
	Posts []post  `json:"posts"`
}

// Detector implements module.Detector.
type Detector struct {
	mu    sync.Mutex
	cfg   config
	deps  module.Deps
	clock clock.Clock
	log   *slog.Logger
	name  string // state key

	files map[string]*file   // path → file
	index map[string][]*file // web path ("/<name>" or "/<folder>/<name>") → files
	posts []post             // oldest first
	fired map[string]time.Time
	dirty bool
	saved time.Time
}

func (d *Detector) Provision(ctx context.Context, deps module.Deps, c module.Config) error {
	cfg := defaults()
	if c != nil {
		if err := c.Decode(&cfg); err != nil {
			return err
		}
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	d.cfg, d.deps, d.clock, d.log = cfg, deps, deps.Clock, deps.Log
	if d.clock == nil {
		d.clock = clock.Real{}
	}
	if d.log == nil {
		d.log = slog.Default()
	}
	d.name = "detector.filetraffic"
	if deps.Name != "" {
		d.name += ":" + deps.Name
	}
	d.files, d.index, d.fired = map[string]*file{}, map[string][]*file{}, map[string]time.Time{}
	d.load(ctx)
	return nil
}

func (d *Detector) webPaths(f *file) {
	f.lower = strings.ToLower(f.Path)
	dir, base := path.Split(f.lower)
	f.top = ""
	if slices.Contains(d.cfg.Webroots, strings.TrimSuffix(dir, "/")) {
		f.top = "/" + base
	}
	f.inDir = "/" + path.Base(strings.TrimSuffix(dir, "/")) + "/" + base
}

// add indexes a file by the web paths it can be requested as.
func (d *Detector) add(f *file) {
	d.webPaths(f)
	d.files[f.Path] = f
	for _, k := range []string{f.top, f.inDir} {
		if k != "" {
			d.index[k] = append(d.index[k], f)
		}
	}
}

func (d *Detector) remove(f *file) {
	delete(d.files, f.Path)
	for _, k := range []string{f.top, f.inDir} {
		d.index[k] = slices.DeleteFunc(d.index[k], func(x *file) bool { return x == f })
		if len(d.index[k]) == 0 {
			delete(d.index, k)
		}
	}
}

// matches returns the flagged files a request path names: the file's path
// ends with it (two parts or more), or it is the name of a file directly
// in a webroot.
func (d *Detector) matches(p string) []*file {
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return nil
	}
	if i == 0 {
		return slices.DeleteFunc(slices.Clone(d.index[p]), func(f *file) bool { return f.top != p })
	}
	j := strings.LastIndexByte(p[:i], '/')
	if j < 0 {
		return nil
	}
	var out []*file
	for _, f := range d.index[p[j:]] {
		if strings.HasSuffix(f.lower, p) {
			out = append(out, f)
		}
	}
	return out
}

// Observe implements module.Detector.
func (d *Detector) Observe(e *model.Event) []model.Signal {
	switch e.Kind {
	case model.KindFileYara:
		return d.flagged(e)
	case model.KindHTTPRequest:
		return d.request(e)
	}
	return nil
}

func (d *Detector) flagged(e *model.Event) []model.Signal {
	p := e.Fields[model.FieldFile]
	rule := e.Fields[model.FieldRule]
	if !strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.clock.Now()
	f := d.files[p]
	if f == nil {
		if len(d.files) >= maxFiles {
			d.evictOldest()
		}
		f = &file{Path: p}
		d.add(f)
	}
	f.At, f.Event, f.SHA256 = e.Time, e.ID, e.Fields[model.FieldSHA256]
	if rule != "" && !slices.Contains(f.Rules, rule) && len(f.Rules) < 10 {
		f.Rules = append(f.Rules, rule)
	}
	d.dirty = true

	var sigs []model.Signal
	mtime, err := time.Parse(time.RFC3339Nano, e.Fields[model.FieldMTime])
	if err == nil && d.inUploadDir(p) {
		// Each source that POSTed to an upload endpoint in the window before
		// the file was written.
		bySrc := map[string][]string{}
		near := map[string]time.Duration{} // each source's POST nearest the write
		var order []string
		for _, ps := range d.posts {
			// The access log is written when the request ends, after the
			// upload wrote the file: allow a minute for that.
			if ps.At.After(mtime.Add(logSlack)) || mtime.Sub(ps.At) > d.cfg.Window {
				continue
			}
			if bySrc[ps.SrcIP] == nil {
				order = append(order, ps.SrcIP)
			}
			if d := mtime.Sub(ps.At).Abs(); near[ps.SrcIP] == 0 || d < near[ps.SrcIP] {
				near[ps.SrcIP] = max(d, 1) // 0 means unset
			}
			if len(bySrc[ps.SrcIP]) < maxIDs {
				bySrc[ps.SrcIP] = append(bySrc[ps.SrcIP], ps.Event)
			}
		}
		// The source whose POST came nearest the write goes first: with
		// equal ties the correlator keeps the file with the first one.
		slices.SortStableFunc(order, func(a, b string) int { return cmp.Compare(near[a], near[b]) })
		for _, src := range order {
			ids := append(slices.Clone(bySrc[src]), e.ID)
			sigs = append(sigs, d.signal(RuleUploadFlagged, src, f, mtime, e.Time, ids,
				fmt.Sprintf("%s POSTed to an upload endpoint, then %s (written %s) matched YARA rule %s", src, p, mtime.UTC().Format(time.RFC3339), rule)))
		}
	}
	d.maybeSave(now)
	return sigs
}

func (d *Detector) inUploadDir(p string) bool {
	return slices.ContainsFunc(d.cfg.UploadDirs, func(dir string) bool { return strings.Contains(p, dir) })
}

func (d *Detector) request(e *model.Event) []model.Signal {
	if !e.SrcIP.IsValid() {
		return nil
	}
	p := strings.ToLower(e.Fields[model.FieldPath])
	src := e.SrcIP.String()
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.clock.Now()
	var sigs []model.Signal

	if strings.EqualFold(e.Fields[model.FieldMethod], "POST") && slices.ContainsFunc(d.cfg.UploadPaths, func(u string) bool { return strings.Contains(p, u) }) &&
		statusOK(e.Fields[model.FieldStatus]) {
		d.prunePosts(e.Time)
		if len(d.posts) >= maxPosts {
			d.posts = d.posts[1:]
			d.deps.Add(`warden_detector_shed_total{rule="filetraffic"}`, 1)
		}
		d.posts = append(d.posts, post{At: e.Time, SrcIP: src, Path: oneLine(p, 300), Event: e.ID})
		d.dirty = true
	}

	for _, f := range d.matches(p) {
		key := src + "|" + f.Path
		if last, ok := d.fired[key]; ok && e.Time.Sub(last) < cooldown {
			continue
		}
		if len(d.fired) > 2*maxFiles {
			clear(d.fired)
		}
		d.fired[key] = e.Time
		sigs = append(sigs, d.signal(RuleRequestFlagged, src, f, time.Time{}, e.Time, []string{e.ID, f.Event},
			fmt.Sprintf("%s requested %s, which YARA rule %s flagged", src, f.Path, strings.Join(f.Rules, ", "))))
	}
	d.maybeSave(now)
	return sigs
}

// statusOK: the upload was accepted (2xx or a redirect after it).
func statusOK(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 200 && n < 400
}

// signal is keyed on the requester. It holds the flagged file (the
// scanner's path) and, unless it sits directly in a webroot where other
// scripts run, its folder as entities, so a shell started there joins the
// requester's incident (internal/correlate). tie dates the upload that wrote
// the file (its mtime; zero for a request): the newest upload tie holds the
// file and its folder, so a second attacker uploading to the same path
// takes the link from the first.
func (d *Detector) signal(rule, src string, f *file, tie, at time.Time, ids []string, summary string) model.Signal {
	ents := []model.Entity{{Kind: model.EntityFile, Value: f.Path, At: tie, Hash: f.SHA256}}
	if dir := path.Dir(f.Path); f.top == "" && dir != "/" {
		ents = append(ents, model.Entity{Kind: model.EntityDir, Value: dir, At: tie, Hash: f.SHA256})
	}
	labels := &model.Labels{Confidence: 3, Spoofable: 0, Attack: []string{"T1505.003"}, AttackVersion: "v19"}
	return model.Signal{ID: model.NewID(at), Time: at, RuleID: rule, Severity: model.SevCritical, Key: "src_ip:" + src,
		Summary: oneLine(summary, 500), EventIDs: ids, Labels: labels, Entities: ents,
		Proposes: []model.Proposal{{Kind: model.ActBlockIP, Target: src, TTL: d.cfg.TTL, Reason: oneLine(summary, 300), By: "rule:" + rule, Labels: labels}}}
}

func (d *Detector) prunePosts(now time.Time) {
	i := 0
	for i < len(d.posts) && now.Sub(d.posts[i].At) > postKeep {
		i++
	}
	if i > 0 {
		d.posts = append(d.posts[:0], d.posts[i:]...)
	}
}

func (d *Detector) evictOldest() {
	var oldest *file
	for _, f := range d.files {
		if oldest == nil || f.At.Before(oldest.At) {
			oldest = f
		}
	}
	if oldest != nil {
		d.remove(oldest)
		d.deps.Add(`warden_detector_shed_total{rule="filetraffic"}`, 1)
	}
}

// Run saves the state when the daemon stops (module.Runner).
func (d *Detector) Run(ctx context.Context) error {
	<-ctx.Done()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.saved = time.Time{}
	d.maybeSave(d.clock.Now())
	return nil
}

// maybeSave writes the state at most once a minute (caller holds d.mu).
func (d *Detector) maybeSave(now time.Time) {
	if !d.dirty || now.Sub(d.saved) < saveEvery || d.deps.State == nil {
		return
	}
	d.saved, d.dirty = now, false
	st := state{Posts: d.posts}
	for _, f := range d.files {
		if now.Sub(f.At) <= fileKeep {
			st.Files = append(st.Files, f)
		}
	}
	b, err := json.Marshal(st)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = d.deps.State.SetState(ctx, d.name, string(b))
		cancel()
	}
	if err != nil {
		d.deps.Add(stateLabel, 1)
		d.log.Warn("filetraffic: saving state failed; a restart forgets the flagged files", "err", err)
	}
}

func (d *Detector) load(ctx context.Context) {
	if d.deps.State == nil {
		return
	}
	v, ok, err := d.deps.State.GetState(ctx, d.name)
	if err != nil || !ok {
		if err != nil {
			d.deps.Add(stateLabel, 1)
		}
		return
	}
	var st state
	if err := json.Unmarshal([]byte(v), &st); err != nil {
		d.deps.Add(stateLabel, 1)
		d.log.Warn("filetraffic: saved state unreadable; starting empty", "err", err)
		return
	}
	for _, f := range st.Files {
		if f == nil || !strings.HasPrefix(f.Path, "/") || len(d.files) >= maxFiles {
			continue
		}
		d.add(f)
	}
	if len(st.Posts) > maxPosts {
		st.Posts = st.Posts[len(st.Posts)-maxPosts:]
	}
	d.posts = st.Posts
}

// Rules implements module.RuleLister.
func (d *Detector) Rules() []module.RuleInfo {
	out := []module.RuleInfo{
		{ID: RuleRequestFlagged, Severity: model.SevCritical, Proposes: model.ActBlockIP,
			Description: "A request for a file a YARA rule flagged (warden scan)", Summary: "a request whose path ends in the flagged file's folder and name, or is its name at the top of the site"},
		{ID: RuleUploadFlagged, Severity: model.SevCritical, Proposes: model.ActBlockIP,
			Description: "A POST to an upload endpoint, then a file flagged in an upload dir", Summary: "the file's mtime within " + d.cfg.Window.String() + " after the POST"},
	}
	for i := range out {
		out[i].Detector, out[i].Mode = "detector.filetraffic", d.cfg.Mode
	}
	return out
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		s = s[:n]
	}
	return s
}

var (
	_ module.Detector   = (*Detector)(nil)
	_ module.RuleLister = (*Detector)(nil)
	_ module.Runner     = (*Detector)(nil)
)
