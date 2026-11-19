package core

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/metrics"
	"github.com/pax-k/warden/internal/scan"
	"github.com/pax-k/warden/internal/simulate"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// YARA scan results (I7a) come from warden-scan.service, a one-shot job
// with its own user and no network (ADR 0006), over the ctl socket. The job
// only names a rule id and a file; the daemon checks both, looks the rule up
// in the packs it loaded, and makes the findings (kept for the audit run)
// and a file.yara event per new hit. A rule in a monitor pack gives info
// findings. The job can lie, but only about files under scan.roots and
// rules the daemon has.
const (
	scanStateKey   = "scan:last"
	scanEventTag   = "warden.scan"
	scanMaxAge     = 50 * time.Hour // the timer runs daily; two missed runs warn
	scanFirstGrace = 26 * time.Hour // after start, before a missing first run warns
)

type scanSubmission struct {
	Time time.Time `json:"time"` // of the last full run (health judges the nightly timer by it)
	// Updated is the last submission of any kind (the audit takes findings
	// fresher than scanMaxAge by it).
	Updated  time.Time       `json:"updated,omitempty"`
	Report   scan.Report     `json:"report"` // without its hits
	Findings []model.Finding `json:"findings"`
	Rejected int             `json:"rejected,omitempty"` // hits the daemon refused
}

type scanState struct {
	last  atomic.Pointer[scanSubmission]
	since time.Time
	queue scanQueue

	btMu      sync.Mutex
	backtests map[string]BacktestSummary // per YARA pack id (I7b)
}

// scanQueue holds the paths source.fswatch saw written under scan.roots,
// for warden-scan-queue.service to take (I8b). The daemon only keeps the
// names; it never opens the files.
type scanQueue struct {
	mu     sync.Mutex
	paths  []string
	queued map[string]bool
	oldest time.Time
}

// At most this many packs a report may say it did not run (I7c).
const maxNotRun = 100

const (
	maxScanQueue  = 1000
	maxScanTake   = 100
	scanQueueWait = 10 * time.Minute // queued paths older than this warn: nothing drains the queue
)

func (q *scanQueue) add(p string, roots []string, now time.Time, m *metrics.Registry) {
	if !scan.UnderRoot(p, roots) {
		m.Inc("warden_scan_queue_outside_total")
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case q.queued[p]:
		return
	case len(q.paths) >= maxScanQueue:
		m.Inc("warden_scan_queue_dropped_total") // never block the pipeline: drop and count
		return
	}
	if q.queued == nil {
		q.queued = map[string]bool{}
	}
	if len(q.paths) == 0 {
		q.oldest = now
	}
	q.paths = append(q.paths, p)
	q.queued[p] = true
	m.Inc("warden_scan_queued_total")
}

func (q *scanQueue) take(n int, now time.Time) []string {
	q.mu.Lock()
	defer q.mu.Unlock()
	n = min(n, len(q.paths))
	out := slices.Clone(q.paths[:n])
	q.paths = append(q.paths[:0], q.paths[n:]...)
	for _, p := range out {
		delete(q.queued, p)
	}
	q.oldest = time.Time{}
	if len(q.paths) > 0 {
		q.oldest = now
	}
	return out
}

func (q *scanQueue) waiting() (int, time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.paths), q.oldest
}

// TakeScanQueue hands warden-scan-queue.service up to 100 queued paths
// (`warden scan --submit --queue`).
func (e *Engine) TakeScanQueue() ([]string, error) {
	if e.scan == nil {
		return nil, fmt.Errorf("%w: scan.roots is empty in the daemon's config", ErrInvalid)
	}
	return e.scan.queue.take(maxScanTake, e.clock.Now()), nil
}

// ScanResult is what the daemon did with one report.
type ScanResult struct {
	Findings int `json:"findings"`
	Events   int `json:"events"`
	Rejected int `json:"rejected"`
}

func (e *Engine) setupScan(ctx context.Context) {
	e.scan = &scanState{since: e.clock.Now()}
	if v, ok, err := e.store.GetState(ctx, scanStateKey); err == nil && ok {
		var s scanSubmission
		if json.Unmarshal([]byte(v), &s) == nil {
			e.scan.last.Store(&s)
		}
	}
	e.scan.backtests = map[string]BacktestSummary{}
	if v, ok, err := e.store.GetState(ctx, scanBacktestKey); err == nil && ok {
		_ = json.Unmarshal([]byte(v), &e.scan.backtests)
	}
	yr := e.cfg.Scan.YR.Path != ""
	e.RegisterHealth("scan", func() HealthItem { return e.scan.health(e.clock.Now(), yr) })
}

func (s *scanState) health(now time.Time, yr bool) HealthItem {
	if n, oldest := s.queue.waiting(); n > 0 && now.Sub(oldest) > scanQueueWait {
		at := oldest
		return HealthItem{Status: HealthWarn, Since: &at, Reason: fmt.Sprintf("%d written files wait to be scanned since %s: is warden-scan-queue.timer enabled? (systemctl enable --now warden-scan-queue.timer)", n, at.Format(time.RFC3339))}
	}
	last := s.last.Load()
	if last != nil && last.Time.IsZero() {
		last = nil // only single-path scans so far
	}
	switch {
	case last == nil && now.Sub(s.since) < scanFirstGrace:
		return HealthItem{Status: HealthOK, Reason: "waiting for the first run of warden-scan.service"}
	case last == nil:
		return HealthItem{Status: HealthWarn, Reason: "no scan results yet: is warden-scan.timer enabled? (systemctl enable --now warden-scan.timer)"}
	case now.Sub(last.Time) > scanMaxAge:
		at := last.Time
		return HealthItem{Status: HealthWarn, Since: &at, Reason: "the last scan is from " + at.Format(time.RFC3339) + ": warden-scan.timer has stopped or its runs fail (journalctl -u warden-scan)"}
	}
	r := last.Report
	msg := fmt.Sprintf("%d files (%d read, %d unchanged), %d findings, at %s", r.Files, r.Scanned, r.Cached, len(last.Findings), last.Time.Format(time.RFC3339))
	if len(r.NotRun) > 0 {
		ids := slices.Sorted(maps.Keys(r.NotRun))
		if yr {
			return HealthItem{Status: HealthWarn, Reason: fmt.Sprintf("%d YARA packs did not run with yr (%s: %s); check scan.yr and journalctl -u warden-scan. %s",
				len(ids), ids[0], r.NotRun[ids[0]], msg)}
		}
		msg += fmt.Sprintf("; %d packs need the yr engine (scan.yr): %s", len(ids), strings.Join(ids, ", "))
	}
	switch {
	case r.Partial:
		return HealthItem{Status: HealthWarn, Reason: "the last scan ran out of scan.budget before it finished; the next run continues from the cache. " + msg}
	case r.DroppedHits > 0 || last.Rejected > 0:
		return HealthItem{Status: HealthWarn, Reason: fmt.Sprintf("the last scan had %d hits over the limit and %d the daemon refused (see warden_scan_hits_dropped_total). %s", r.DroppedHits, last.Rejected, msg)}
	case r.Errors > 0:
		return HealthItem{Status: HealthOK, Reason: fmt.Sprintf("%s; %d files or dirs could not be read", msg, r.Errors)}
	}
	return HealthItem{Status: HealthOK, Reason: msg}
}

// SubmitScan takes one warden-scan.service report: it checks every hit,
// keeps the findings for the audit run and queues a file.yara event per
// new hit.
func (e *Engine) SubmitScan(ctx context.Context, rep scan.Report) (ScanResult, error) {
	var res ScanResult
	if e.scan == nil {
		e.Metrics.Inc("warden_scan_submit_errors_total")
		return res, fmt.Errorf("%w: scan.roots is empty in the daemon's config", ErrInvalid)
	}
	if len(rep.Hits) > scan.MaxHits || len(rep.Roots) > 100 || len(rep.Paths) > scan.MaxHits || len(rep.NotRun) > maxNotRun ||
		slices.ContainsFunc(rep.Paths, func(p string) bool { return !scan.UnderRoot(p, e.cfg.Scan.Roots) }) {
		e.Metrics.Inc("warden_scan_submit_errors_total")
		return res, fmt.Errorf("%w: at most %d hits and paths, all under scan.roots", ErrInvalid, scan.MaxHits)
	}
	now := e.clock.Now()
	roots := e.cfg.Scan.Roots
	// The job's reasons are its own text, and health reasons reach the
	// agent's model as warden's: keep only the ids of yr packs the daemon
	// loaded, with a reason of its own. The job prints its reason in
	// journalctl -u warden-scan.
	notRun := map[string]string{}
	for id := range rep.NotRun {
		if !scan.IsYRPack(id) {
			continue
		}
		if e.cfg.Scan.YR.Path == "" {
			notRun[id] = "scan.yr is not set"
			continue
		}
		notRun[id] = "yr was refused or failed (journalctl -u warden-scan)"
		e.Metrics.Inc("warden_scan_packs_not_run_total")
	}
	rep.NotRun = notRun
	if len(notRun) == 0 {
		rep.NotRun = nil
	}
	var fs []model.Finding
	var evs []model.Event
	for _, h := range rep.Hits {
		r, ok := scan.Lookup(h.Rule)
		if !ok || !validHit(h, roots) {
			res.Rejected++
			continue
		}
		sev := r.Severity
		if mode, _ := e.RuleMode(r.ID); mode == "monitor" {
			sev = model.SevInfo
		}
		fs = append(fs, scanFinding(r, h, sev))
		if h.New {
			raw, _ := json.Marshal(h)
			evs = append(evs, model.Event{ID: model.NewID(now), Time: now, Source: "job:scan", Kind: model.KindFileYara, Raw: string(raw),
				Fields: map[string]string{model.FieldFile: h.Path, model.FieldRule: r.ID, model.FieldPack: r.Pack, model.FieldSHA256: h.SHA256,
					model.FieldAuthor: r.Author, model.FieldLicense: r.License, model.FieldSeverity: sev.String(),
					model.FieldMTime: h.MTime.UTC().Format(time.RFC3339Nano)}})
		}
	}
	e.Metrics.Add("warden_scan_hits_dropped_total", uint64(res.Rejected+max(rep.DroppedHits, 0)))
	if len(rep.Paths) == 0 {
		e.backtestYara(ctx, rep, now)
	}
	drafts := rep.Drafts
	rep.Hits, rep.Drafts = nil, nil
	if rep.Clean != nil {
		rep.Clean.Hits = nil
	}
	s := scanSubmission{Time: now, Report: rep, Findings: fs, Rejected: res.Rejected}
	if len(rep.Paths) > 0 {
		// Single paths from the queue: their findings replace those for
		// the same files in the last full run, which keeps its time and
		// counts (health judges the nightly timer by them).
		s = mergeSingle(e.scan.last.Load(), rep.Paths, fs)
	}
	s.Updated = now
	b, err := json.Marshal(s)
	if err == nil {
		err = e.store.SetState(ctx, scanStateKey, string(b))
	}
	if err != nil {
		e.Metrics.Inc("warden_scan_submit_errors_total")
		return res, err
	}
	e.scan.last.Store(&s)
	if len(rep.Paths) == 0 && len(drafts) > 0 {
		rep.Drafts = drafts
		e.saveDraftScans(ctx, rep) // a full run: the drafts saw every file
	}
	res.Findings = len(fs)
	for _, ev := range evs {
		line, _ := json.Marshal(ev)
		if !e.inject.send(model.RawRecord{Tag: scanEventTag, Line: string(line)}) {
			e.Metrics.Inc("warden_scan_events_dropped_total") // never block: drop and count
			continue
		}
		res.Events++
	}
	e.Metrics.Inc("warden_scan_submissions_total")
	e.Metrics.Add("warden_scan_hits_total", uint64(len(fs)))
	return res, nil
}

// validHit checks what the job claims about a file: an absolute, clean
// path under a configured root, printable, and a sha256.
func validHit(h scan.Hit, roots []string) bool {
	if len(h.Path) > scan.MaxPath || !scan.UnderRoot(h.Path, roots) || strings.ContainsFunc(h.Path, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return false
	}
	_, err := hex.DecodeString(h.SHA256)
	return err == nil && len(h.SHA256) == 64 && h.Size >= 0
}

func scanFinding(r scan.Rule, h scan.Hit, sev model.Severity) model.Finding {
	detail := fmt.Sprintf("Rule %s (pack %s), by %s, licence %s. File sha256 %s, %d bytes, modified %s.",
		r.ID, r.Pack, r.Author, r.License, h.SHA256, h.Size, h.MTime.UTC().Format(time.RFC3339))
	if r.Description != "" {
		detail = strings.TrimRight(r.Description, ". ") + ". " + detail
	}
	if sev == model.SevInfo && r.Severity != model.SevInfo {
		detail += fmt.Sprintf(" The pack is in monitor: this is %s once it is promoted.", r.Severity)
	}
	return model.Finding{CheckID: "yara:" + r.ID + ":" + h.Path, Severity: sev,
		Title:       fmt.Sprintf("%s matches YARA rule %s", h.Path, r.Name),
		Detail:      detail,
		Remediation: "Inspect the file; warden never quarantines or deletes it. If it is malicious, remove it, look for how it got there (requests around its modification time), and rotate what the site's credentials reach."}
}

// submittedScanFindings are the last report's findings, for the audit run,
// while it is recent.
func (e *Engine) submittedScanFindings(now time.Time) []model.Finding {
	if e.scan == nil {
		return nil
	}
	last := e.scan.last.Load()
	if last == nil {
		return nil
	}
	fresh := last.Updated
	if fresh.IsZero() {
		fresh = last.Time // stored before Updated existed
	}
	if now.Sub(fresh) > scanMaxAge {
		return nil
	}
	out := make([]model.Finding, len(last.Findings))
	for i, f := range last.Findings {
		f.Auditor = "scan"
		out[i] = f
	}
	return out
}

// scanEvent decodes a queued file.yara event (made by SubmitScan).
func scanEvent(r model.RawRecord) (model.Event, bool) {
	var ev model.Event
	if json.Unmarshal([]byte(r.Line), &ev) != nil || ev.Kind != model.KindFileYara {
		return model.Event{}, false
	}
	return ev, true
}

// mergeSingle puts a single-path run's findings into the last full run's.
func mergeSingle(last *scanSubmission, files []string, fs []model.Finding) scanSubmission {
	var s scanSubmission
	if last != nil {
		s = *last
	}
	done := map[string]bool{}
	for _, f := range files {
		done[f] = true
	}
	out := make([]model.Finding, 0, len(s.Findings)+len(fs))
	for _, f := range s.Findings {
		if !done[findingPath(f.CheckID)] {
			out = append(out, f)
		}
	}
	s.Findings = append(out, fs...)
	if len(s.Findings) > scan.MaxHits {
		s.Findings = s.Findings[len(s.Findings)-scan.MaxHits:]
	}
	return s
}

// findingPath is the file of a yara:<rule>:<path> check id.
func findingPath(checkID string) string {
	rest, ok := strings.CutPrefix(checkID, "yara:")
	if !ok {
		return ""
	}
	_, p, _ := strings.Cut(rest, ":")
	return p
}

// PendingScanDrafts are the pending YARA drafts, for warden-scan.service to
// run over scan.roots next to the packs (their clean scan, I8c).
func (e *Engine) PendingScanDrafts(ctx context.Context) ([]scan.Draft, error) {
	if e.scan == nil {
		return nil, fmt.Errorf("%w: scan.roots is empty in the daemon's config", ErrInvalid)
	}
	ds, err := e.store.ListDrafts(ctx, store.DraftPending, 50)
	if err != nil {
		return nil, err
	}
	out := []scan.Draft{}
	for _, d := range ds {
		var doc struct {
			Yara *struct {
				Author  string `yaml:"author"`
				License string `yaml:"license"`
				Source  string `yaml:"source"`
			} `yaml:"yara"`
		}
		if yaml.Unmarshal([]byte(d.YAML), &doc) != nil || doc.Yara == nil || doc.Yara.Source == "" {
			continue
		}
		out = append(out, scan.Draft{ID: d.ID, RuleID: d.RuleID, Author: doc.Yara.Author, License: doc.Yara.License, Source: doc.Yara.Source})
	}
	return out, nil
}

// saveDraftScans stores a full run's draft clean scans on their drafts:
// only pending YARA drafts, whatever ids the job sends (a job can lie, but
// not about a log rule's replay).
func (e *Engine) saveDraftScans(ctx context.Context, rep scan.Report) {
	pending, err := e.PendingScanDrafts(ctx)
	if err != nil {
		e.Metrics.Inc("warden_scan_submit_errors_total")
		return
	}
	yara := map[string]bool{}
	for _, d := range pending {
		yara[d.ID] = true
	}
	for id, dr := range rep.Drafts {
		if dr == nil || !yara[id] {
			continue
		}
		res := simulate.Result{Since: rep.Started, Until: rep.Finished, Events: rep.Scanned + rep.Cached, Fires: max(dr.Matched, 0),
			Keys: max(dr.Matched, 0), TopKeys: []simulate.KeyCount{}, Outcomes: []simulate.Outcome{}, PolicyMode: e.cfg.Policy.Mode, Scope: "files"}
		for i, p := range dr.Paths {
			if i < 10 && scan.UnderRoot(p, e.cfg.Scan.Roots) {
				res.TopKeys = append(res.TopKeys, simulate.KeyCount{Key: p, Fires: 1})
			}
		}
		b, _ := json.Marshal(res)
		if err := e.store.SetDraftResult(ctx, id, b); err != nil && !errors.Is(err, store.ErrNotFound) {
			e.Metrics.Inc("warden_scan_submit_errors_total")
			e.log.Warn("scan: saving a draft's clean scan", "draft", id, "err", err)
		}
	}
}
