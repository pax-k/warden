package core

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pax-k/warden/internal/scan"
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
	Time     time.Time       `json:"time"`
	Report   scan.Report     `json:"report"` // without its hits
	Findings []model.Finding `json:"findings"`
	Rejected int             `json:"rejected,omitempty"` // hits the daemon refused
}

type scanState struct {
	last  atomic.Pointer[scanSubmission]
	since time.Time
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
	e.RegisterHealth("scan", func() HealthItem { return e.scan.health(e.clock.Now()) })
}

func (s *scanState) health(now time.Time) HealthItem {
	last := s.last.Load()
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
	if len(rep.Hits) > scan.MaxHits || len(rep.Roots) > 100 {
		e.Metrics.Inc("warden_scan_submit_errors_total")
		return res, fmt.Errorf("%w: at most %d hits", ErrInvalid, scan.MaxHits)
	}
	now := e.clock.Now()
	roots := e.cfg.Scan.Roots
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
	rep.Hits = nil
	s := scanSubmission{Time: now, Report: rep, Findings: fs, Rejected: res.Rejected}
	b, err := json.Marshal(s)
	if err == nil {
		err = e.store.SetState(ctx, scanStateKey, string(b))
	}
	if err != nil {
		e.Metrics.Inc("warden_scan_submit_errors_total")
		return res, err
	}
	e.scan.last.Store(&s)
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
		detail = r.Description + ". " + detail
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
	if last == nil || now.Sub(last.Time) > scanMaxAge {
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
