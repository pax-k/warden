package core

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/packs/section"
	"github.com/pax-k/warden/internal/scan"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// installYara loads one yara pack the way packs.Apply does.
func installYara(t *testing.T, packID, src string) {
	t.Helper()
	sec, ok := section.Lookup("yara")
	if !ok {
		t.Fatal("yara section not registered")
	}
	var n yaml.Node
	if err := yaml.Unmarshal([]byte("author: tests\nlicense: MIT\nsource: |\n  "+strings.ReplaceAll(src, "\n", "\n  ")+"\n"), &n); err != nil {
		t.Fatal(err)
	}
	r, err := sec.Decode(n.Content[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := sec.Install([]section.Installed{{PackID: packID, Rules: r}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sec.Install(nil) })
}

func TestScanSubmissions(t *testing.T) {
	ctx := context.Background()
	installYara(t, "shells", `rule php_eval { meta: severity = "critical" strings: $a = "eval(" condition: $a }`)
	e, st, _ := newTestEngine(t, cfgYAML+"scan: {roots: [/var/www, /tmp]}\n")
	var queued []model.RawRecord
	e.inject.emit = func(r model.RawRecord) bool { queued = append(queued, r); return true }
	health := func() HealthItem {
		for _, it := range e.Health().Items {
			if it.Component == "scan" {
				return it
			}
		}
		t.Fatal("no scan health item")
		return HealthItem{}
	}
	if it := health(); it.Status != HealthOK || !strings.Contains(it.Reason, "waiting") {
		t.Fatalf("before a run: %+v", it)
	}

	sum := strings.Repeat("ab", 32)
	hit := scan.Hit{Rule: "shells-php-eval", Path: "/var/www/up/x.php", SHA256: sum, Size: 40, MTime: time.Now(), New: true}
	rep := scan.Report{Files: 10, Scanned: 10, Hits: []scan.Hit{
		hit,
		{Rule: "shells-php-eval", Path: "/var/www/old.php", SHA256: sum, Size: 1}, // cached: a finding, no event
		{Rule: "shells-nope", Path: "/var/www/y.php", SHA256: sum},                // not a loaded rule
		{Rule: "shells-php-eval", Path: "/etc/passwd", SHA256: sum},               // outside the roots
		{Rule: "shells-php-eval", Path: "/var/www/../../etc/shadow", SHA256: sum}, // not clean
		{Rule: "shells-php-eval", Path: "/var/www/z.php", SHA256: "xyz"},          // not a hash
	}}
	res, err := e.SubmitScan(ctx, rep)
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings != 2 || res.Events != 1 || res.Rejected != 4 {
		t.Fatalf("result: %+v", res)
	}
	// Not in a pack mode map: the rule's own severity.
	audit, err := e.RunAudit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(audit.Findings) != 2 || audit.Findings[0].Auditor != "scan" || audit.Findings[0].Severity != model.SevCritical ||
		!strings.Contains(audit.Findings[0].Detail, "by tests, licence MIT") {
		t.Fatalf("audit findings: %+v", audit.Findings)
	}
	if it := health(); it.Status != HealthWarn || !strings.Contains(it.Reason, "4 the daemon refused") {
		t.Fatalf("after rejected hits: %+v", it)
	}

	// The queued event goes through the pipeline as file.yara.
	if len(queued) != 1 {
		t.Fatalf("queued: %d", len(queued))
	}
	e.process(ctx, queued[0])
	st.Flush()
	evs, err := st.QueryEvents(ctx, module.EventQuery{Kind: model.KindFileYara, Limit: 10})
	if err != nil || len(evs) != 1 || evs[0].Fields[model.FieldFile] != hit.Path || evs[0].Fields[model.FieldLicense] != "MIT" || evs[0].Fields[model.FieldSeverity] != "critical" {
		t.Fatalf("events: %+v %v", evs, err)
	}

	// In monitor, findings are info.
	e.SetPacks(nil, map[string]string{"shells-php-eval": "monitor"}, nil)
	if _, err := e.SubmitScan(ctx, scan.Report{Hits: []scan.Hit{hit}}); err != nil {
		t.Fatal(err)
	}
	fs := e.submittedScanFindings(e.clock.Now())
	if len(fs) != 1 || fs[0].Severity != model.SevInfo || !strings.Contains(fs[0].Detail, "critical once it is promoted") {
		t.Fatalf("monitor: %+v", fs)
	}

	if _, err := e.SubmitScan(ctx, scan.Report{Hits: make([]scan.Hit, scan.MaxHits+1)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("too many hits: %v", err)
	}
	e2, _, _ := newTestEngine(t, cfgYAML)
	if _, err := e2.SubmitScan(ctx, rep); !errors.Is(err, ErrInvalid) {
		t.Fatalf("scan off: %v", err)
	}
	for _, it := range e2.Health().Items {
		if it.Component == "scan" {
			t.Fatal("scan health item with scan off")
		}
	}
}

func TestScanHealth(t *testing.T) {
	s := &scanState{since: time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)}
	if it := s.health(s.since.Add(27 * time.Hour)); it.Status != HealthWarn || !strings.Contains(it.Reason, "warden-scan.timer") {
		t.Fatalf("no first run: %+v", it)
	}
	s.last.Store(&scanSubmission{Time: s.since, Report: scan.Report{Files: 3, Partial: true}})
	if it := s.health(s.since.Add(time.Hour)); it.Status != HealthWarn || !strings.Contains(it.Reason, "scan.budget") {
		t.Fatalf("partial: %+v", it)
	}
	if it := s.health(s.since.Add(51 * time.Hour)); it.Status != HealthWarn || it.Since == nil {
		t.Fatalf("stale: %+v", it)
	}
}

// An audit run that adds findings goes to the audit hook (A4's posture
// job); one that adds nothing does not.
func TestAuditHook(t *testing.T) {
	ctx := context.Background()
	installYara(t, "shells", `rule php_eval { strings: $a = "eval(" condition: $a }`)
	e, _, _ := newTestEngine(t, cfgYAML+"scan: {roots: [/var/www]}\n")
	var got [][]model.Finding
	e.SetAuditHook(func(res *AuditResult) { got = append(got, res.Added) })
	hit := scan.Hit{Rule: "shells-php-eval", Path: "/var/www/x.php", SHA256: strings.Repeat("ab", 32), Size: 1}
	if _, err := e.SubmitScan(ctx, scan.Report{Hits: []scan.Hit{hit}}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := e.RunAudit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(got) != 1 || len(got[0]) != 1 || got[0][0].CheckID != "yara:shells-php-eval:/var/www/x.php" {
		t.Fatalf("hook calls: %+v", got)
	}
}
