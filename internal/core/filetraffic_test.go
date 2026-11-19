package core

import (
	"context"
	"strings"
	"testing"
	"time"

	_ "github.com/pax-k/warden/modules/detector/filetraffic"
	_ "github.com/pax-k/warden/modules/parser/nginx"

	"github.com/pax-k/warden/internal/scan"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// The I8a proof: a replayed POST to an upload endpoint, then a file flagged
// in the upload dir within 10 minutes, gives a critical incident keyed on
// the requester, with a block_ip proposal that policy decides (a dry run:
// the rules start in monitor).
func TestUploadThenFlaggedFile(t *testing.T) {
	ctx := context.Background()
	installYara(t, "shells", `rule php_eval_post { strings: $a = "eval($_POST" condition: $a }`)
	e, st, _ := newTestEngine(t, `
host: test
parsers: [{module: parser.nginx}]
detectors: [{module: detector.filetraffic}]
scan: {roots: [/var/www]}
policy: {mode: enforce, default: auto}
enforcer: {actuators: [{module: actuator.dryrun}]}
`)
	var queued []model.RawRecord
	e.inject.emit = func(r model.RawRecord) bool { queued = append(queued, r); return true }
	for _, line := range []string{
		`203.0.113.66 - - [19/Nov/2026:02:10:00 +0000] "POST /wp-admin/async-upload.php HTTP/1.1" 200 312 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [19/Nov/2026:02:10:05 +0000] "GET / HTTP/1.1" 200 612 "-" "Mozilla/5.0"`,
	} {
		e.process(ctx, model.RawRecord{Tag: "nginx", Line: line})
	}
	// The nightly scan, an hour later, finds the file written at 02:12.
	hit := scan.Hit{Rule: "shells-php-eval-post", Path: "/var/www/html/wp-content/uploads/2026/11/cache.php", SHA256: strings.Repeat("cd", 32), Size: 44,
		MTime: time.Date(2026, 11, 19, 2, 12, 0, 0, time.UTC), New: true}
	if res, err := e.SubmitScan(ctx, scan.Report{Hits: []scan.Hit{hit}}); err != nil || res.Events != 1 {
		t.Fatalf("submit: %+v %v", res, err)
	}
	e.process(ctx, queued[0])
	st.Flush()

	incs, err := st.ListIncidents(ctx, "src_ip:203.0.113.66", time.Time{}, 5)
	if err != nil || len(incs) != 1 {
		t.Fatalf("incidents: %+v %v", incs, err)
	}
	inc := incs[0]
	if inc.Severity != model.SevCritical || len(inc.Signals) != 1 || inc.Signals[0].RuleID != "upload-then-flagged" {
		t.Fatalf("incident %+v", inc)
	}
	acts, _ := st.FindActions(ctx, store.ActionFilter{IncidentID: inc.ID})
	if len(acts) != 1 || acts[0].Action.Kind != model.ActBlockIP || acts[0].Action.Target != "203.0.113.66" || acts[0].Action.Status != model.ActionDryRun {
		t.Fatalf("actions %+v", acts)
	}
	// Nothing for the visitor who only loaded the home page.
	if incs, _ := st.ListIncidents(ctx, "src_ip:192.0.2.10", time.Time{}, 5); len(incs) != 0 {
		t.Fatalf("an incident for the visitor: %+v", incs)
	}

	// Then someone requests the shell: a second critical incident, for them.
	e.process(ctx, model.RawRecord{Tag: "nginx", Line: `198.51.100.90 - - [19/Nov/2026:03:20:00 +0000] "GET /wp-content/uploads/2026/11/cache.php?c=id HTTP/1.1" 200 20 "-" "curl/8.5"`})
	st.Flush()
	incs, _ = st.ListIncidents(ctx, "src_ip:198.51.100.90", time.Time{}, 5)
	if len(incs) != 1 || incs[0].Severity != model.SevCritical || incs[0].Signals[0].RuleID != "file-request-flagged" {
		t.Fatalf("request for the shell: %+v", incs)
	}
}
