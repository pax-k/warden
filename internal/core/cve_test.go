package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/evidence"
	"github.com/pax-k/warden/internal/intel"
	"github.com/pax-k/warden/modules/enricher/cve"
	"github.com/pax-k/warden/pkg/model"
)

// TestKEVPolicyAndEvidence: a proposal whose labels name a KEV CVE matches a
// `kev: true` policy rule, and the incident's evidence lists the CVE as
// known exploited.
func TestKEVPolicyAndEvidence(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	kevF := filepath.Join(dir, "kev.json")
	body := `{"vulnerabilities":[{"cveID":"CVE-2021-41773","dateAdded":"2021-11-03","knownRansomwareCampaignUse":"Known"}`
	for i := 0; i < 150; i++ {
		body += fmt.Sprintf(`,{"cveID":"CVE-2020-1%04d","dateAdded":"2022-01-01"}`, i)
	}
	os.WriteFile(kevF, []byte(body+`]}`), 0o644)
	intelDir := filepath.Join(dir, "intel")
	cfg := cve.Config{Dir: intelDir, KEVURL: "file://" + kevF, EPSSURL: "file:///nonexistent", Refresh: 24 * time.Hour, ReloadEvery: time.Minute, DebianRelease: "none"}
	if r := intel.UpdateSources(ctx, nil, cve.Sources(cfg)[:1], time.Now(), true); r[0].Err != nil {
		t.Fatal(r[0].Err)
	}
	e, st, _ := newTestEngine(t, strings.Replace(cfgYAML, "policy:\n  mode: enforce\n  default: ask", `enrichers:
  - module: enricher.cve
    config: {dir: `+intelDir+`}
policy:
  mode: enforce
  default: ask
  rules:
    - match: {kind: block_ip, kev: true}
      decide: auto`, 1))
	p := func(ip string, cves ...string) model.Proposal {
		return model.Proposal{Kind: model.ActBlockIP, Target: ip, TTL: time.Hour, By: "rule:nuclei-cves-path-probe", Labels: &model.Labels{Confidence: 2, CVE: cves}}
	}
	if row, err := e.Propose(ctx, p("198.51.100.90", "CVE-2099-0001", "CVE-2021-41773"), ""); err != nil || row.Action.Status != model.ActionApplied {
		t.Fatalf("KEV proposal: %+v %v", row.Action, err)
	}
	if row, err := e.Propose(ctx, p("198.51.100.91", "CVE-2099-0001"), ""); err != nil || row.Action.Status != model.ActionPending {
		t.Fatalf("non-KEV proposal: %+v %v", row.Action, err)
	}

	inc := &model.Incident{ID: "i1", Key: "src_ip:198.51.100.90", Opened: time.Now(), Updated: time.Now(), Severity: model.SevHigh,
		Labels: &model.Labels{CVE: []string{"CVE-2099-0001", "CVE-2021-41773"}}}
	ev, err := evidence.Build(ctx, st, inc, time.Now(), nil, e.CVEFacts)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Incident.Exploits) != 1 || !ev.Incident.Exploits[0].KEV || ev.Incident.Exploits[0].ID != "CVE-2021-41773" {
		t.Fatalf("evidence exploits: %+v", ev.Incident.Exploits)
	}
	if !strings.Contains(ev.JSON(), `"kev_added": "2021-11-03"`) {
		t.Fatalf("evidence JSON: %s", ev.JSON())
	}
}
