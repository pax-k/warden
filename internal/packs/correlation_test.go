package packs

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

const corrPack = `
pack: {id: corr, version: 1}
threshold:
  - {id: corr-fail, type: match, match: {kind: auth.fail}}
  - {id: corr-ok, type: match, match: {kind: auth.ok}}
  - id: corr-login
    type: temporal_ordered
    rules: [corr-fail, corr-ok]
    group_by: src_ip
    count: 2
    timespan: 10m
    severity: critical
    labels: {confidence: 3, attack: [T1078]}
`

func TestPackCorrelationRule(t *testing.T) {
	p, err := Parse([]byte(corrPack), "corr.yaml", false)
	if err != nil {
		t.Fatal(err)
	}
	keep := map[string]module.Detector{}
	dets, err := compile(p, nil, keep)
	if err != nil {
		t.Fatal(err)
	}
	// Each rule is listed exactly once across the pack's detectors.
	seen := map[string]int{}
	for _, d := range dets {
		for _, r := range d.Detector.(module.RuleLister).Rules() {
			seen[r.ID]++
		}
	}
	if len(seen) != 3 || seen["corr-fail"] != 1 || seen["corr-ok"] != 1 || seen["corr-login"] != 1 {
		t.Fatalf("rules listed: %v", seen)
	}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.40")
	var sigs []model.Signal
	for i, k := range []string{model.KindAuthFail, model.KindAuthFail, model.KindAuthOK} {
		e := &model.Event{ID: model.NewID(t0), Time: t0.Add(time.Duration(i) * time.Second), Kind: k, SrcIP: ip}
		for _, d := range dets {
			sigs = append(sigs, d.Detector.Observe(e)...)
		}
	}
	if len(sigs) != 1 || sigs[0].RuleID != "corr-login" || sigs[0].Labels == nil {
		t.Fatalf("want one labelled corr-login signal, got %+v", sigs)
	}

	// Changing a referenced match-only rule changes the correlation rule's
	// definition, so a reload does not reuse its old state.
	p2, err := Parse([]byte(strings.Replace(corrPack, "kind: auth.ok}", "kind: auth.ok, service: ssh}", 1)), "corr.yaml", false)
	if err != nil {
		t.Fatal(err)
	}
	keep2 := map[string]module.Detector{}
	if _, err := compile(p2, keep, keep2); err != nil {
		t.Fatal(err)
	}
	for k := range keep2 {
		if strings.Contains(k, "/corr-login@") || strings.Contains(k, "/corr-ok@") {
			if _, reused := keep[k]; reused {
				t.Fatalf("%s reused after its referenced rule changed", k)
			}
		}
		if strings.Contains(k, "/corr-fail@") {
			if _, reused := keep[k]; !reused {
				t.Fatalf("%s should be reused (unchanged)", k)
			}
		}
	}

	// References resolve within the pack only.
	if _, err := Parse([]byte(`
pack: {id: other, version: 1}
threshold:
  - {id: other-ok, type: match, match: {kind: auth.ok}}
  - {id: other-login, type: temporal_ordered, rules: [corr-fail, other-ok], group_by: src_ip, timespan: 1m}
`), "other.yaml", false); err == nil || !strings.Contains(err.Error(), "unknown rule") {
		t.Fatalf("cross-pack reference should fail, got %v", err)
	}
}
