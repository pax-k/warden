package sigma

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/modules/detector/threshold"
	"github.com/pax-k/warden/pkg/model"
)

func TestConvert(t *testing.T) {
	res, err := Convert("testdata/rules.yml", Options{PackID: "sigma-test", Propose: true})
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, s := range res.Skipped {
		reasons[s.Rule] = s.Reason
	}
	for rule, want := range map[string]string{
		"Keyword Syslog":  "keyword search over linux",
		"CIDR Filter":     "modifier |cidr",
		"Unknown Field":   `field "cs-cookie" has no mapping`,
		"Aggregation":     "aggregation",
		"Windows Process": "log source",
	} {
		if !strings.Contains(reasons[rule], want) {
			t.Errorf("%s: reason %q, want %q", rule, reasons[rule], want)
		}
	}
	if len(res.Skipped) != 5 {
		t.Errorf("skipped: %+v", res.Skipped)
	}

	var doc struct {
		Pack      map[string]any   `yaml:"pack"`
		Threshold []threshold.Rule `yaml:"threshold"`
	}
	if err := yaml.Unmarshal(res.Pack, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Pack["mode"] != "monitor" || doc.Pack["id"] != "sigma-test" {
		t.Fatalf("pack: %v", doc.Pack)
	}
	byID := map[string]threshold.Rule{}
	for _, r := range doc.Threshold {
		byID[r.ID] = r
	}
	// Referenced detections are building blocks; they still alert (generate
	// is not false) through an -alert rule.
	if byID["sigma-webshell-probe"].Type != "match" || byID["sigma-webshell-probe-alert"].Type != "event_count" ||
		byID["sigma-webshell-probe-alert"].Labels == nil || byID["sigma-webshell-probe-alert"].Labels.Attack[0] != "T1505.003" {
		t.Fatalf("detection rules: %+v", byID)
	}
	if r := byID["sigma-many-webshell-probes"]; r.Type != "event_count" || r.Count != 3 || r.Timespan != 5*time.Minute || r.Severity != model.SevCritical {
		t.Fatalf("event_count: %+v", r)
	}
	if r := byID["sigma-probe-then-success"]; r.Type != "temporal_ordered" || strings.Join(r.Rules, ",") != "sigma-webshell-probe,sigma-scanner-keywords" {
		t.Fatalf("temporal_ordered: %+v", r)
	}
	if r := byID["sigma-distinct-stems"]; r.Type != "value_count" || r.Distinct != "path" || r.Count != 4 {
		t.Fatalf("value_count: %+v", r)
	}

	// The translated conditions behave like Sigma on real events.
	alert := byID["sigma-webshell-probe-alert"]
	kw := byID["sigma-scanner-keywords"]
	for _, r := range []*threshold.Rule{&alert, &kw} {
		r.Rules = nil
		if r.Type == "match" {
			r.Type = "event_count"
			r.Count, r.Timespan, r.GroupBy = 1, time.Minute, threshold.GroupBy{"src_ip"}
		}
	}
	det, err := threshold.NewDetector([]threshold.Rule{alert, kw}, 0)
	if err != nil {
		t.Fatal(err)
	}
	ev := func(ip, method, uri, raw string) *model.Event {
		path := strings.SplitN(uri, "?", 2)[0]
		return &model.Event{ID: ip + uri, Time: time.Now(), Kind: model.KindHTTPRequest, SrcIP: netip.MustParseAddr(ip), Raw: raw,
			Fields: map[string]string{"method": method, "uri": uri, "path": strings.ToLower(path)}}
	}
	fires := func(e *model.Event) []string {
		var ids []string
		for _, s := range det.Observe(e) {
			ids = append(ids, s.RuleID)
		}
		return ids
	}
	if got := fires(ev("198.51.100.1", "POST", "/up/shell.PHP?cmd=x&exec=1", "")); len(got) != 1 || got[0] != "sigma-webshell-probe-alert" {
		t.Fatalf("webshell probe: %v", got)
	}
	if got := fires(ev("198.51.100.2", "POST", "/healthz.php?cmd=x&exec=1", "")); len(got) != 0 {
		t.Fatalf("filtered by not filter_health: %v", got)
	}
	if got := fires(ev("198.51.100.3", "POST", "/up/shell.php?cmd=x", "")); len(got) != 0 {
		t.Fatalf("|all needs both values: %v", got)
	}
	if got := fires(ev("198.51.100.4", "GET", "/x", `198.51.100.4 - - [x] "GET /?q=1 UNION SELECT 1 HTTP/1.1" 200 1 "-" "-"`)); len(got) != 1 || got[0] != "sigma-scanner-keywords" {
		t.Fatalf("keyword over the raw line: %v", got)
	}
	if got := fires(ev("198.51.100.5", "GET", "/x", `"GET /wp-config.php.bak.old HTTP/1.1"`)); len(got) != 1 {
		t.Fatalf("wildcard keyword: %v", got)
	}
}

func TestGlobRE(t *testing.T) {
	if got := globRE(`/a*b?\*c`); got != `/a.*b.\*c` {
		t.Fatalf("%q", got)
	}
}
