package pathprobe

import (
	"context"
	"fmt"
	"math/rand"
	"net/netip"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// The matcher must find exactly what strings.Contains finds.
func TestMatcherAgreesWithContains(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	word := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = "ab/.-"[rng.Intn(5)]
		}
		return string(b)
	}
	for round := 0; round < 200; round++ {
		var pats []string
		for i := 0; i < 1+rng.Intn(20); i++ {
			pats = append(pats, word(1+rng.Intn(5)))
		}
		m := newMatcher(pats)
		s := word(rng.Intn(40))
		got := map[int]bool{}
		m.find(s, func(i int) { got[i] = true })
		for i, p := range pats {
			if strings.Contains(s, p) != got[i] {
				t.Fatalf("pattern %q in %q: contains=%v matcher=%v", p, s, strings.Contains(s, p), got[i])
			}
		}
	}
}

func TestCVEProbe(t *testing.T) {
	pats := []Pattern{
		{Contains: "/icons/.%2e/%2e%2e/", Weight: 3, CVE: []string{"CVE-2021-41773"}, Ref: []string{"CVE-2021-41773"}},
		{Contains: "/vendor/acme/upload.php", Weight: 2, CVE: []string{"CVE-2099-0001"}},
		{Contains: "/.env", Weight: 2},
	}
	d, err := New("nuclei-cves-path-probe", pats, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	req := func(ip, uri, status string, s int) *model.Event {
		return &model.Event{ID: fmt.Sprint(s), Time: t0.Add(time.Duration(s) * time.Second), Kind: model.KindHTTPRequest,
			SrcIP: netip.MustParseAddr(ip), Fields: map[string]string{"path": strings.ToLower(strings.SplitN(uri, "?", 2)[0]), "uri": uri, "status": status}}
	}
	rules := func(ss []model.Signal) []string {
		var r []string
		for _, s := range ss {
			r = append(r, s.RuleID)
		}
		sort.Strings(r)
		return r
	}
	// A KEV-weight probe fires at once, with the CVE on signal and proposal.
	ss := d.Observe(req("198.51.100.1", "/icons/.%2e/%2e%2e/%2e%2e/etc/passwd", "404", 0))
	if len(ss) != 1 || ss[0].RuleID != "nuclei-cves-path-probe" || ss[0].Labels.CVE[0] != "CVE-2021-41773" || ss[0].Proposes[0].Labels.CVE[0] != "CVE-2021-41773" {
		t.Fatalf("kev probe: %+v", ss)
	}
	// Answered 2xx: the critical answered signal, once per source and pattern.
	ss = d.Observe(req("198.51.100.2", "/vendor/acme/upload.php", "200", 1))
	if got := rules(ss); len(got) != 1 || got[0] != "nuclei-cves-cve-probe-answered" || ss[0].Severity != model.SevCritical || len(ss[0].Proposes) != 0 {
		t.Fatalf("answered: %v %+v", got, ss)
	}
	if ss := d.Observe(req("198.51.100.2", "/vendor/acme/upload.php", "200", 2)); len(rules(ss)) != 1 || rules(ss)[0] != "nuclei-cves-path-probe" {
		t.Fatalf("second answered request: %v (want only the score reaching the threshold)", rules(ss))
	}
	// The pattern only in the query string of a page that exists: not answered.
	for _, s := range d.Observe(req("198.51.100.4", "/?next=/vendor/acme/upload.php", "200", 4)) {
		if s.RuleID == "nuclei-cves-cve-probe-answered" {
			t.Fatal("a query-string match is not an answered probe")
		}
	}
	// A redirect (catch-all 301/302) is not answered either.
	for _, s := range d.Observe(req("198.51.100.5", "/vendor/acme/upload.php", "302", 5)) {
		if s.RuleID == "nuclei-cves-cve-probe-answered" {
			t.Fatal("a 302 is not an answered CVE probe")
		}
	}
	// 404: no answered signal.
	for _, s := range d.Observe(req("198.51.100.3", "/vendor/acme/upload.php", "404", 3)) {
		if s.RuleID == "nuclei-cves-cve-probe-answered" {
			t.Fatal("a 404 is not answered")
		}
	}
	var ids []string
	for _, r := range d.Rules() {
		ids = append(ids, r.ID)
	}
	if strings.Join(ids, ",") != "nuclei-cves-path-probe,nuclei-cves-cve-probe-answered" {
		t.Fatalf("rules: %v", ids)
	}
	// The built-in patterns have no CVE: no answered rule.
	b := &Detector{}
	if err := b.Provision(context.Background(), module.Deps{}, module.EmptyConfig{}); err != nil || len(b.Rules()) != 1 {
		t.Fatalf("built-in rules: %v %v", b.Rules(), err)
	}
}

// 5k patterns: under 5µs per event (plan I12).
func BenchmarkObserve5k(b *testing.B) {
	rng := rand.New(rand.NewSource(2))
	var pats []Pattern
	for i := 0; i < 5000; i++ {
		pats = append(pats, Pattern{Contains: fmt.Sprintf("/app%d/module-%x/handler.php", i, rng.Int63()), Weight: 2, CVE: []string{fmt.Sprintf("CVE-2020-%05d", i)}})
	}
	d, err := New("bench-path-probe", pats, Options{})
	if err != nil {
		b.Fatal(err)
	}
	e := &model.Event{Time: time.Now(), Kind: model.KindHTTPRequest, SrcIP: netip.MustParseAddr("198.51.100.9"),
		Fields: map[string]string{"path": "/blog/2026/11/a-perfectly-normal-post/", "uri": "/blog/2026/11/a-perfectly-normal-post/?utm_source=feed", "status": "200"}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d.Observe(e)
	}
}
