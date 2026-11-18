package evidence

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

var t0 = time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)

func open(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "e.db"), store.Options{Lossless: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func ev(ip, kind, user string, at time.Duration, fields map[string]string) model.Event {
	ts := t0.Add(at)
	return model.Event{ID: model.NewID(ts), Time: ts, Source: "t", Kind: kind, SrcIP: netip.MustParseAddr(ip), User: user, Fields: fields, Raw: "raw " + kind}
}

func incident(key string, rules ...string) *model.Incident {
	inc := &model.Incident{ID: "inc1", Key: key, Opened: t0.Add(5 * time.Minute), Updated: t0.Add(30 * time.Minute), Severity: model.SevHigh}
	for _, r := range rules {
		inc.Signals = append(inc.Signals, model.Signal{RuleID: r})
	}
	return inc
}

func TestFacts(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	ip := "203.0.113.7"
	ssh := map[string]string{"service": "ssh"}
	geo := map[string]string{"service": "ssh", "geo.country": "DE", "geo.asn": "24940", "geo.org": "Hetzner Online GmbH", "geo.hosting": "true", "geo.provider": "Hetzner"}
	for i, u := range []string{"root", "admin", "root", "oracle", "root", "root"} {
		st.AppendEvent(ev(ip, model.KindAuthFail, u, time.Duration(i)*time.Minute, geo))
	}
	st.AppendEvent(ev(ip, model.KindAuthOK, "root", 10*time.Minute, ssh))
	st.AppendEvent(ev(ip, model.KindHTTPRequest, "", 11*time.Minute, map[string]string{"service": "http", "status": "404", "path": "/.env", "uri": "/.env", "ua_class": "scanner"}))
	st.AppendEvent(ev(ip, model.KindHTTPRequest, "", 12*time.Minute, map[string]string{"service": "http", "status": "200", "path": "/x", "uri": "/x?q=../../etc/passwd", "ua_class": "tool"}))
	st.AppendEvent(ev("198.51.100.1", model.KindAuthFail, "x", time.Minute, ssh)) // other source: ignored
	st.Flush()
	_ = st.SaveIncident(ctx, &model.Incident{ID: "old", Key: "src_ip:" + ip, Opened: t0.Add(-48 * time.Hour), Updated: t0.Add(-47 * time.Hour), State: model.IncidentClosed})
	_ = st.SaveAction(ctx, model.Action{ID: "a1", Kind: model.ActBlockIP, Target: ip, TTL: time.Hour, Status: model.ActionApplied, Created: t0},
		"rule 0", &model.Receipt{ActionID: "a1", Kind: model.ActBlockIP, Target: ip, Applied: t0, Expires: t0.Add(time.Hour)})

	e, err := Build(ctx, st, incident("src_ip:"+ip, "ssh-bruteforce", "ssh-login-after-failures", "ssh-bruteforce"), t0.Add(31*time.Minute), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := e.Source
	if s == nil {
		t.Fatal("no source facts")
	}
	checks := map[string][2]string{
		"events":         {s.Events, "9"},
		"failed":         {s.FailedLogins, "6"},
		"users":          {s.DistinctUsers, "3"},
		"auth.fail":      {s.ByKind["auth.fail"], "6"},
		"first seen":     {s.FirstSeen, "2026-11-18T10:00:00Z"},
		"last seen":      {s.LastSeen, "2026-11-18T10:12:00Z"},
		"success at":     {s.FirstSuccessAfterFail, "2026-11-18T10:10:00Z"},
		"paths":          {strings.Join(s.PathClasses, ","), "secrets,traversal"},
		"uas":            {strings.Join(s.UAClasses, ","), "scanner,tool"},
		"services":       {strings.Join(s.Services, ","), "http,ssh"},
		"4xx":            {s.HTTPStatus["4xx"], "1"},
		"rules":          {strings.Join(e.Incident.Rules, ","), "ssh-bruteforce,ssh-login-after-failures"},
		"signals":        {e.Incident.Signals, "3"},
		"past incidents": {e.History.PastIncidents, "1"},
		"ban expires":    {e.History.BanExpires, "2026-11-18T11:00:00Z"},
	}
	for name, c := range checks {
		if c[0] != c[1] {
			t.Errorf("%s = %q, want %q", name, c[0], c[1])
		}
	}
	if !s.SuccessAfterFailures || !e.History.BannedNow || e.Network == nil || !e.Network.Hosting || e.Network.ASN != "24940" {
		t.Errorf("flags: success=%v banned=%v network=%+v", s.SuccessAfterFailures, e.History.BannedNow, e.Network)
	}
	if strings.Contains(e.JSON(), "oracle") || strings.Contains(e.JSON(), "raw ") {
		t.Error("evidence must not contain attacker-controlled text (user names, raw lines)")
	}
}

func TestDeterministicHash(t *testing.T) {
	ctx := context.Background()
	build := func(order []int, extraFails int) string {
		st := open(t)
		events := []model.Event{
			ev("203.0.113.8", model.KindAuthFail, "a", 0, nil),
			ev("203.0.113.8", model.KindAuthFail, "b", time.Minute, nil),
			ev("203.0.113.8", model.KindAuthOK, "a", 2*time.Minute, nil),
		}
		for i := range extraFails {
			events = append(events, ev("203.0.113.8", model.KindAuthFail, fmt.Sprint("u", i%3), 3*time.Minute+time.Duration(i)*time.Second, nil))
		}
		for _, i := range order {
			st.AppendEvent(events[i])
		}
		for i := 3; i < len(events); i++ {
			st.AppendEvent(events[i])
		}
		st.Flush()
		e, err := Build(ctx, st, incident("src_ip:203.0.113.8", "r"), t0, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return e.Hash
	}
	a, b := build([]int{0, 1, 2}, 0), build([]int{2, 0, 1}, 0)
	if a != b {
		t.Fatal("insertion order changed the hash")
	}
	// 51 vs 53 extra failures: same buckets (50+), same hash.
	if build([]int{0, 1, 2}, 51) != build([]int{0, 1, 2}, 53) {
		t.Fatal("a small change inside a bucket changed the hash")
	}
	if build([]int{0, 1, 2}, 0) == build([]int{0, 1, 2}, 20) {
		t.Fatal("a real change must change the hash")
	}
}

func TestBucketAndNonIPKeys(t *testing.T) {
	for n, want := range map[int]string{0: "0", 7: "7", 10: "10", 11: "10+", 49: "10+", 50: "50+", 99: "50+", 100: "100+", 999: "100+", 1000: "1000+"} {
		if got := Bucket(n); got != want {
			t.Errorf("Bucket(%d) = %s, want %s", n, got, want)
		}
	}
	e, err := Build(context.Background(), open(t), incident("user:root", "r"), t0, nil, nil)
	if err != nil || e.Source != nil || e.Hash == "" {
		t.Fatalf("non-IP key: %+v %v", e, err)
	}
	if PathClass("/wp-login.php") != "wordpress" || PathClass("/index.html") != "" {
		t.Error("path classes")
	}
}

func TestIntelAndLabels(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	ip := "1.19.0.7"
	st.AppendEvent(ev(ip, model.KindHTTPRequest, "", time.Minute, map[string]string{"status": "200", "intel.lists": "blocklist-de", "intel.confidence": "2"}))
	st.AppendEvent(ev(ip, model.KindHTTPRequest, "", 2*time.Minute, map[string]string{"status": "200", "intel.lists": "blocklist-de,spamhaus-drop", "intel.confidence": "3", "intel.count": "2", "intel.benign": "googlebot"}))
	st.Flush()
	inc := incident("src_ip:"+ip+"|user:x", "intel-drop-listed")
	inc.Labels = &model.Labels{Confidence: 3, Attack: []string{"T1595", "T1190"}, CVE: []string{"CVE-2099-2", "CVE-2099-1"}}
	e, err := Build(ctx, st, inc, t0.Add(31*time.Minute), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e.Intel == nil || strings.Join(e.Intel.Lists, ",") != "blocklist-de,spamhaus-drop" || e.Intel.Confidence != 3 || e.Intel.Count != 2 || strings.Join(e.Intel.Benign, ",") != "googlebot" {
		t.Fatalf("intel: %+v", e.Intel)
	}
	if e.Source == nil {
		t.Fatal("a multi-field key with src_ip should still get source facts")
	}
	if e.Incident.Confidence != 3 || strings.Join(e.Incident.Attack, ",") != "T1190,T1595" || strings.Join(e.Incident.CVE, ",") != "CVE-2099-1,CVE-2099-2" {
		t.Fatalf("labels: %+v", e.Incident)
	}
}

func TestEdgeFact(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	ip := "104.16.1.1"
	st.AppendEvent(ev(ip, model.KindHTTPRequest, "", time.Minute, map[string]string{"status": "404", "cdn.kind": "waf", "cdn.provider": "cloudflare"}))
	st.Flush()
	e, err := Build(ctx, st, incident("src_ip:"+ip, "http-path-probe"), t0.Add(31*time.Minute), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e.Network == nil || e.Network.Edge != "waf:cloudflare" {
		t.Fatalf("network: %+v", e.Network)
	}
}

func TestAnonFact(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	ip := "192.0.2.80"
	st.AppendEvent(ev(ip, model.KindAuthFail, "root", time.Minute, map[string]string{"service": "ssh", "net.anon": "tor"}))
	st.Flush()
	e, err := Build(ctx, st, incident("src_ip:"+ip, "ssh-bruteforce"), t0.Add(31*time.Minute), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e.Network == nil || strings.Join(e.Network.Anon, ",") != "tor" {
		t.Fatalf("network: %+v", e.Network)
	}
	if e.Intel != nil {
		t.Fatalf("a Tor exit is not a reputation hit: %+v", e.Intel)
	}
}
