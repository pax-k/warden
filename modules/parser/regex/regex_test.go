package regex

import (
	"context"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func provision(t *testing.T, cfg string) (*Parser, map[string]uint64, error) {
	t.Helper()
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(cfg), &n); err != nil {
		t.Fatal(err)
	}
	counts := map[string]uint64{}
	p := &Parser{}
	deps := module.Deps{Name: "app", Clock: clock.NewFake(time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)), Count: func(k string, n uint64) { counts[k] += n }}
	var c module.Config = module.EmptyConfig{}
	if n.Kind != 0 {
		c = &n
	}
	return p, counts, p.Provision(context.Background(), deps, c)
}

const appCfg = `
tags: [app]
patterns:
  - name: failed
    match: '^(?P<time>\S+) login failed user=(?P<user>\S+) ip=(?P<src_ip>\S+)(?: reason=(?P<reason>\w+))?$'
    kind: auth.fail
    fields: {service: app}
  - name: ok
    match: '^(?P<time>\S+) login ok user=(?P<user>\S+) ip=(?P<src_ip>\S+)$'
    kind: auth.ok
    fields: {service: app}
`

func TestParse(t *testing.T) {
	p, counts, err := provision(t, appCfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Emits(); len(got) != 2 || got[0] != model.KindAuthFail || got[1] != model.KindAuthOK {
		t.Fatalf("emits %v", got)
	}
	tests := []struct {
		line, kind, ip, user, reason string
		drop                         string // counter reason, or ""
	}{
		{line: "2026-11-19T10:00:00Z login failed user=root ip=203.0.113.7 reason=badpw", kind: model.KindAuthFail, ip: "203.0.113.7", user: "root", reason: "badpw"},
		{line: "2026-11-19T10:00:01Z login ok user=alice ip=::ffff:198.51.100.2", kind: model.KindAuthOK, ip: "198.51.100.2", user: "alice"},
		{line: "2026-11-19T10:00:02Z login failed user=x ip=not-an-ip", drop: "bad_src_ip"},
		{line: "something else entirely"},
		{line: "2026-11-19T10:00:03Z login failed user=" + strings.Repeat("a", 70<<10) + " ip=203.0.113.9", drop: "too_long"},
	}
	for _, tc := range tests {
		r := &model.RawRecord{Tag: "app", Source: "applog", Line: tc.line}
		if !p.Accepts(r) {
			t.Fatal("tagged record not accepted")
		}
		evs, err := p.Parse(r)
		if err != nil {
			t.Fatal(err)
		}
		if tc.kind == "" {
			if len(evs) != 0 {
				t.Errorf("%.40q: want no event, got %+v", tc.line, evs)
			}
			if tc.drop != "" && counts[`warden_parser_dropped_total{parser="app",reason="`+tc.drop+`"}`] == 0 {
				t.Errorf("%.40q: drop %s not counted: %v", tc.line, tc.drop, counts)
			}
			continue
		}
		if len(evs) != 1 {
			t.Fatalf("%q: got %d events", tc.line, len(evs))
		}
		e := evs[0]
		if e.Kind != tc.kind || e.SrcIP.String() != tc.ip || e.User != tc.user || e.Fields["reason"] != tc.reason ||
			e.Fields["service"] != "app" || e.Source != "applog" || e.Raw != tc.line || e.ID == "" || e.Time.Hour() != 10 {
			t.Errorf("%q: bad event %+v", tc.line, e)
		}
		if _, ok := e.Fields["time"]; ok {
			t.Errorf("time leaked into fields")
		}
	}
	if p.Accepts(&model.RawRecord{Tag: "nginx"}) {
		t.Error("other tag accepted")
	}
	// The pipeline's fallback calls Parse on untagged records without
	// Accepts: a matching line from elsewhere must still be refused.
	for _, r := range []*model.RawRecord{
		{Line: "2026-11-19T10:00:00Z login failed user=root ip=203.0.113.7"},
		{Line: "2026-11-19T10:00:00Z login failed user=root ip=203.0.113.7", Meta: map[string]string{"ident": "other"}},
	} {
		if evs, _ := p.Parse(r); len(evs) != 0 {
			t.Errorf("unrouted record parsed: %+v", r)
		}
	}
}

func TestSyslogAndIdents(t *testing.T) {
	p, counts, err := provision(t, `
tags: [applog]
idents: [myapp]
comms: [myapp]
syslog: true
patterns:
  - match: 'bad token from (?P<src_ip>[0-9.]+)$'
    kind: auth.fail
`)
	if err != nil {
		t.Fatal(err)
	}
	evs, _ := p.Parse(&model.RawRecord{Tag: "applog", Line: "Nov 19 10:00:01 web1 myapp[42]: bad token from 203.0.113.7"})
	if len(evs) != 1 || evs[0].Time.Day() != 19 || evs[0].Time.Hour() != 10 {
		t.Fatalf("syslog line: %+v", evs)
	}
	if evs, _ := p.Parse(&model.RawRecord{Tag: "applog", Line: "Nov 19 10:00:01 web1 other[42]: bad token from 203.0.113.7"}); len(evs) != 0 {
		t.Fatal("other program accepted")
	}
	// journald: routed by ident, trusted only from the right _COMM.
	j := &model.RawRecord{Line: "bad token from 203.0.113.8", Meta: map[string]string{"ident": "myapp", "comm": "bash"}}
	if !p.Accepts(j) {
		t.Fatal("ident not routed")
	}
	if evs, _ := p.Parse(j); len(evs) != 0 || counts[`warden_parser_dropped_total{parser="app",reason="untrusted"}`] != 1 {
		t.Fatalf("spoofed ident accepted: %v %v", evs, counts)
	}
	j.Meta["comm"] = "myapp"
	if evs, _ := p.Parse(j); len(evs) != 1 || evs[0].SrcIP.String() != "203.0.113.8" {
		t.Fatalf("journald record: %+v", evs)
	}
}

func TestHTTPFill(t *testing.T) {
	p, _, err := provision(t, `
tags: [proxy]
patterns:
  - match: '^(?P<src_ip>\S+) (?P<method>[A-Z]+) (?P<uri>\S+) (?P<status>\d{3})$'
    kind: http.req
`)
	if err != nil {
		t.Fatal(err)
	}
	evs, _ := p.Parse(&model.RawRecord{Tag: "proxy", Line: "203.0.113.7 GET /%2E%65nv?a=1 404"})
	if len(evs) != 1 || evs[0].Fields["path"] != "/.env" || evs[0].Fields["service"] != "http" || evs[0].Fields["status"] != "404" {
		t.Fatalf("got %+v", evs)
	}
}

func TestConfigErrors(t *testing.T) {
	for name, cfg := range map[string]string{
		"no route":        "patterns: [{match: 'x', kind: auth.fail}]",
		"no patterns":     "tags: [a]",
		"bad regex":       "tags: [a]\npatterns: [{match: '(', kind: custom.x}]",
		"unknown kind":    "tags: [a]\npatterns: [{match: 'x', kind: login}]",
		"auth without ip": "tags: [a]\npatterns: [{match: 'x', kind: auth.fail}]",
		"bad capture":     "tags: [a]\npatterns: [{match: '(?P<Kind>x)', kind: custom.x}]",
		"reserved static": "tags: [a]\npatterns: [{match: 'x', kind: custom.x, fields: {src_ip: 1.2.3.4}}]",
		"overlap":         "tags: [a]\npatterns: [{match: '(?P<svc>x)', kind: custom.x, fields: {svc: y}}]",
		"bad layout":      "tags: [a]\npatterns: [{match: 'x', kind: custom.x, time_layout: yesterday}]",
	} {
		if _, _, err := provision(t, cfg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	p, _, err := provision(t, "")
	if err != nil || p.Accepts(&model.RawRecord{Tag: "a"}) {
		t.Fatalf("empty config must be inert: %v", err)
	}
}
