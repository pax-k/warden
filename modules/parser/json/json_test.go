package json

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
	deps := module.Deps{Name: "caddy", Clock: clock.NewFake(time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)), Count: func(k string, n uint64) { counts[k] += n }}
	var c module.Config = module.EmptyConfig{}
	if n.Kind != 0 {
		c = &n
	}
	return p, counts, p.Provision(context.Background(), deps, c)
}

// CaddyConfig maps Caddy's JSON access log (the http.log.access logger).
const CaddyConfig = `
tags: [caddy]
kind: http.req
match: {logger: http.log.access}
src_ip: request.remote_ip
time: ts
time_format: unix
fields:
  method: request.method
  uri: request.uri
  proto: request.proto
  status: status
  bytes: size
  ua: request.headers.User-Agent
  referer: request.headers.Referer
  host: request.host
`

const caddyLine = `{"level":"info","ts":1763546400.25,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"203.0.113.7","remote_port":"51234","client_ip":"203.0.113.7","proto":"HTTP/1.1","method":"GET","host":"example.com","uri":"/%2E%65nv?x=1","headers":{"User-Agent":["curl/8.5.0"],"Accept":["*/*"]}},"bytes_read":0,"user_id":"","duration":0.0004,"size":0,"status":404,"resp_headers":{}}`

func TestCaddy(t *testing.T) {
	p, counts, err := provision(t, CaddyConfig)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Emits(); len(got) != 1 || got[0] != model.KindHTTPRequest {
		t.Fatalf("emits %v", got)
	}
	r := &model.RawRecord{Tag: "caddy", Source: "web", Line: caddyLine}
	if !p.Accepts(r) {
		t.Fatal("not accepted")
	}
	evs, err := p.Parse(r)
	if err != nil || len(evs) != 1 {
		t.Fatalf("got %d events, %v", len(evs), err)
	}
	e := evs[0]
	want := map[string]string{"method": "GET", "uri": "/%2E%65nv?x=1", "path": "/.env", "status": "404", "bytes": "0",
		"ua": "curl/8.5.0", "host": "example.com", "service": "http", "proto": "HTTP/1.1"}
	for k, v := range want {
		if e.Fields[k] != v {
			t.Errorf("field %s = %q, want %q", k, e.Fields[k], v)
		}
	}
	if e.Fields["ua_class"] == "" || e.Kind != model.KindHTTPRequest || e.SrcIP.String() != "203.0.113.7" || e.Source != "web" {
		t.Errorf("bad event %+v", e)
	}
	if _, ok := e.Fields["referer"]; ok {
		t.Error("missing path must not set a field")
	}
	if got := e.Time.UTC(); got.Unix() != 1763546400 || got.Nanosecond() < 249_000_000 || got.Nanosecond() > 251_000_000 {
		t.Errorf("time %s", got)
	}
	if evs, _ := p.Parse(&model.RawRecord{Line: caddyLine}); len(evs) != 0 {
		t.Error("untagged record parsed (pipeline fallback must not bypass routing)")
	}
	hostile := []struct{ line, drop string }{
		{`{"logger":"http.log.error","request":{"remote_ip":"203.0.113.7"}}`, ""},          // filtered by match
		{`{"logger":"http.log.access","request":{"remote_ip":"evil"}}`, "bad_src_ip"},      // never attributed
		{`{"logger":"http.log.access","request":{}}`, "no_src_ip"},                         // http.req needs an address
		{`{"logger":"http.log.access","request":{"remote_ip":["203.0.113.7"]`, "bad_json"}, // truncated
		{`not json at all`, ""},
		{`{"logger":"http.log.access","pad":"` + strings.Repeat("x", 70<<10) + `"}`, "too_long"},
		{`{"logger":"http.log.access","request":{"remote_ip":{"nested":"203.0.113.7"}}}`, "no_src_ip"}, // objects give no value
	}
	for _, h := range hostile {
		if evs, _ := p.Parse(&model.RawRecord{Tag: "caddy", Line: h.line}); len(evs) != 0 {
			t.Errorf("%.50q: want no event, got %+v", h.line, evs)
		}
		if h.drop != "" && counts[`warden_parser_dropped_total{parser="caddy",reason="`+h.drop+`"}`] == 0 {
			t.Errorf("%.50q: %s not counted: %v", h.line, h.drop, counts)
		}
	}
}

func TestAppLog(t *testing.T) {
	p, _, err := provision(t, `
tags: [api]
kind: custom.api_error
user: ctx.user
time: time
time_format: "2006-01-02 15:04:05"
fields: {code: err.code, first_tag: tags.0, ok: ok}
static: {service: api}
`)
	if err != nil {
		t.Fatal(err)
	}
	evs, _ := p.Parse(&model.RawRecord{Tag: "api", Line: `{"time":"2026-11-19 09:30:00","ctx":{"user":"bob"},"err":{"code":503},"tags":["db","slow"],"ok":false}`})
	if len(evs) != 1 {
		t.Fatal("no event")
	}
	e := evs[0]
	if e.User != "bob" || e.Fields["code"] != "503" || e.Fields["first_tag"] != "db" || e.Fields["ok"] != "false" ||
		e.Fields["service"] != "api" || e.SrcIP.IsValid() || e.Time.Hour() != 9 {
		t.Fatalf("bad event %+v", e)
	}
}

func TestConfigErrors(t *testing.T) {
	for name, cfg := range map[string]string{
		"kind without route": "kind: custom.x",
		"unknown kind":       "tags: [a]\nkind: request",
		"http without ip":    "tags: [a]\nkind: http.req",
		"empty segment":      "tags: [a]\nkind: custom.x\nfields: {a: x..y}",
		"reserved field":     "tags: [a]\nkind: custom.x\nfields: {src_ip: ip}",
		"overlap":            "tags: [a]\nkind: custom.x\nfields: {a: x}\nstatic: {a: y}",
		"bad time format":    "tags: [a]\nkind: custom.x\ntime_format: whenever",
		"deep path":          "tags: [a]\nkind: custom.x\nsrc_ip: " + strings.Repeat("a.", 20) + "b",
	} {
		if _, _, err := provision(t, cfg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	p, _, err := provision(t, "")
	if err != nil || p.Accepts(&model.RawRecord{Tag: "a"}) || p.Emits() != nil {
		t.Fatalf("empty config must be inert: %v", err)
	}
}
