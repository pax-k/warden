package nginx

import (
	"context"
	"testing"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func TestParse(t *testing.T) {
	p := &Parser{}
	_ = p.Provision(context.Background(), module.Deps{}, module.EmptyConfig{})
	line := `198.51.100.77 - - [18/Nov/2026:10:05:04 +0000] "GET /%2e%65nv?x=1 HTTP/1.1" 404 153 "-" "Mozilla/5.0 \"quoted\""`
	evs, err := p.Parse(&model.RawRecord{Line: line, Tag: "nginx"})
	if err != nil || len(evs) != 1 {
		t.Fatalf("got %d events, err %v", len(evs), err)
	}
	e := evs[0]
	if e.SrcIP.String() != "198.51.100.77" || e.Fields["status"] != "404" || e.Fields["path"] != "/.env" || e.Fields["method"] != "GET" {
		t.Fatalf("bad event: %+v", e)
	}
	if e.Time.Hour() != 10 || e.Time.Year() != 2026 {
		t.Fatalf("bad time %s", e.Time)
	}
	if evs, _ := p.Parse(&model.RawRecord{Line: "not a log line", Tag: "nginx"}); len(evs) != 0 {
		t.Fatal("garbage should be ignored")
	}
}

func TestUAClass(t *testing.T) {
	p := &Parser{}
	_ = p.Provision(context.Background(), module.Deps{}, module.EmptyConfig{})
	tests := []struct {
		line, class string
		set         bool
	}{
		{`198.51.100.5 - - [18/Nov/2026:10:05:04 +0000] "GET /?id=1 HTTP/1.1" 200 10 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"`, "scanner", true},
		{`198.51.100.5 - - [18/Nov/2026:10:05:04 +0000] "GET / HTTP/1.1" 200 10 "-" "curl/8.4.0"`, "tool", true},
		{`198.51.100.5 - - [18/Nov/2026:10:05:04 +0000] "GET / HTTP/1.1" 200 10 "-" "-"`, "empty", true},
		{`198.51.100.5 - - [18/Nov/2026:10:05:04 +0000] "GET / HTTP/1.1" 200 10 "-" ""`, "empty", true},
		// Common log format has no User-Agent: no ua_class at all.
		{`198.51.100.5 - - [18/Nov/2026:10:05:04 +0000] "GET / HTTP/1.1" 200 10`, "", false},
	}
	for _, tt := range tests {
		evs, err := p.Parse(&model.RawRecord{Line: tt.line, Tag: "nginx"})
		if err != nil || len(evs) != 1 {
			t.Fatalf("%q: %d events, %v", tt.line, len(evs), err)
		}
		got, ok := evs[0].Fields["ua_class"]
		if ok != tt.set || got != tt.class {
			t.Errorf("%q: ua_class=%q (set=%v), want %q (set=%v)", tt.line, got, ok, tt.class, tt.set)
		}
	}
}
