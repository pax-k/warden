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
