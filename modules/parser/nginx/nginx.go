// Package nginx parses access logs in the "combined" format (also used by
// Apache and many proxies).
package nginx

import (
	"context"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/pax-k/warden/modules/parser/internal/uaclass"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() { module.Register("parser.nginx", func() module.Module { return &Parser{} }) }

type Parser struct {
	tags  map[string]bool
	clock clock.Clock
}

type config struct {
	Tags []string `yaml:"tags"`
}

func (p *Parser) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg := config{Tags: []string{"nginx", "apache", "combined"}}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	p.tags = map[string]bool{}
	for _, t := range cfg.Tags {
		p.tags[t] = true
	}
	p.clock = d.Clock
	if p.clock == nil {
		p.clock = clock.Real{}
	}
	return nil
}

func (p *Parser) Accepts(r *model.RawRecord) bool { return p.tags[r.Tag] }

// $remote_addr - $remote_user [$time_local] "$request" $status $bytes "$referer" "$ua"
var reCombined = regexp.MustCompile(`^(\S+) \S+ (\S+) \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?`)

const timeLocal = "02/Jan/2006:15:04:05 -0700"

func (p *Parser) Parse(r *model.RawRecord) ([]model.Event, error) {
	idx := reCombined.FindStringSubmatchIndex(r.Line)
	if idx == nil {
		return nil, nil
	}
	m := make([]string, len(idx)/2)
	for i := range m {
		if idx[2*i] >= 0 {
			m[i] = r.Line[idx[2*i]:idx[2*i+1]]
		}
	}
	hasUA := idx[2*8] >= 0 // combined format; plain common log format has no UA
	addr, err := netip.ParseAddr(m[1])
	if err != nil {
		return nil, nil
	}
	t, err := time.Parse(timeLocal, m[3])
	if err != nil {
		t = p.clock.Now()
	}
	ev := model.Event{
		Time:   t,
		Source: r.Source,
		Kind:   model.KindHTTPRequest,
		SrcIP:  addr.Unmap(),
		Raw:    r.Line,
		Fields: map[string]string{"status": m[5], "bytes": m[6], "referer": m[7], "ua": m[8], "service": "http"},
	}
	if m[2] != "-" {
		ev.User = m[2]
	}
	if hasUA {
		ev.Fields["ua_class"] = uaclass.Classify(m[8])
	}
	req := m[4]
	if parts := strings.SplitN(req, " ", 3); len(parts) == 3 {
		ev.Fields["method"], ev.Fields["proto"] = parts[0], parts[2]
		ev.Fields["uri"] = parts[1]
		ev.Fields["path"] = normalizePath(parts[1])
	} else {
		ev.Fields["method"] = "INVALID"
		ev.Fields["uri"] = req
		ev.Fields["path"] = req
	}
	ev.ID = model.NewID(ev.Time)
	return []model.Event{ev}, nil
}

// normalizePath strips the query and decodes percent-escapes once so detectors
// match "/%2eenv" like "/.env".
func normalizePath(uri string) string {
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	if u, err := url.PathUnescape(uri); err == nil {
		uri = u
	}
	return strings.ToLower(uri)
}
