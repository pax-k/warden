// Package sshd parses OpenSSH server log messages (syslog files or journald).
package sshd

import (
	"context"
	"net/netip"
	"regexp"
	"strings"

	"github.com/pax-k/warden/modules/parser/internal/syslog"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() { module.Register("parser.sshd", func() module.Module { return &Parser{} }) }

// Parser handles records tagged "sshd" or journald records from sshd/sshd-session.
type Parser struct {
	tags  map[string]bool
	clock clock.Clock
}

type config struct {
	Tags []string `yaml:"tags"`
}

func (p *Parser) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg := config{Tags: []string{"sshd"}}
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

func isSSHIdent(s string) bool { return s == "sshd" || s == "sshd-session" }

func (p *Parser) Accepts(r *model.RawRecord) bool {
	return p.tags[r.Tag] || isSSHIdent(r.Meta["ident"])
}

var (
	reFailed   = regexp.MustCompile(`^Failed (\S+) for (invalid user )?(.*?) from (\S+) port (\d+)`)
	reAccepted = regexp.MustCompile(`^Accepted (\S+) for (.*?) from (\S+) port (\d+)`)
	reInvalid  = regexp.MustCompile(`^Invalid user (.*?) from (\S+)(?: port (\d+))?`)
	reMaxAuth  = regexp.MustCompile(`^(?:error: )?maximum authentication attempts exceeded for (invalid user )?(.*?) from (\S+) port (\d+)`)
	rePreauth  = regexp.MustCompile(`^(?:Connection closed by|Disconnected from|Received disconnect from|Connection reset by)(?: (?:authenticating|invalid) user (.*?))? (\S+?)(?: port (\d+))?[: ].*\[preauth\]$`)
	reBanner   = regexp.MustCompile(`^banner exchange: Connection from (\S+) port (\d+)`)
)

func (p *Parser) Parse(r *model.RawRecord) ([]model.Event, error) {
	msg := r.Line
	t := r.Time
	if r.Meta["ident"] == "" { // syslog file line
		h, m, ok := syslog.Parse(r.Line, p.clock.Now())
		if !ok || !isSSHIdent(h.Ident) {
			return nil, nil
		}
		msg, t = m, h.Time
	}
	if t.IsZero() {
		t = p.clock.Now()
	}
	ev := model.Event{Time: t, Source: r.Source, Raw: r.Line, Fields: map[string]string{}}
	var ip string
	switch {
	case reFailed.MatchString(msg):
		m := reFailed.FindStringSubmatch(msg)
		ev.Kind, ev.User, ip = model.KindAuthFail, m[3], m[4]
		ev.Fields["method"], ev.Fields["port"] = m[1], m[5]
		if m[2] != "" {
			ev.Fields["invalid_user"] = "true"
		}
	case reAccepted.MatchString(msg):
		m := reAccepted.FindStringSubmatch(msg)
		ev.Kind, ev.User, ip = model.KindAuthOK, m[2], m[3]
		ev.Fields["method"], ev.Fields["port"] = m[1], m[4]
	case reInvalid.MatchString(msg):
		m := reInvalid.FindStringSubmatch(msg)
		ev.Kind, ev.User, ip = model.KindAuthInvalid, m[1], m[2]
		ev.Fields["port"] = m[3]
	case reMaxAuth.MatchString(msg):
		m := reMaxAuth.FindStringSubmatch(msg)
		ev.Kind, ev.User, ip = model.KindAuthFail, m[2], m[3]
		ev.Fields["reason"], ev.Fields["port"] = "max_auth_tries", m[4]
	case rePreauth.MatchString(msg):
		m := rePreauth.FindStringSubmatch(msg)
		ev.Kind, ev.User, ip = model.KindAuthPreauth, m[1], m[2]
		ev.Fields["port"] = m[3]
	case reBanner.MatchString(msg):
		m := reBanner.FindStringSubmatch(msg)
		ev.Kind, ip = model.KindAuthPreauth, m[1]
		ev.Fields["reason"], ev.Fields["port"] = "banner_exchange", m[2]
	default:
		return nil, nil
	}
	addr, err := netip.ParseAddr(strings.Trim(ip, "[]"))
	if err != nil {
		return nil, nil // not an IP (e.g. unix socket); ignore
	}
	ev.SrcIP = addr.Unmap()
	ev.ID = model.NewID(ev.Time)
	ev.Fields["service"] = "ssh"
	return []model.Event{ev}, nil
}
