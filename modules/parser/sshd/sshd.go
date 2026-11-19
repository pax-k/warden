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

func init() {
	module.Register("parser.sshd", func() module.Module { return &Parser{} })
	module.DeclareSends("parser.sshd", module.SendsNothing, "")
}

// Parser handles records tagged "sshd" or journald records from sshd/sshd-session.
type Parser struct {
	tags  map[string]bool
	clock clock.Clock
	deps  module.Deps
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
	p.deps = d
	p.clock = d.Clock
	if p.clock == nil {
		p.clock = clock.Real{}
	}
	return nil
}

func isSSHIdent(s string) bool { return s == "sshd" || s == "sshd-session" }

// trustedSSHD reports whether a journald record really came from sshd. Any
// local user can set SYSLOG_IDENTIFIER (`logger -t sshd ...`), so the ident
// alone would let anyone on the host get an address banned. journald sets
// _COMM and _UID itself; the source passes them as "comm" and "uid". Records
// without them (older sources, replays) are judged by the ident as before.
func trustedSSHD(meta map[string]string) bool {
	comm, ok := meta["comm"]
	if !ok {
		return true
	}
	switch comm {
	case "sshd", "sshd-session", "sshd-auth":
	default:
		return false
	}
	return meta["uid"] == "0"
}

// Emits implements module.KindEmitter.
func (p *Parser) Emits() []string {
	return []string{model.KindAuthFail, model.KindAuthOK, model.KindAuthInvalid, model.KindAuthPreauth}
}

func (p *Parser) Accepts(r *model.RawRecord) bool {
	return p.tags[r.Tag] || isSSHIdent(r.Meta["ident"])
}

// ipPortRE finds every "<address> port <n>" in a message. sshd logs the
// client's chosen user name (and, for certificates, the key ID) verbatim,
// spaces included, so an attacker can write "x from 203.0.113.7 port 22" as
// a user name and make a naive parser blame 203.0.113.7. A real line names
// exactly one address; a line with more is ambiguous and dropped, never
// attributed. Dropping is safe: it only loses lines whose user name is
// garbage, and nobody can frame another address with them.
var ipPortRE = regexp.MustCompile(`(?:^|\s)\[?([0-9A-Fa-f:.]+)\]? port \d+\b`)

// portAddrs returns the addresses in msg that are followed by "port <n>".
func portAddrs(msg string) []netip.Addr {
	var out []netip.Addr
	for _, m := range ipPortRE.FindAllStringSubmatch(msg, -1) {
		if a, err := netip.ParseAddr(m[1]); err == nil {
			out = append(out, a)
		}
	}
	return out
}

var (
	reFailed   = regexp.MustCompile(`^Failed (\S+) for (invalid user )?(.*?) from (\S+) port (\d+)`)
	reAccepted = regexp.MustCompile(`^Accepted (\S+) for (.*?) from (\S+) port (\d+)`)
	reInvalid  = regexp.MustCompile(`^Invalid user (.*?) from (\S+)(?: port (\d+))?$`)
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
	} else if !trustedSSHD(r.Meta) {
		p.deps.Add(`warden_parser_untrusted_total{parser="sshd"}`, 1)
		return nil, nil
	}
	if t.IsZero() {
		t = p.clock.Now()
	}
	ev := model.Event{Time: t, Source: r.Source, Raw: r.Line, Fields: map[string]string{}}
	var ip string
	if m := reFailed.FindStringSubmatch(msg); m != nil {
		ev.Kind, ev.User, ip = model.KindAuthFail, m[3], m[4]
		ev.Fields["method"], ev.Fields["port"] = m[1], m[5]
		if m[2] != "" {
			ev.Fields["invalid_user"] = "true"
		}
	} else if m := reAccepted.FindStringSubmatch(msg); m != nil {
		ev.Kind, ev.User, ip = model.KindAuthOK, m[2], m[3]
		ev.Fields["method"], ev.Fields["port"] = m[1], m[4]
	} else if m := reInvalid.FindStringSubmatch(msg); m != nil {
		ev.Kind, ev.User, ip = model.KindAuthInvalid, m[1], m[2]
		ev.Fields["port"] = m[3]
	} else if m := reMaxAuth.FindStringSubmatch(msg); m != nil {
		ev.Kind, ev.User, ip = model.KindAuthFail, m[2], m[3]
		ev.Fields["reason"], ev.Fields["port"] = "max_auth_tries", m[4]
	} else if m := rePreauth.FindStringSubmatch(msg); m != nil {
		ev.Kind, ev.User, ip = model.KindAuthPreauth, m[1], m[2]
		ev.Fields["port"] = m[3]
	} else if m := reBanner.FindStringSubmatch(msg); m != nil {
		ev.Kind, ip = model.KindAuthPreauth, m[1]
		ev.Fields["reason"], ev.Fields["port"] = "banner_exchange", m[2]
	} else {
		return nil, nil
	}
	addr, err := netip.ParseAddr(strings.Trim(ip, "[]"))
	if err != nil {
		return nil, nil // not an IP (e.g. unix socket); ignore
	}
	// Exactly one "<address> port <n>", and it is the one we captured (or
	// none, for the old portless "Invalid user" form, anchored at the end).
	if found := portAddrs(msg); len(found) > 1 || (len(found) == 1 && found[0] != addr) {
		p.deps.Add(`warden_parser_ambiguous_total{parser="sshd"}`, 1)
		return nil, nil
	}
	ev.SrcIP = addr.Unmap()
	ev.ID = model.NewID(ev.Time)
	ev.Fields["service"] = "ssh"
	return []model.Event{ev}, nil
}
