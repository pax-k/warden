// Package syslog splits classic syslog lines into header and message.
package syslog

import (
	"strings"
	"time"
)

// Header is the parsed prefix of a syslog line.
type Header struct {
	Time  time.Time
	Host  string
	Ident string // program name, e.g. "sshd"
	PID   string
}

// Parse handles both "Nov 18 10:00:01 host prog[pid]: msg" (BSD) and
// "2026-11-18T10:00:01.123+00:00 host prog[pid]: msg" (RFC3339, rsyslog/
// journald default on newer distros). now supplies the year for BSD stamps.
func Parse(line string, now time.Time) (Header, string, bool) {
	var h Header
	rest := line
	if len(line) > 0 && line[0] >= '0' && line[0] <= '9' {
		sp := strings.IndexByte(line, ' ')
		if sp < 0 {
			return h, "", false
		}
		t, err := time.Parse(time.RFC3339Nano, line[:sp])
		if err != nil {
			return h, "", false
		}
		h.Time, rest = t, line[sp+1:]
	} else {
		if len(line) < 16 {
			return h, "", false
		}
		t, err := time.ParseInLocation(time.Stamp, line[:15], now.Location())
		if err != nil {
			return h, "", false
		}
		t = t.AddDate(now.Year(), 0, 0)
		if t.Sub(now) > 24*time.Hour { // e.g. Dec log read in January
			t = t.AddDate(-1, 0, 0)
		}
		h.Time, rest = t, line[16:]
	}
	sp := strings.IndexByte(rest, ' ')
	if sp < 0 {
		return h, "", false
	}
	h.Host, rest = rest[:sp], rest[sp+1:]
	colon := strings.Index(rest, ": ")
	if colon < 0 {
		return h, "", false
	}
	tag, msg := rest[:colon], rest[colon+2:]
	if i := strings.IndexByte(tag, '['); i >= 0 && strings.HasSuffix(tag, "]") {
		h.Ident, h.PID = tag[:i], tag[i+1:len(tag)-1]
	} else {
		h.Ident = tag
	}
	return h, msg, true
}
