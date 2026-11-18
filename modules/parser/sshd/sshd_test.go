package sshd

import (
	"context"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func TestParse(t *testing.T) {
	p := &Parser{}
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	if err := p.Provision(context.Background(), module.Deps{Clock: clock.NewFake(now)}, module.EmptyConfig{}); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		line, kind, user, ip string
	}{
		{"Nov 18 10:00:01 h sshd[1]: Failed password for root from 198.51.100.23 port 40001 ssh2", model.KindAuthFail, "root", "198.51.100.23"},
		{"Nov 18 10:00:01 h sshd[1]: Failed password for invalid user admin from 203.0.113.5 port 1 ssh2", model.KindAuthFail, "admin", "203.0.113.5"},
		{"Nov 18 10:00:01 h sshd[1]: Failed publickey for git from 2001:db8::1 port 1 ssh2: RSA SHA256:x", model.KindAuthFail, "git", "2001:db8::1"},
		{"Nov 18 10:00:01 h sshd[1]: Accepted publickey for deploy from 192.0.2.10 port 5 ssh2: ED25519 SHA256:abc", model.KindAuthOK, "deploy", "192.0.2.10"},
		{"Nov 18 10:00:01 h sshd[1]: Invalid user oracle from 203.0.113.50 port 51001", model.KindAuthInvalid, "oracle", "203.0.113.50"},
		{"Nov 18 10:00:01 h sshd[1]: Connection closed by authenticating user root 198.51.100.23 port 40002 [preauth]", model.KindAuthPreauth, "root", "198.51.100.23"},
		{"Nov 18 10:00:01 h sshd[1]: Received disconnect from 198.51.100.23 port 40002:11: Bye Bye [preauth]", model.KindAuthPreauth, "", "198.51.100.23"},
		{"Nov 18 10:00:01 h sshd[1]: Connection closed by 198.51.100.23 port 40002 [preauth]", model.KindAuthPreauth, "", "198.51.100.23"},
		{"2026-11-18T10:00:01.123456+00:00 h sshd-session[1]: Failed password for root from 198.51.100.23 port 40001 ssh2", model.KindAuthFail, "root", "198.51.100.23"},
		{"Nov 18 10:00:01 h sshd[1]: banner exchange: Connection from 198.51.100.1 port 41000: invalid format", model.KindAuthPreauth, "", "198.51.100.1"},
	}
	for _, tt := range tests {
		evs, err := p.Parse(&model.RawRecord{Line: tt.line, Tag: "sshd"})
		if err != nil || len(evs) != 1 {
			t.Fatalf("%q: got %d events, err %v", tt.line, len(evs), err)
		}
		e := evs[0]
		if e.Kind != tt.kind || e.User != tt.user || e.SrcIP.String() != tt.ip {
			t.Errorf("%q: got kind=%s user=%q ip=%s", tt.line, e.Kind, e.User, e.SrcIP)
		}
		if e.Time.Year() != 2026 || e.Time.Month() != 11 {
			t.Errorf("%q: bad time %s", tt.line, e.Time)
		}
	}

	for _, ignored := range []string{
		"Nov 18 10:03:00 h CRON[1]: pam_unix(cron:session): session opened for user root",
		"Nov 18 10:03:00 h sshd[1]: Server listening on 0.0.0.0 port 22.",
		"garbage",
	} {
		if evs, _ := p.Parse(&model.RawRecord{Line: ignored, Tag: "sshd"}); len(evs) != 0 {
			t.Errorf("%q should be ignored", ignored)
		}
	}

	// journald record: message only, time from source
	jt := time.Date(2026, 11, 18, 9, 0, 0, 0, time.UTC)
	evs, _ := p.Parse(&model.RawRecord{Line: "Failed password for root from 198.51.100.23 port 1 ssh2", Time: jt, Meta: map[string]string{"ident": "sshd-session"}})
	if len(evs) != 1 || !evs[0].Time.Equal(jt) {
		t.Fatalf("journald record not parsed: %+v", evs)
	}
}

// sshd logs the client's user name verbatim, spaces included. A user name
// that contains another "<address> port <n>" must never get that address
// blamed: such lines are dropped and counted.
func TestHostileUserNames(t *testing.T) {
	var counted []string
	p := &Parser{}
	deps := module.Deps{
		Clock: clock.NewFake(time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)),
		Count: func(name string, _ uint64) { counted = append(counted, name) },
	}
	if err := p.Provision(context.Background(), deps, module.EmptyConfig{}); err != nil {
		t.Fatal(err)
	}
	const victim = "203.0.113.7"
	for _, msg := range []string{
		"Failed password for invalid user x from 203.0.113.7 port 22 from 198.51.100.9 port 5555 ssh2",
		"Failed password for x from 203.0.113.7 port 22 from 198.51.100.9 port 5555 ssh2",
		"Invalid user x from 203.0.113.7 port 1 from 198.51.100.9 port 5555",
		"Connection closed by invalid user x 203.0.113.7 port 1 198.51.100.9 port 5555 [preauth]",
		"Disconnected from invalid user x 203.0.113.7 port 1 198.51.100.9 port 5555 [preauth]",
		"maximum authentication attempts exceeded for invalid user x from 203.0.113.7 port 1 from 198.51.100.9 port 5555 ssh2 [preauth]",
		"Accepted publickey for x from 203.0.113.7 port 22 from 198.51.100.9 port 5555 ssh2: RSA SHA256:x",
		// A certificate key ID is also client text.
		"Failed publickey for root from 198.51.100.9 port 5555 ssh2: RSA-CERT SHA256:x ID y from 203.0.113.7 port 22 (serial 1) CA RSA SHA256:z",
		"Failed password for [preauth] x 2001:db8::7 port 22 from 198.51.100.9 port 5555 ssh2",
	} {
		evs, err := p.Parse(&model.RawRecord{Line: msg, Meta: map[string]string{"ident": "sshd"}})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range evs {
			if e.SrcIP.String() == victim || e.SrcIP.String() == "2001:db8::7" {
				t.Errorf("%q blamed %s", msg, e.SrcIP)
			}
		}
		if len(evs) != 0 {
			t.Errorf("%q: ambiguous line produced %d events", msg, len(evs))
		}
	}
	if len(counted) != 9 {
		t.Fatalf("counted %d ambiguous lines, want 9: %v", len(counted), counted)
	}
	// Ordinary lines with odd but harmless user names still parse, and a
	// line with one real "<address> port <n>" names that address.
	for msg, ip := range map[string]string{
		"Invalid user x from 203.0.113.7 from 198.51.100.9 port 5555":             "198.51.100.9",
		"Failed password for invalid user from from 198.51.100.9 port 5555 ssh2": "198.51.100.9",
		"Invalid user port 22 from 198.51.100.9 port 5555":                         "198.51.100.9",
		"Failed password for invalid user a b c from 198.51.100.9 port 5555 ssh2":  "198.51.100.9",
	} {
		evs, _ := p.Parse(&model.RawRecord{Line: msg, Meta: map[string]string{"ident": "sshd"}})
		if len(evs) != 1 || evs[0].SrcIP.String() != ip {
			t.Errorf("%q: got %+v", msg, evs)
		}
	}
}

// journald: SYSLOG_IDENTIFIER is set by the client (`logger -t sshd`); only
// a record whose trusted _COMM/_UID say sshd running as root counts.
func TestJournaldTrustedFields(t *testing.T) {
	p := &Parser{}
	if err := p.Provision(context.Background(), module.Deps{Clock: clock.NewFake(time.Now())}, module.EmptyConfig{}); err != nil {
		t.Fatal(err)
	}
	line := "Failed password for root from 198.51.100.23 port 1 ssh2"
	for _, tt := range []struct {
		meta map[string]string
		want int
	}{
		{map[string]string{"ident": "sshd", "comm": "sshd-session", "uid": "0"}, 1},
		{map[string]string{"ident": "sshd", "comm": "sshd", "uid": "0"}, 1},
		{map[string]string{"ident": "sshd", "comm": "logger", "uid": "1000"}, 0},
		{map[string]string{"ident": "sshd", "comm": "sshd", "uid": "1000"}, 0}, // a user's own binary named sshd
		{map[string]string{"ident": "sshd", "comm": "", "uid": ""}, 0},
		{map[string]string{"ident": "sshd"}, 1}, // no trusted fields: older source or replay
	} {
		if evs, _ := p.Parse(&model.RawRecord{Line: line, Meta: tt.meta}); len(evs) != tt.want {
			t.Errorf("%v: got %d events, want %d", tt.meta, len(evs), tt.want)
		}
	}
}

func TestYearRollover(t *testing.T) {
	p := &Parser{}
	_ = p.Provision(context.Background(), module.Deps{Clock: clock.NewFake(time.Date(2027, 1, 1, 0, 5, 0, 0, time.UTC))}, module.EmptyConfig{})
	evs, _ := p.Parse(&model.RawRecord{Line: "Dec 31 23:59:00 h sshd[1]: Failed password for root from 198.51.100.23 port 1 ssh2", Tag: "sshd"})
	if len(evs) != 1 || evs[0].Time.Year() != 2026 {
		t.Fatalf("expected previous year, got %+v", evs)
	}
}
