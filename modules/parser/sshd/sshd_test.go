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

func TestYearRollover(t *testing.T) {
	p := &Parser{}
	_ = p.Provision(context.Background(), module.Deps{Clock: clock.NewFake(time.Date(2027, 1, 1, 0, 5, 0, 0, time.UTC))}, module.EmptyConfig{})
	evs, _ := p.Parse(&model.RawRecord{Line: "Dec 31 23:59:00 h sshd[1]: Failed password for root from 198.51.100.23 port 1 ssh2", Tag: "sshd"})
	if len(evs) != 1 || evs[0].Time.Year() != 2026 {
		t.Fatalf("expected previous year, got %+v", evs)
	}
}
