//go:build unix

package journald

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

type memState struct {
	mu sync.Mutex
	m  map[string]string
}

func (s *memState) GetState(_ context.Context, k string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[k]
	return v, ok, nil
}

func (s *memState) SetState(_ context.Context, k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = v
	return nil
}

// fakeJournalctl records its arguments and prints two entries, one with a
// byte-array MESSAGE (how journald encodes non-UTF-8 data).
const fakeJournalctl = `#!/bin/sh
echo "$@" >> "$(dirname "$0")/args"
cat <<'JSON'
{"__CURSOR":"s=1;i=1","__REALTIME_TIMESTAMP":"1763460001000000","SYSLOG_IDENTIFIER":"sshd","_SYSTEMD_UNIT":"ssh.service","_PID":"42","MESSAGE":"Failed password for root from 198.51.100.23 port 1 ssh2"}
not json
{"__CURSOR":"s=1;i=2","__REALTIME_TIMESTAMP":"1763460002000000","SYSLOG_IDENTIFIER":"sshd-session","MESSAGE":[73,110,118,97,108,105,100,32,117,115,101,114,32,120]}
JSON
exec sleep 30
`

func TestFollow(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "journalctl")
	if err := os.WriteFile(bin, []byte(fakeJournalctl), 0o755); err != nil {
		t.Fatal(err)
	}
	var n yaml.Node
	_ = yaml.Unmarshal([]byte("journalctl: "+bin+"\nidentifiers: [sshd, sshd-session]\nunits: [ssh.service]"), &n)
	st := &memState{m: map[string]string{}}
	s := &Source{}
	if err := s.Provision(context.Background(), module.Deps{Name: "j", Log: slog.Default(), State: st}, n.Content[0]); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	var got []model.RawRecord
	done := make(chan struct{})
	go func() {
		_ = s.Run(ctx, func(r model.RawRecord) bool {
			mu.Lock()
			got = append(got, r)
			mu.Unlock()
			return true
		})
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done

	if len(got) != 2 {
		t.Fatalf("want 2 records (bad JSON skipped), got %d: %+v", len(got), got)
	}
	if got[0].Meta["ident"] != "sshd" || got[0].Meta["unit"] != "ssh.service" || !strings.HasPrefix(got[0].Line, "Failed password") {
		t.Fatalf("record 0: %+v", got[0])
	}
	if want := time.UnixMicro(1763460001000000).UTC(); !got[0].Time.Equal(want) {
		t.Fatalf("time %s, want %s", got[0].Time, want)
	}
	if got[1].Line != "Invalid user x" || got[1].Meta["ident"] != "sshd-session" {
		t.Fatalf("byte-array MESSAGE not decoded: %+v", got[1])
	}
	if c, _, _ := st.GetState(context.Background(), "source.journald:j"); c != "s=1;i=2" {
		t.Fatalf("cursor not saved on shutdown, got %q", c)
	}
	args, _ := os.ReadFile(filepath.Join(dir, "args"))
	for _, want := range []string{"-o json", "--since=now", "-u ssh.service", "-t sshd", "-t sshd-session"} {
		if !strings.Contains(string(args), want) {
			t.Errorf("journalctl args %q missing %q", args, want)
		}
	}
}

func TestResumeFromCursor(t *testing.T) {
	s := &Source{}
	if got := strings.Join(s.args("s=1;i=2"), " "); !strings.Contains(got, "--after-cursor=s=1;i=2") || strings.Contains(got, "--since") {
		t.Fatalf("resume args: %s", got)
	}
}
