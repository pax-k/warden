//go:build unix

package file

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

type collector struct {
	mu    sync.Mutex
	lines []string
}

func (c *collector) emit(r model.RawRecord) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines = append(c.lines, r.Line)
	return true
}

func (c *collector) waitFor(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		if len(c.lines) >= n {
			out := append([]string{}, c.lines...)
			c.mu.Unlock()
			return out
		}
		c.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	t.Fatalf("timed out waiting for %d lines, got %v", n, c.lines)
	return nil
}

func appendTo(t *testing.T, p, s string) {
	t.Helper()
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func TestTailRotateTruncate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.log")
	appendTo(t, p, "old line\n") // before start: skipped (start_at: end)

	var n yaml.Node
	_ = yaml.Unmarshal([]byte("path: "+p+"\npoll: 20ms"), &n)
	s := &Source{}
	if err := s.Provision(context.Background(), module.Deps{Name: "t", Log: slog.Default()}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &collector{}
	go s.Run(ctx, c.emit)
	time.Sleep(100 * time.Millisecond)

	appendTo(t, p, "a\nb")
	time.Sleep(60 * time.Millisecond)
	appendTo(t, p, "c\n") // completes the partial line "bc"
	c.waitFor(t, 2)

	// rotate: rename + create new file
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, p+".1", "late write to old\n")
	appendTo(t, p, "new file\n")
	got := c.waitFor(t, 4)

	// truncate (copytruncate style)
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	appendTo(t, p, "after truncate\n")
	got = c.waitFor(t, 5)

	want := []string{"a", "bc", "late write to old", "new file", "after truncate"}
	for i, w := range want {
		if got[i] != w {
			t.Fatalf("line %d = %q, want %q (all: %q)", i, got[i], w, got)
		}
	}
}
