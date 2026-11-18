//go:build unix

package file

import (
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/module"
)

// A line over maxLine is cut to maxLine and counted; the next line is read
// as usual.
func TestLongLineTruncatedAndCounted(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.log")
	appendTo(t, p, "")
	var n yaml.Node
	_ = yaml.Unmarshal([]byte("path: "+p+"\npoll: 20ms"), &n)
	var counted atomic.Int32
	deps := module.Deps{Name: "t", Log: slog.Default(), Count: func(string, uint64) { counted.Add(1) }}
	s := &Source{}
	if err := s.Provision(context.Background(), deps, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &collector{}
	go s.Run(ctx, c.emit)
	time.Sleep(100 * time.Millisecond)

	appendTo(t, p, strings.Repeat("x", 4*maxLine)+"\nnext\n")
	got := c.waitFor(t, 2)
	if len(got[0]) != maxLine || got[1] != "next" {
		t.Fatalf("got %d-byte line and %q", len(got[0]), got[1])
	}
	if counted.Load() != 1 {
		t.Fatalf("truncated lines counted %d times", counted.Load())
	}
}
