//go:build linux

package fswatch

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// A file written or moved into a watched dir, or a dir made later, is
// reported once, when it is closed; the source never opens it.
func TestWatch(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "2026/11"), 0o755); err != nil {
		t.Fatal(err)
	}
	var n yaml.Node
	_ = yaml.Unmarshal([]byte("paths: ["+root+"]"), &n)
	s := &Source{}
	if err := s.Provision(context.Background(), module.Deps{}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []model.RawRecord
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- s.Run(ctx, func(r model.RawRecord) bool { mu.Lock(); got = append(got, r); mu.Unlock(); return true })
	}()
	time.Sleep(200 * time.Millisecond)
	write := func(p string) {
		if err := os.WriteFile(p, []byte("<?php eval($_POST['x']);"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "2026/11/a.php"))
	// A dir made and written into at once: its file is reported even if it
	// landed before the dir's watch.
	if err := os.Mkdir(filepath.Join(root, "new"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(root, "new/b.php"))
	tmp := filepath.Join(t.TempDir(), "c.php")
	write(tmp)
	if err := os.Rename(tmp, filepath.Join(root, "c.php")); err != nil {
		t.Skipf("rename across file systems: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		k := len(got)
		mu.Unlock()
		if k >= 3 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	want := map[string]string{filepath.Join(root, "2026/11/a.php"): "written", filepath.Join(root, "new/b.php"): "written", filepath.Join(root, "c.php"): "moved"}
	seen := map[string]bool{}
	for _, r := range got {
		seen[r.Line] = true
	}
	if len(seen) != 3 || len(got) > 4 { // b.php may come twice: from the walk and from its close
		t.Fatalf("records: %+v", got)
	}
	for _, r := range got {
		if r.Tag != Tag || want[r.Line] != r.Meta["op"] {
			t.Errorf("record %+v", r)
		}
	}
}
