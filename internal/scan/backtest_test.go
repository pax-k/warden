package scan_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/packs"
	"github.com/pax-k/warden/internal/scan"
)

// broadPack is an operator's new pack whose rule also matches ordinary CMS
// code (base64_decode is everywhere in WordPress).
const broadPack = `pack: { id: broad, version: 1, mode: monitor }
yara:
  author: someone
  license: MIT
  source: |
    rule decode_anything {
      meta:
        severity = "medium"
      strings:
        $a = "base64_decode"
      condition:
        $a
    }
`

// install loads the shipped pack, and the broad one when broad is set.
func install(t *testing.T, broad bool) {
	t.Helper()
	dir := t.TempDir()
	b, err := os.ReadFile("../../packs/yara-webshells.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "y.yaml"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if broad {
		if err := os.WriteFile(filepath.Join(dir, "z.yaml"), []byte(broadPack), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res := packs.Build([]string{dir}, nil, time.Now())
	if len(res.Errors) != 0 {
		t.Fatal(res.Errors)
	}
	res.InstallData()
}

// The backtest (I7b): a clean copy's hits go to Report.Clean, never to the
// hits; and after a rule change, hits on files unchanged since the last
// run are marked Unchanged.
func TestBacktestSignals(t *testing.T) {
	ctx := context.Background()
	root, clean := t.TempDir(), t.TempDir()
	for rel, body := range benign {
		write(t, root, rel, body)
		write(t, clean, rel, body)
	}
	write(t, clean, "wp-content/uploads/shell.php", webshell) // the snapshot is not clean after all
	opts := scan.Options{Roots: []string{root}, CleanRoots: []string{clean}, MaxFileSize: 1 << 20, FileTimeout: 5 * time.Second,
		Budget: time.Minute, CachePath: filepath.Join(t.TempDir(), "cache.json")}

	install(t, false)
	rep, err := scan.Run(ctx, opts, scan.Packs())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Hits) != 0 || rep.Files != len(benign) || rep.Clean == nil || rep.Clean.Files != len(benign)+1 {
		t.Fatalf("first run: %+v clean %+v", rep, rep.Clean)
	}
	if len(rep.Clean.Hits) != 2 || rep.Clean.Hits[0].Rule != "warden-webshells-php-eval-decoded-blob" { // the planted shell, two rules
		t.Fatalf("clean hits %+v", rep.Clean.Hits)
	}

	// A new pack: its hit on the unchanged CMS file comes from the rule
	// change alone; a file changed since is not marked.
	write(t, root, "readme.txt", "now with base64_decode too")
	install(t, true)
	rep, err = scan.Run(ctx, opts, scan.Packs())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, h := range rep.Hits {
		if h.Rule == "broad-decode-anything" {
			got[filepath.Base(h.Path)] = h.Unchanged
		}
	}
	if len(got) != 2 || !got["functions.php"] || got["readme.txt"] {
		t.Fatalf("unchanged marks %v (%+v)", got, rep.Hits)
	}
	if rep.Clean == nil || len(rep.Clean.Hits) != 4 { // broad on functions.php and shell.php, the two webshell rules on shell.php
		t.Fatalf("clean hits %+v", rep.Clean)
	}
	// Single paths from the queue scan no clean copy.
	opts.Files = []string{filepath.Join(root, "readme.txt")}
	if rep, err := scan.Run(ctx, opts, scan.Packs()); err != nil || rep.Clean != nil {
		t.Fatalf("queued run: %v %+v", err, rep.Clean)
	}
}
