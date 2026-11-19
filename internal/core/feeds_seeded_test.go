package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/intel"
)

// TestSeededFeedSync times a feed sync of an unchanged 100k-prefix list in
// monitor mode, the work done every five minutes. Part of the T1 proof; runs
// only with WARDEN_SEEDED=1.
func TestSeededFeedSync(t *testing.T) {
	if os.Getenv("WARDEN_SEEDED") == "" {
		t.Skip("set WARDEN_SEEDED=1 to run")
	}
	ctx := context.Background()
	dir := t.TempDir()
	src := filepath.Join(dir, "feed.txt")
	var b strings.Builder
	for i := range 100_000 {
		j := 2 * i // every other /24, so the list does not merge into fewer prefixes
		fmt.Fprintf(&b, "%d.%d.%d.0/24\n", 11+j/65536, (j/256)%256, j%256)
	}
	if err := os.WriteFile(src, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	lists := []intel.List{{Name: "big", URL: "file://" + src, BlockSet: true, MaxBytes: 64 << 20}}
	intelDir := filepath.Join(dir, "intel")
	if r := intel.Update(ctx, nil, intelDir, lists, time.Now(), true); r[0].Err != nil {
		t.Fatal(r[0].Err)
	}
	e, _, _ := newTestEngine(t, strings.Replace(cfgYAML, "policy:\n  mode: enforce", `enrichers:
  - module: enricher.iplist
    config:
      dir: `+intelDir+`
      lists: [{name: big, url: "file://`+src+`", block_set: true, max_bytes: 67108864}]
policy:
  mode: enforce`, 1))
	e.syncFeeds(ctx) // first sync parses the list either way
	const n = 5
	start := time.Now()
	for range n {
		e.syncFeeds(ctx)
	}
	if f := e.Feeds(); len(f) != 1 || f[0].Listed != 100_000 {
		t.Fatalf("feeds: %+v", f)
	}
	t.Logf("feed sync, unchanged 100k-prefix list: %.1f ms/op", float64(time.Since(start).Microseconds())/1000/n)
}
