package scan_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/packs"
	"github.com/pax-k/warden/internal/scan"
)

const fakeYR = `#!/bin/sh
case "$1" in
compile)
  for a in "$@"; do case "$a" in *.yar) f="${a#*:}"; grep -q BROKEN "$f" && { echo "error[E009]: unknown identifier" >&2; exit 1; } ;; esac; done
  while [ $# -gt 0 ]; do [ "$1" = -o ] && : > "$2"; shift; done
  ;;
scan)
  for a in "$@"; do last="$a"; done
  while read -r p; do
    case "$p" in *mutate*) echo changed >> "$p" ;; esac
    case "$p" in *flaky*) echo "error: can not scan $p: timeout" >&2; continue ;; esac
    grep -q EVIL "$p" && printf '{"path":"%s","rules":[{"identifier":"Evil_Rule","namespace":"p0"},{"identifier":"Other","namespace":"p9"}]}\n' "$p"
  done < "$last"
  ;;
esac
exit 0
`

// fakeYR stands in for the yr binary (above): compile fails on a source
// holding BROKEN; scan reads the --scan-list and reports Evil_Rule in
// namespace p0 (the first yr pack) for each file holding EVIL, changes a
// file named *mutate* under its feet, and fails on *flaky*.

func yrPacks(t *testing.T, extra ...string) []scan.Pack {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"yr.yaml": `pack: {id: curated, version: 1, mode: monitor}
yara:
  engine: yr
  author: Someone
  license: MIT
  source: |
    import "math"
    rule Evil_Rule { meta: author = "Jane" license = "DRL-1.1" condition: math.entropy(0, filesize) > 0 }
`,
		"own.yaml": `pack: {id: own, version: 1}
yara:
  author: warden
  license: MIT
  source: |
    rule own_marker { strings: $a = "OWNMARK" condition: $a }
`,
	}
	for i, e := range extra {
		files[filepath.Base(t.Name())+string(rune('a'+i))+".yaml"] = e
	}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res := packs.Build([]string{dir}, nil, time.Now())
	if len(res.Errors) != 0 {
		t.Fatal(res.Errors)
	}
	res.InstallData()
	return scan.Packs()
}

func fakeBinary(t *testing.T) (path, sum string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs /bin/sh")
	}
	path = filepath.Join(t.TempDir(), "yr")
	if err := os.WriteFile(path, []byte(fakeYR), 0o755); err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256([]byte(fakeYR))
	return path, hex.EncodeToString(s[:])
}

func TestYREngine(t *testing.T) {
	ps := yrPacks(t)
	bin, sum := fakeBinary(t)
	root := t.TempDir()
	write(t, root, "a/evil.php", "EVIL and OWNMARK")
	write(t, root, "b/fine.php", "nothing here")
	cache := filepath.Join(t.TempDir(), "cache.json")
	opts := scan.Options{Roots: []string{root}, MaxFileSize: 1 << 20, FileTimeout: 2 * time.Second, Budget: time.Minute, CachePath: cache}
	ctx := context.Background()

	// Without scan.yr the yr pack is named, not dropped, and yargo runs.
	rep, err := scan.Run(ctx, opts, ps)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rep.NotRun["curated"], "scan.yr is not set") || len(rep.Hits) != 1 || rep.Hits[0].Rule != "own-own-marker" {
		t.Fatalf("no yr: %+v", rep)
	}

	// A wrong checksum: yr is refused before it runs.
	opts.YR = &scan.YR{Path: bin, SHA256: strings.Repeat("0", 64), Dir: filepath.Join(t.TempDir(), "yr")}
	rep, err = scan.Run(ctx, opts, ps)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rep.NotRun["curated"], "refused, yr is not run") || len(rep.Hits) != 1 || rep.Cached != 2 {
		t.Fatalf("wrong sha256: %+v", rep)
	}
	if _, err := os.Stat(filepath.Join(opts.YR.Dir, "yr")); err == nil {
		t.Fatal("the refused binary was copied")
	}

	// The pinned binary: the yr pack runs, every file is read again (the
	// rules changed), and only its own namespaces map to rule ids.
	opts.YR.SHA256 = strings.ToUpper(sum)
	rep, err = scan.Run(ctx, opts, ps)
	if err != nil {
		t.Fatal(err)
	}
	var rules []string
	for _, h := range rep.Hits {
		rules = append(rules, h.Rule)
	}
	if len(rep.NotRun) != 0 || rep.Scanned != 2 || strings.Join(rules, ",") != "curated-evil-rule,own-own-marker" || rep.Errors != 0 {
		t.Fatalf("yr: %+v", rep)
	}
	r, ok := scan.Lookup("curated-evil-rule")
	if !ok || r.Author != "Jane" || r.License != "DRL-1.1" {
		t.Fatalf("rule %+v", r)
	}
	var left []string
	if ents, _ := os.ReadDir(opts.YR.Dir); ents != nil {
		for _, e := range ents {
			left = append(left, e.Name())
		}
	}
	if strings.Join(left, ",") != "compiled.json,rules.yarc,yr" {
		t.Fatalf("work dir keeps %v", left)
	}
	// The next run reuses the copy and the compiled rules (rules.yarc is
	// not written again).
	marker := filepath.Join(opts.YR.Dir, "rules.yarc")
	before, _ := os.Stat(marker)
	// Same rules, same binary: from the cache.
	if rep, _ = scan.Run(ctx, opts, ps); rep.Cached != 2 || len(rep.Hits) != 2 || len(rep.NotRun) != 0 {
		t.Fatalf("cached: %+v", rep)
	}
	if after, _ := os.Stat(marker); !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("recompiled although nothing changed")
	}
	// A file that changes after it was read loses yr's hits and is read
	// again next run; a file yr names in an error is not scanned by it.
	write(t, root, "c/mutate-evil.php", "EVIL")
	write(t, root, "d/flaky-evil.php", "EVIL")
	rep, _ = scan.Run(ctx, opts, ps)
	if rep.Scanned != 2 || rep.Errors != 2 || len(rep.Hits) != 2 {
		t.Fatalf("changed and failed files: %+v", rep)
	}
	if rep, _ = scan.Run(ctx, opts, ps); rep.Scanned != 2 || rep.Cached != 2 {
		t.Fatalf("they are read again: %+v", rep)
	}

	// A relative root (warden scan ./site): yr runs in its work dir, so the
	// list it gets is absolute, and hits map back to the walked paths.
	t.Chdir(root)
	rel := scan.Options{Roots: []string{"a"}, MaxFileSize: 1 << 20, FileTimeout: 2 * time.Second, Budget: time.Minute,
		YR: &scan.YR{Path: bin, SHA256: sum}}
	rep, err = scan.Run(ctx, rel, ps)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, h := range rep.Hits {
		got = append(got, h.Rule+" "+h.Path)
	}
	if rep.Errors != 0 || strings.Join(got, ",") != "curated-evil-rule a/evil.php,own-own-marker a/evil.php" {
		t.Fatalf("relative: %v %+v", got, rep)
	}
}

func TestYRCompileFailure(t *testing.T) {
	ps := yrPacks(t, `pack: {id: broken, version: 1}
yara:
  engine: yr
  author: x
  license: MIT
  source: |
    rule BROKEN { condition: nope }
`)
	bin, sum := fakeBinary(t)
	root := t.TempDir()
	write(t, root, "evil.php", "EVIL")
	rep, err := scan.Run(context.Background(), scan.Options{Roots: []string{root}, MaxFileSize: 1 << 20, FileTimeout: time.Second, Budget: time.Minute,
		YR: &scan.YR{Path: bin, SHA256: sum}}, ps)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rep.NotRun["broken"], "E009") || rep.NotRun["curated"] != "" {
		t.Fatalf("%+v", rep.NotRun)
	}
	// The curated pack is p1 here (the broken one is p0), so the fake's
	// p0 hit maps to nothing.
	for _, h := range rep.Hits {
		if strings.HasPrefix(h.Rule, "broken") {
			t.Fatalf("hit from a pack that did not compile: %+v", h)
		}
	}
}

func TestYRPackRules(t *testing.T) {
	for name, body := range map[string]string{
		"tests": `pack: {id: t1, version: 1}
yara: {engine: yr, author: a, license: MIT, source: "rule a { condition: true }", tests: [{name: x, content: y}]}`,
		"engine": `pack: {id: t2, version: 1}
yara: {engine: yara, author: a, license: MIT, source: "rule a { condition: true }"}`,
		"include": `pack: {id: t3, version: 1}
yara: {engine: yr, author: a, license: MIT, source: "include \"x\"\nrule a { condition: true }"}`,
	} {
		f := filepath.Join(t.TempDir(), "p.yaml")
		if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := packs.LoadAny(f); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}
