package scan_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/packs"
	"github.com/pax-k/warden/internal/scan"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
)

// loadShipped installs packs/yara-webshells.yaml as the only active pack.
func loadShipped(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	b, err := os.ReadFile("../../packs/yara-webshells.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "y.yaml"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	res := packs.Build([]string{dir}, nil, time.Now())
	if len(res.Errors) != 0 {
		t.Fatal(res.Errors)
	}
	res.InstallData()
	if res.Modes["warden-webshells-php-eval-request-input"] != packs.ModeMonitor {
		t.Fatalf("the shipped pack must start in monitor: %v", res.Modes)
	}
}

const webshell = `<?php if(isset($_POST['c'])){ eval(base64_decode($_POST['c'])); } ?>`

// Benign code a CMS has: base64_decode, eval-like names, $_POST handling.
var benign = map[string]string{
	"wp-includes/functions.php": `<?php
function wp_decode($s) { return base64_decode( $s ); }
$data = json_decode( wp_unslash( $_POST['data'] ), true );
$x = maybe_unserialize( get_option( 'eval_settings' ) );
// Do not use eval( $_POST ) here.
`,
	"wp-content/plugins/a/a.js": `const evaluate = (x) => x; window.eval2 = evaluate;`,
	"readme.txt":                "stratum is a word; so is xmrig in a changelog without a pool url",
}

func write(t *testing.T, root, rel, body string) string {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunShippedPack(t *testing.T) {
	loadShipped(t)
	root := t.TempDir()
	for rel, body := range benign {
		write(t, root, rel, body)
	}
	opts := scan.Options{Roots: []string{root}, MaxFileSize: 1 << 20, FileTimeout: 5 * time.Second, Budget: time.Minute,
		CachePath: filepath.Join(t.TempDir(), "cache.json")}
	ctx := context.Background()

	rep, err := scan.Run(ctx, opts, scan.Packs())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Hits) != 0 || rep.Scanned != len(benign) {
		t.Fatalf("a clean tree: %+v", rep)
	}

	shell := write(t, root, "wp-content/uploads/2026/11/cache.php", webshell)
	write(t, root, "big.bin", strings.Repeat("x", 2<<20))
	if err := os.Symlink(shell, filepath.Join(root, "link.php")); err != nil {
		t.Fatal(err)
	}
	rep, err = scan.Run(ctx, opts, scan.Packs())
	if err != nil {
		t.Fatal(err)
	}
	var rules []string
	for _, h := range rep.Hits {
		if h.Path != shell || !h.New || len(h.SHA256) != 64 {
			t.Fatalf("hit: %+v", h)
		}
		rules = append(rules, h.Rule)
	}
	if !slices.Equal(rules, []string{"warden-webshells-php-eval-decoded-blob", "warden-webshells-php-eval-request-input"}) {
		t.Fatalf("rules: %v", rules)
	}
	// Only the new file is read; the big one is skipped; the symlink is not followed.
	if rep.Scanned != 1 || rep.Cached != len(benign) || rep.Skipped != 1 || rep.Files != len(benign)+2 {
		t.Fatalf("second run counts: %+v", rep)
	}

	r, ok := scan.Lookup("warden-webshells-php-eval-request-input")
	if !ok || r.Author != "warden" || r.License != "Apache-2.0" || r.Severity != model.SevHigh || r.Pack != "warden-webshells" {
		t.Fatalf("rule metadata: %+v %v", r, ok)
	}

	// A third run reads nothing and still reports the cached hits, not as new.
	rep, err = scan.Run(ctx, opts, scan.Packs())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Scanned != 0 || len(rep.Hits) != 2 || rep.Hits[0].New {
		t.Fatalf("third run: %+v", rep)
	}
	// A touched file is read again; same content, so its hits are not new.
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(shell, later, later); err != nil {
		t.Fatal(err)
	}
	if rep, _ = scan.Run(ctx, opts, scan.Packs()); rep.Scanned != 1 || len(rep.Hits) != 2 || rep.Hits[0].New {
		t.Fatalf("after a touch: %+v", rep)
	}

	// An edit hidden with the old size and mtime (touch -r) is still read:
	// ctime changed.
	clean := filepath.Join(root, "wp-includes/functions.php")
	fi, _ := os.Stat(clean)
	body := `<?php shell_exec($_GET["c"]);`
	body += strings.Repeat(" ", int(fi.Size())-len(body))
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(clean, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(clean, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	rep, _ = scan.Run(ctx, opts, scan.Packs())
	var hidden bool
	for _, h := range rep.Hits {
		hidden = hidden || (h.Path == clean && h.Rule == "warden-webshells-php-exec-request-input" && h.New)
	}
	if !hidden || rep.Scanned != 1 {
		t.Fatalf("an edit with the mtime set back: %+v", rep)
	}
}

// A root that is a symlink is walked; paths stay under the root as given.
func TestSymlinkRoot(t *testing.T) {
	loadShipped(t)
	real := t.TempDir()
	shell := write(t, real, "up/x.php", webshell)
	link := filepath.Join(t.TempDir(), "www")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	rep, err := scan.Run(context.Background(), scan.Options{Roots: []string{link}, MaxFileSize: 1 << 20, FileTimeout: time.Second, Budget: time.Minute}, scan.Packs())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Hits) != 2 || rep.Hits[0].Path != filepath.Join(link, "up/x.php") || !scan.UnderRoot(rep.Hits[0].Path, []string{link}) {
		t.Fatalf("symlinked root (%s): %+v", shell, rep)
	}
}

func TestBudget(t *testing.T) {
	loadShipped(t)
	root := t.TempDir()
	for i := range 5 {
		write(t, root, string(rune('a'+i))+".php", "<?php echo 1;")
	}
	clk := clock.NewFake(time.Date(2026, 11, 19, 3, 0, 0, 0, time.UTC))
	n := 0
	opts := scan.Options{Roots: []string{root}, MaxFileSize: 1 << 20, FileTimeout: time.Second, Budget: time.Minute, Clock: tick{clk, &n}}
	ctx := context.Background()
	shell := write(t, root, "z.php", webshell) // walked last
	full := opts
	full.Budget, full.Clock = time.Hour, nil
	full.CachePath = filepath.Join(t.TempDir(), "c.json")
	if rep, err := scan.Run(ctx, full, scan.Packs()); err != nil || len(rep.Hits) != 2 {
		t.Fatalf("full run: %+v %v", rep, err)
	}
	// Change the files the budget reaches first, so the walk spends it there.
	for i := range 5 {
		write(t, root, string(rune('a'+i))+".php", "<?php echo 2;")
	}
	opts.CachePath = full.CachePath
	rep, err := scan.Run(ctx, opts, scan.Packs())
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Partial || rep.Scanned >= 5 {
		t.Fatalf("budget: %+v", rep)
	}
	// The shell the walk did not reach is still reported, from the cache.
	if len(rep.Hits) != 2 || rep.Hits[0].Path != shell || rep.Hits[0].New {
		t.Fatalf("hits of the files not reached: %+v", rep.Hits)
	}
}

// tick moves the fake clock 20s on every read, so the budget runs out
// part way through.
type tick struct {
	f *clock.Fake
	n *int
}

func (t tick) Now() time.Time { *t.n++; t.f.Advance(20 * time.Second); return t.f.Now() }

func TestCheck(t *testing.T) {
	ok := `rule a { meta: author = "x" license = "MIT" strings: $a = "abc" condition: $a }`
	if _, _, err := scan.Check(ok, "", ""); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ src, author, license, want string }{
		{`import "pe" rule a { condition: pe.is_pe }`, "me", "MIT", "outside"},
		{`rule a { strings: $a = "abc" condition: $a }`, "me", "", "author and a licence"},
		{`rule a { meta: severity = "loud" strings: $a = "abc" condition: $a }`, "me", "MIT", "severity"},
		{`rule a { strings: $a = "abc" condition: $a } rule A { strings: $a = "abd" condition: $a }`, "me", "MIT", "same rule id"},
		{`rule a { strings: $a = "abc" condition: $a`, "me", "MIT", "syntax"},
		{``, "me", "MIT", "empty"},
	} {
		if _, _, err := scan.Check(c.src, c.author, c.license); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %q", c.src, err, c.want)
		}
	}
}

// A yara pack is a data pack: promoting it changes its rules' mode though
// it compiles to no detector.
func TestPackParse(t *testing.T) {
	p, err := packs.Parse([]byte("pack: {id: yara-test, version: 1}\nyara:\n  author: me\n  license: MIT\n  source: |\n    rule My_Rule { strings: $a = \"abc\" condition: $a }\n"), "p.yaml", false)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.RuleIDs(); !slices.Equal(got, []string{"yara-test-my-rule"}) {
		t.Fatalf("rule ids: %v", got)
	}
	if _, err := packs.Parse([]byte("pack: {id: yara-test, version: 1}\nyara:\n  author: me\n  licence: MIT\n  source: x\n"), "p.yaml", false); err == nil || !strings.Contains(err.Error(), "licence") {
		t.Fatalf("unknown key: %v", err)
	}
}

// A section's own samples run on load: one that stops matching fails it.
func TestSamples(t *testing.T) {
	head := "pack: {id: yara-test, version: 1}\nyara:\n  author: me\n  license: MIT\n  source: |\n    rule r1 { strings: $a = \"abc\" condition: $a }\n  tests:\n"
	if _, err := packs.Parse([]byte(head+"    - {name: hit, content: xxabcxx, expect: [r1]}\n    - {name: miss, content: xyz, expect: []}\n"), "p.yaml", false); err != nil {
		t.Fatal(err)
	}
	if _, err := packs.Parse([]byte(head+"    - {name: wrong, content: xyz, expect: [r1]}\n"), "p.yaml", false); err == nil || !strings.Contains(err.Error(), `test "wrong": matched [], want [r1]`) {
		t.Fatalf("a failing sample: %v", err)
	}
}

func TestUnderRoot(t *testing.T) {
	roots := []string{"/var/www", "/tmp/"}
	for p, want := range map[string]bool{
		"/var/www/a.php": true, "/var/www": true, "/tmp/x": true, "/var/wwwx/a": false,
		"/var/www/../etc/passwd": false, "relative": false, "/etc/passwd": false,
	} {
		if got := scan.UnderRoot(p, roots); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
}

// Single paths from the queue: only they are read; the rest of the cache
// stays for the nightly run.
func TestRunFiles(t *testing.T) {
	loadShipped(t)
	root := t.TempDir()
	for rel, body := range benign {
		write(t, root, rel, body)
	}
	opts := scan.Options{Roots: []string{root}, MaxFileSize: 1 << 20, FileTimeout: time.Second, Budget: time.Minute, CachePath: filepath.Join(t.TempDir(), "c.json")}
	ctx := context.Background()
	if _, err := scan.Run(ctx, opts, scan.Packs()); err != nil {
		t.Fatal(err)
	}
	shell := write(t, root, "wp-content/uploads/new.php", webshell)
	single := opts
	single.Files = []string{shell, filepath.Join(root, "gone.php")}
	rep, err := scan.Run(ctx, single, scan.Packs())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Scanned != 1 || len(rep.Hits) != 2 || !rep.Hits[0].New || len(rep.Paths) != 2 {
		t.Fatalf("single paths: %+v", rep)
	}
	// The nightly run finds the benign files and the shell in the cache.
	rep, _ = scan.Run(ctx, opts, scan.Packs())
	if rep.Scanned != 0 || rep.Cached != len(benign)+1 || len(rep.Hits) != 2 || rep.Hits[0].New {
		t.Fatalf("after the single run: %+v", rep)
	}
}

func TestLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	unlock, ok, err := scan.Lock(p, true)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, ok, err := scan.Lock(p, false); ok || err != nil {
		t.Fatalf("taken twice: %v %v", ok, err)
	}
	unlock()
	if u, ok, err := scan.Lock(p, false); !ok || err != nil {
		t.Fatalf("after unlock: %v %v", ok, err)
	} else {
		u()
	}
}

// A pending draft runs next to the packs: its matches count toward its
// clean scan and are never hits.
func TestDraftCleanScan(t *testing.T) {
	loadShipped(t)
	root := t.TempDir()
	for rel, body := range benign {
		write(t, root, rel, body)
	}
	dp, err := scan.DraftPack(scan.Draft{ID: "01DRAFTID", Author: "chat", License: "MIT", Source: `rule wp_decode { strings: $a = "base64_decode" condition: $a }`})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := scan.Run(context.Background(), scan.Options{Roots: []string{root}, MaxFileSize: 1 << 20, FileTimeout: time.Second, Budget: time.Minute},
		append(scan.Packs(), dp))
	if err != nil {
		t.Fatal(err)
	}
	dr := rep.Drafts["01DRAFTID"]
	if len(rep.Hits) != 0 || dr == nil || dr.Matched != 1 || len(dr.Paths) != 1 || !strings.HasSuffix(dr.Paths[0], "functions.php") {
		t.Fatalf("report %+v, draft %+v", rep, dr)
	}
}
