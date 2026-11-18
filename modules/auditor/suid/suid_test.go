package suid

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func TestSUIDAndWorldWritable(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	etc := filepath.Join(root, "etc")
	tmp := filepath.Join(root, "tmp")
	for _, d := range []string{bin, etc, tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p string, mode os.FileMode) {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(bin, "sudo"), 0o755|os.ModeSetuid)     // known: ignored
	write(filepath.Join(bin, "backdoor"), 0o755|os.ModeSetuid) // unexpected
	write(filepath.Join(bin, "allowed"), 0o755|os.ModeSetgid)  // allowed via config
	write(filepath.Join(bin, "plain"), 0o755)                  // not suid
	write(filepath.Join(tmp, "sudo"), 0o755|os.ModeSetuid)     // a known name outside system dirs: a backdoor
	write(filepath.Join(etc, "shadow-ish"), 0o666)             // world-writable
	write(filepath.Join(etc, "fine"), 0o644)
	if fi, _ := os.Stat(filepath.Join(bin, "backdoor")); fi.Mode()&os.ModeSetuid == 0 {
		t.Skip("filesystem does not keep the setuid bit for this user")
	}

	cfg := "suid_paths: [" + bin + ", " + tmp + "]\nwritable_paths: [" + etc + "]\nallow: [allowed]\n"
	var n yaml.Node
	_ = yaml.Unmarshal([]byte(cfg), &n)
	a := &Auditor{sysDirs: []string{bin + "/"}}
	if err := a.Provision(context.Background(), module.Deps{}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	fs, err := a.Audit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]model.Severity{}
	for _, f := range fs {
		got[f.CheckID] = f.Severity
	}
	// setuid files under temp dirs are rated high; t.TempDir is under /tmp on Linux.
	suidSev := model.SevMedium
	if strings.HasPrefix(bin, "/tmp") {
		suidSev = model.SevHigh
	}
	want := map[string]model.Severity{
		"suid:" + filepath.Join(bin, "backdoor"):             suidSev,
		"suid:" + filepath.Join(tmp, "sudo"):                 suidSev,
		"world-writable:" + filepath.Join(etc, "shadow-ish"): model.SevHigh,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %s, want %s", k, got[k], v)
		}
	}
}

// A root that hits max_files says so, and does not use up the budget of the
// high-risk roots, which are scanned first.
func TestScanBudgetPerRoot(t *testing.T) {
	root := t.TempDir()
	big, tmp := filepath.Join(root, "usr"), filepath.Join(root, "tmp")
	for _, d := range []string{big, tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 20 {
		_ = os.WriteFile(filepath.Join(big, "f"+strconv.Itoa(i)), nil, 0o644)
	}
	bd := filepath.Join(tmp, "x")
	_ = os.WriteFile(bd, []byte("x"), 0o755)
	_ = os.Chmod(bd, 0o755|os.ModeSetuid)
	if fi, _ := os.Stat(bd); fi.Mode()&os.ModeSetuid == 0 {
		t.Skip("filesystem does not keep the setuid bit for this user")
	}
	var n yaml.Node
	_ = yaml.Unmarshal([]byte("suid_paths: ["+big+", "+tmp+"]\nwritable_paths: []\nmax_files: 5\n"), &n)
	a := &Auditor{sysDirs: []string{}}
	if err := a.Provision(context.Background(), module.Deps{}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	// The temp paths are not the real /tmp, so this checks the per-root
	// budget; the high-risk ordering is covered by highRisk itself.
	fs, _ := a.Audit(context.Background())
	got := map[string]bool{}
	for _, f := range fs {
		got[f.CheckID] = true
	}
	if !got["scan-incomplete:"+big] || !got["suid:"+bd] {
		t.Fatalf("findings: %v", got)
	}
}
