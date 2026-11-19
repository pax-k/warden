package sysctl

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pax-k/warden/pkg/model"
)

func TestFindingsCarryFixes(t *testing.T) {
	root := t.TempDir()
	set := func(key, v string) {
		p := filepath.Join(root, "sys", strings.ReplaceAll(key, ".", "/"))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	set("kernel.randomize_va_space", "0")
	set("kernel.unprivileged_bpf_disabled", "0")
	set("fs.protected_symlinks", "1")
	a := &Auditor{cfg: config{ProcRoot: root}}
	fs, err := a.Audit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Fatalf("findings %+v", fs)
	}
	for _, f := range fs {
		switch f.Fix.Key {
		case "kernel.randomize_va_space":
			if f.Fix.Value != "2" || f.Fix.Risk != "" || f.Fix.Kind != "sysctl" {
				t.Errorf("aslr fix %+v", f.Fix)
			}
		case "kernel.unprivileged_bpf_disabled":
			if f.Fix.Value != "1" || f.Fix.Risk == "" {
				t.Errorf("bpf fix must be risky: %+v", f.Fix)
			}
		default:
			t.Errorf("unexpected %+v", f)
		}
	}
}

// A title names the wanted value, so it never reads as if the current
// value gave what the check is for.
func TestTitleNamesTheWantedValue(t *testing.T) {
	for _, tc := range []struct {
		key, got, want string
	}{
		{"kernel.randomize_va_space", "0", "kernel.randomize_va_space = 0, want 2 (full ASLR)"},
		{"kernel.kptr_restrict", "0", "kernel.kptr_restrict = 0, want 1 or 2 (hide kernel pointers)"},
	} {
		i := slices.IndexFunc(Checks, func(c Check) bool { return c.Key == tc.key })
		if i < 0 {
			t.Fatalf("no check %s", tc.key)
		}
		if got := Title(Checks[i], tc.got); got != tc.want {
			t.Errorf("title %q, want %q", got, tc.want)
		}
	}
}

// warden's own file: a hand edit and a value the kernel no longer has.
func TestDrift(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "sys", "kernel", "randomize_va_space")
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	_ = os.WriteFile(p, []byte("2\n"), 0o644)
	lines := []string{"kernel.randomize_va_space = 2"}
	file := filepath.Join(root, "99-warden.conf")
	write := func(body []string) {
		b := "# Written by warden harden apply.\n" + model.HardenSumPrefix + model.HardenSum(lines) + "\n" + strings.Join(body, "\n") + "\n"
		if err := os.WriteFile(file, []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	a := &Auditor{cfg: config{ProcRoot: root}, wardenFile: file}
	ids := func() (out []string) {
		fs, _ := a.Audit(context.Background())
		for _, f := range fs {
			out = append(out, f.CheckID)
		}
		return out
	}
	write(lines)
	if got := ids(); len(got) != 0 {
		t.Fatalf("clean file: %v", got)
	}
	_ = os.WriteFile(p, []byte("0\n"), 0o644)
	if got := ids(); !slices.Contains(got, "warden-fix-lost") || slices.Contains(got, "warden-file-edited") {
		t.Fatalf("lost fix: %v", got)
	}
	write([]string{"kernel.randomize_va_space = 0"})
	if got := ids(); !slices.Contains(got, "warden-file-edited") {
		t.Fatalf("edited: %v", got)
	}
}
