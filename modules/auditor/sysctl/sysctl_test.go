package sysctl

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
