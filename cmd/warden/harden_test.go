package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/harden"
)

// The F1 proof: on a fixture tree the plan shows both diffs, lists
// PasswordAuthentication as risky and the earlier drop-in's key as
// overridden, and writes nothing but the plan file.
func TestHardenPlanFixture(t *testing.T) {
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS("../../testdata/harden")); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, root)
	noConfig := func() (*config.Config, error) { return nil, os.ErrNotExist }
	out := filepath.Join(t.TempDir(), "plan.json")
	cfg := ""
	c := hardenCmd(noConfig, &cfg)
	var buf bytes.Buffer
	c.SetOut(&buf)
	c.SetArgs([]string{"plan", "--root", root, "-o", out})
	if err := c.Execute(); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	for _, want := range []string{
		"apply       auditor.sshd/x11-forwarding",
		"risky       auditor.sshd/password-auth",
		"overridden  auditor.sshd/max-auth-tries",
		"00-local.conf",
		"+++ b" + harden.SSHDDropIn, "+X11Forwarding no",
		"+++ b" + harden.SysctlFile, "+kernel.randomize_va_space = 2",
		"Nothing was changed",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "+MaxAuthTries") || strings.Contains(text, "+PasswordAuthentication") {
		t.Errorf("an overridden or risky fix is in the diff:\n%s", text)
	}
	if after := snapshot(t, root); after != before {
		t.Fatalf("plan changed the tree:\n%s\n---\n%s", before, after)
	}
	var p harden.Plan
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &p); err != nil || len(p.Sources) == 0 {
		t.Fatalf("plan file: %v %s", err, b)
	}
}

func snapshot(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, _ := d.Info()
		b.WriteString(p + " " + info.Mode().String() + " " + info.ModTime().String() + "\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}
