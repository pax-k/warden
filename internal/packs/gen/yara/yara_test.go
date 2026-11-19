package yara

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/packs"
	"github.com/pax-k/warden/internal/scan"
)

func writeFile(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestGenerate(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "yara/backdoor/Linux.Backdoor.A.yara", `import "elf"
rule Linux_Backdoor_A { meta: author = "ReversingLabs" condition: elf.type == elf.ET_EXEC }
rule Linux_Backdoor_GPL { meta: license = "GPL-3.0" condition: true }
`)
	writeFile(t, dir, "yara/virus/Linux.Virus.B.yara", "import \"math\"\r\n"+`
private rule Helper { condition: filesize < 1MB }
rule Linux_Virus_B { condition: Helper and math.entropy(0, filesize) > 7 }
`)
	writeFile(t, dir, "yara/virus/Windows.Virus.C.yara", `rule Win_C { condition: true }`)

	b, st, err := Generate("reversinglabs", dir, "e0a0be54")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(st.Kept, ",") != "Linux_Backdoor_A,Linux_Virus_B" || st.Dropped["Linux_Backdoor_GPL"] != "licence GPL-3.0" {
		t.Fatalf("stats %+v", st)
	}
	s := string(b)
	for _, want := range []string{"import \"elf\"\n    import \"math\"\n", "private rule Helper", "mode: monitor", "engine: yr", "at commit e0a0be54"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, "Win_C") || strings.Contains(s, "GPL") {
		t.Fatalf("kept what it should not:\n%s", s)
	}
	p, err := packs.Parse(b, "rl.yaml", false)
	if err != nil {
		t.Fatal(err)
	}
	if ids := p.RuleIDs(); strings.Join(ids, ",") != "rl-linux-linux-backdoor-a,rl-linux-linux-virus-b" {
		t.Fatalf("rule ids %v", ids)
	}

	if _, _, err := Generate("nope", dir, "x"); err == nil {
		t.Fatal("an unknown source")
	}
	if _, _, err := Generate("bartblaze", dir, "x"); err == nil {
		t.Fatal("a missing file")
	}
	writeFile(t, dir, "yara/crime_crypto_miner.yar", `rule Other { condition: true }`)
	if _, _, err := Generate("signature-base", dir, "x"); err == nil || !strings.Contains(err.Error(), "no such file") && !strings.Contains(err.Error(), "is not in the file") {
		t.Fatalf("a listed rule that is missing: %v", err)
	}
}

// The vendored packs load, start in monitor, run with yr, and every rule
// has an author and a licence a finding can name.
func TestShippedPacks(t *testing.T) {
	files, _ := filepath.Glob("../../../../packs/yara-*.yaml")
	dir := t.TempDir()
	n := 0
	for _, f := range files {
		if filepath.Base(f) == "yara-webshells.yaml" {
			continue // warden's own, yargo
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(f)), b, 0o644); err != nil {
			t.Fatal(err)
		}
		n++
	}
	if n != len(Sources) {
		t.Fatalf("%d vendored packs, %d sources", n, len(Sources))
	}
	res := packs.Build([]string{dir}, nil, time.Now())
	if len(res.Errors) != 0 {
		t.Fatal(res.Errors)
	}
	res.InstallData()
	rules := scan.Rules()
	if len(rules) < 80 {
		t.Fatalf("%d rules", len(rules))
	}
	for _, r := range rules {
		if res.Modes[r.ID] != packs.ModeMonitor {
			t.Errorf("%s: mode %q, want monitor", r.ID, res.Modes[r.ID])
		}
		if r.Author == "" || r.License == "" {
			t.Errorf("%s: author %q licence %q", r.ID, r.Author, r.License)
		}
		if !strings.Contains(r.License, "MIT") && !strings.Contains(r.License, "Detection Rule License") && !strings.Contains(r.License, "Detection-Rule-License") {
			t.Errorf("%s: licence %q", r.ID, r.License)
		}
	}
	for _, p := range scan.Packs() {
		if p.Engine != scan.EngineYR {
			t.Errorf("%s: engine %q", p.ID, p.Engine)
		}
	}
}
