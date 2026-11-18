package packs

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

const goodPack = `
pack:
  id: foocms-cve
  version: 2
  description: FooCMS template injection
  references: [https://example.org/cve]
threshold:
  - id: foocms-render-probe
    match: { kind: http.req, path: "*/foo/render*" }
    group_by: src_ip
    count: 1
    window: 10m
    severity: high
    propose: { kind: block_ip }
pathprobe:
  - { contains: "{{constructor", weight: 3 }
`

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParse(t *testing.T) {
	p, err := Parse([]byte(goodPack), "x.yaml", false)
	if err != nil {
		t.Fatal(err)
	}
	if p.Meta.Mode != ModeMonitor {
		t.Fatalf("default mode should be monitor, got %q", p.Meta.Mode)
	}
	if got := strings.Join(p.RuleIDs(), ","); got != "foocms-render-probe,foocms-cve-path-probe" {
		t.Fatalf("rule ids: %s", got)
	}
	if p.Hash == "" {
		t.Fatal("no hash")
	}

	bad := map[string]string{
		"typo field":     strings.Replace(goodPack, "group_by:", "groupby:", 1),
		"no header":      "threshold:\n  - {id: x, match: {kind: a}, group_by: src_ip, count: 1, window: 1m}\n",
		"bad id":         strings.Replace(goodPack, "id: foocms-cve", "id: Foo CMS", 1),
		"version 0":      strings.Replace(goodPack, "version: 2", "version: 0", 1),
		"bad mode":       strings.Replace(goodPack, "  version: 2", "  version: 2\n  mode: yolo", 1),
		"bad expiry":     strings.Replace(goodPack, "  version: 2", "  version: 2\n  expires: soon", 1),
		"no rules":       "pack: {id: empty-pack, version: 1}\n",
		"ua classes":     "pack: {id: my-ua, version: 1}\nua_classes: [{name: scanner, markers: [x]}]\n",
		"bad rule":       strings.Replace(goodPack, "count: 1", "count: 0", 1),
		"empty pattern":  strings.Replace(goodPack, `"{{constructor"`, `""`, 1),
		"duplicate rule": strings.Replace(goodPack, "pathprobe:", "  - { id: foocms-render-probe, match: {kind: x}, group_by: src_ip, count: 1, window: 1m }\npathprobe:", 1),
	}
	for name, body := range bad {
		if _, err := Parse([]byte(body), name, false); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
	}
}

func TestBuiltinPacks(t *testing.T) {
	bs := Builtin()
	if len(bs) != 2 {
		t.Fatalf("want 2 built-in packs, got %d", len(bs))
	}
	for _, p := range bs {
		if p.Meta.Mode != ModeEnforce || p.UsedBy == "" || !p.Builtin {
			t.Errorf("built-in pack %s: %+v", p.Meta.ID, p.Meta)
		}
	}
}

func TestBuildEachPackOnItsOwn(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "10-good.yaml", goodPack)
	write(t, dir, "20-enforce.yaml", `
pack: {id: strict, version: 1, mode: enforce}
threshold:
  - {id: strict-rule, match: {kind: http.req, status: "418"}, group_by: src_ip, count: 1, window: 1m, severity: low, propose: {kind: block_ip}}
`)
	write(t, dir, "30-clash-config.yaml", `
pack: {id: clash-config, version: 1}
threshold:
  - {id: ssh-bruteforce, match: {kind: auth.fail}, group_by: src_ip, count: 1, window: 1m, severity: low}
`)
	write(t, dir, "40-clash-pack.yaml", `
pack: {id: clash-pack, version: 1}
threshold:
  - {id: strict-rule, match: {kind: x}, group_by: src_ip, count: 1, window: 1m, severity: low}
`)
	write(t, dir, "50-same-id.yaml", strings.Replace(goodPack, "foocms-render-probe", "other-rule", 1))
	write(t, dir, "60-broken.yaml", "pack: [this is not\n")
	write(t, dir, "70-expired.yaml", `
pack: {id: old-campaign, version: 1, expires: 2026-01-31}
pathprobe: [{contains: "/old-exploit", weight: 3}]
`)
	write(t, dir, "notes.txt", "ignored: not *.yaml")

	res := Build([]string{dir, filepath.Join(dir, "missing")}, map[string]string{"ssh-bruteforce": "detector.threshold"}, time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC))
	state := map[string]string{}
	for _, in := range res.Info {
		s := "loaded"
		if in.Error != "" {
			s = "failed"
		} else if in.Inactive != "" {
			s = "inactive"
		}
		state[filepath.Base(in.Source)] = s
	}
	want := map[string]string{
		"10-good.yaml": "loaded", "20-enforce.yaml": "loaded", "30-clash-config.yaml": "failed",
		"40-clash-pack.yaml": "failed", "50-same-id.yaml": "failed", "60-broken.yaml": "failed",
		"70-expired.yaml": "inactive", "builtin:pathprobe-defaults": "loaded", "builtin:ua-classes": "loaded",
	}
	for k, v := range want {
		if state[k] != v {
			t.Errorf("%s: %s, want %s", k, state[k], v)
		}
	}
	if len(res.Errors) != 4 {
		t.Errorf("want 4 errors, got %d: %v", len(res.Errors), res.Errors)
	}
	if res.Modes["foocms-render-probe"] != ModeMonitor || res.Modes["foocms-cve-path-probe"] != ModeMonitor || res.Modes["strict-rule"] != ModeEnforce {
		t.Errorf("modes: %v", res.Modes)
	}
	if _, ok := res.Modes["old-campaign-path-probe"]; ok {
		t.Error("expired pack was compiled")
	}
	if len(res.Detectors) != 3 { // 2 rules + 1 path-probe section
		t.Fatalf("want 3 detectors, got %d", len(res.Detectors))
	}

	// Compiled detectors fire and describe themselves with their pack.
	ev := &model.Event{ID: "e1", Time: time.Now(), Kind: model.KindHTTPRequest, SrcIP: netip.MustParseAddr("198.51.100.3"),
		Fields: map[string]string{"path": "/x/foo/render", "uri": "/x/foo/render?t={{constructor}}"}}
	fired := map[string]bool{}
	for _, d := range res.Detectors {
		for _, s := range d.Detector.Observe(ev) {
			fired[s.RuleID] = true
		}
		for _, r := range d.Detector.(module.RuleLister).Rules() {
			if r.Pack == "" || r.Mode == "" || r.Source == "" {
				t.Errorf("rule %s not annotated: %+v", r.ID, r)
			}
		}
	}
	if !fired["foocms-render-probe"] || !fired["foocms-cve-path-probe"] {
		t.Fatalf("fired: %v", fired)
	}
}

func TestExamplePacksAreValid(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "packs", "examples", "*.yaml"))
	if len(files) == 0 {
		t.Fatal("no example packs found")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(b, f, false); err != nil {
			t.Errorf("example pack %s: %v", f, err)
		}
	}
}
