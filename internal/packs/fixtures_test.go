package packs

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/clock"

	_ "github.com/pax-k/warden/modules/parser/auditd"
	_ "github.com/pax-k/warden/modules/parser/fault"
	_ "github.com/pax-k/warden/modules/parser/json"
	_ "github.com/pax-k/warden/modules/parser/nginx"
	_ "github.com/pax-k/warden/modules/parser/regex"
	_ "github.com/pax-k/warden/modules/parser/sshd"
)

// TestShippedFixtures is the CI gate: every built-in pack, default rule file
// and example pack passes its own tests, and every rule that can fire has at
// least one test that makes it fire.
func TestShippedFixtures(t *testing.T) {
	parsers, err := FixtureParsers(context.Background(), clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	sets := Builtin()
	files, _ := filepath.Glob("../../rules/*.yaml")
	examples, _ := filepath.Glob("../../packs/examples/*.yaml")
	shipped, _ := filepath.Glob("../../packs/*.yaml")
	files = append(files, shipped...)
	for _, f := range append(files, examples...) {
		p, err := LoadAny(f)
		if err != nil {
			t.Fatal(err)
		}
		sets = append(sets, p)
	}
	for _, p := range sets {
		covered := map[string]bool{}
		for _, r := range RunFixtures(context.Background(), p, parsers) {
			if !r.OK() {
				t.Errorf("%s: test %q: %v %v", p.Source, r.Name, r.Err, r.Failures)
			}
			for id, n := range r.Got.Rules {
				if n > 0 {
					covered[id] = true
				}
			}
		}
		for _, id := range FiringRuleIDs(p) {
			if !covered[id] {
				t.Errorf("%s: rule %s has no test that makes it fire", p.Source, id)
			}
		}
	}
}

const fixturePack = `
pack: {id: fxp, version: 1}
threshold:
  - {id: fx-teapot, match: {kind: http.req, status: "418"}, group_by: src_ip, count: 2, window: 1m, severity: low}
tests:
  - name: two teapots
    log_type: nginx
    log_file: fx.log
    expect:
      rules: {fx-teapot: 1}
      incidents: 1
`

const teapots = `192.0.2.1 - - [18/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 418 0 "-" "x"
192.0.2.1 - - [18/Nov/2026:10:00:01 +0000] "GET / HTTP/1.1" 418 0 "-" "x"
`

func TestBuildRefusesPackFailingItsTests(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "fx.yaml", fixturePack)
	write(t, dir, "fx.log", teapots)
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	if res := Build([]string{dir}, nil, now); len(res.Errors) != 0 || len(res.Detectors) != 1 {
		t.Fatalf("passing pack should load: %v", res.Errors)
	}
	// The sample changes so the rule no longer fires: the pack is refused.
	write(t, dir, "fx.log", strings.ReplaceAll(teapots, " 418 ", " 200 "))
	res := Build([]string{dir}, nil, now)
	if len(res.Errors) != 1 || len(res.Detectors) != 0 || !strings.Contains(res.Errors[0].Error(), "fx-teapot raised 0 signals, want 1") {
		t.Fatalf("failing pack should be refused, got %v", res.Errors)
	}
	// A missing sample file is an error too.
	os.Remove(filepath.Join(dir, "fx.log"))
	if res := Build([]string{dir}, nil, now); len(res.Errors) != 1 {
		t.Fatal("missing log_file should fail the pack")
	}
}

func TestFixtureValidation(t *testing.T) {
	for name, tests := range map[string]string{
		"no log":      "  - {name: a, log_type: nginx, expect: {rules: {}}}\n",
		"both logs":   "  - {name: a, log_type: nginx, log: x, log_file: y, expect: {rules: {}}}\n",
		"no log_type": "  - {name: a, log: x, expect: {rules: {}}}\n",
		"typo":        "  - {name: a, log_type: nginx, log: x, expected: {rules: {}}}\n",
	} {
		if _, err := Parse([]byte("pack: {id: v, version: 1}\npathprobe: [{contains: /x, weight: 3}]\ntests:\n"+tests), "v.yaml", false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// An expectation naming a rule the pack does not have fails the test.
	p, err := Parse([]byte(strings.Replace(fixturePack, "{fx-teapot: 1}", "{fx-teapot: 1, fx-coffee: 1}", 1)), "x/fx.yaml", false)
	if err != nil {
		t.Fatal(err)
	}
	p.Tests[0].LogFile, p.Tests[0].Log = "", teapots
	parsers, _ := FixtureParsers(context.Background(), clock.Real{})
	r := RunFixtures(context.Background(), p, parsers)[0]
	if r.OK() || !strings.Contains(strings.Join(r.Failures, ";"), "fx-coffee, which this pack does not have") {
		t.Fatalf("want an unknown-rule failure, got %+v", r)
	}
}

func TestWriteExpectations(t *testing.T) {
	dir := t.TempDir()
	body := strings.Replace(fixturePack, "    expect:\n      rules: {fx-teapot: 1}\n      incidents: 1\n", "", 1) +
		"  - name: none\n    log_type: nginx   # a comment that must survive\n    log: |\n      192.0.2.9 - - [18/Nov/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 0 \"-\" \"x\"\n\n# trailing comment\n"
	write(t, dir, "fx.yaml", body)
	write(t, dir, "fx.log", teapots)
	file := filepath.Join(dir, "fx.yaml")
	parsers, _ := FixtureParsers(context.Background(), clock.Real{})
	gen := func() string {
		p, err := LoadAny(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := WriteExpectations(file, RunFixtures(context.Background(), p, parsers)); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(file)
		return string(b)
	}
	first := gen()
	for _, want := range []string{"rules: { fx-teapot: 1 }", `keys: ["src_ip:192.0.2.1"]`, "rules: {}\n      incidents: 0", "# a comment that must survive", "# trailing comment"} {
		if !strings.Contains(first, want) {
			t.Fatalf("generated file lacks %q:\n%s", want, first)
		}
	}
	if second := gen(); second != first {
		t.Fatalf("generate is not idempotent:\n%s\n---\n%s", first, second)
	}
	p, _ := LoadAny(file)
	for _, r := range RunFixtures(context.Background(), p, parsers) {
		if !r.OK() {
			t.Fatalf("generated expectations do not pass: %+v", r)
		}
	}
}

func TestFixtureParserConfig(t *testing.T) {
	bad := `
pack: {id: fxparser, version: 1}
threshold:
  - {id: fxparser-any, match: {kind: custom.x}, group_by: src_ip, count: 1, window: 1m, severity: low}
tests:
  - name: t
    log_type: x
    parser: {module: %s, config: %s}
    log: "a"
    expect: {rules: {}}
`
	if _, err := Parse([]byte(strings.Replace(strings.Replace(bad, "%s", "source.file", 1), "%s", "{}", 1)), "x.yaml", false); err == nil {
		t.Error("a non-parser module was accepted")
	}
	p, err := Parse([]byte(strings.Replace(strings.Replace(bad, "%s", "parser.regex", 1), "%s", "{tags: [x], patterns: [{match: '(', kind: custom.x}]}", 1)), "x.yaml", false)
	if err != nil {
		t.Fatal(err)
	}
	if r := RunFixtures(context.Background(), p, nil); len(r) != 1 || r[0].Err == nil || !strings.Contains(r[0].Err.Error(), "parser.regex") {
		t.Errorf("a broken parser config must fail the fixture: %+v", r)
	}
}
