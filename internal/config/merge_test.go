package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func layers(pairs ...string) []Layer {
	var out []Layer
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, Layer{Source: pairs[i], Data: []byte(pairs[i+1])})
	}
	return out
}

func TestMergeOrder(t *testing.T) {
	tests := []struct {
		name   string
		layers []Layer
		want   string // the merged YAML, flow style
	}{
		{"later scalar wins",
			layers("base", "log_level: info\n", "warden.yaml", "log_level: debug\n"),
			"{log_level: debug}"},
		{"maps merge deep",
			layers("base", "policy: {mode: dryrun, max_ttl: 168h}\n", "conf.d", "policy: {max_ttl: 24h}\n"),
			"{policy: {mode: dryrun, max_ttl: 24h}}"},
		{"new keys are added",
			layers("base", "a: 1\n", "warden.yaml", "b: 2\n"),
			"{a: 1, b: 2}"},
		{"lists append in layer order",
			layers("base", "l: [a]\n", "profile ssh", "l: [b]\n", "conf.d/10", "l: [c]\n", "warden.yaml", "l: [d]\n"),
			"{l: [a, b, c, d]}"},
		{"!replace replaces a list",
			layers("base", "l: [a, b]\n", "warden.yaml", "l: !replace [c]\n"),
			"{l: [c]}"},
		{"!replace replaces a map",
			layers("base", "m: {x: 1, y: 2}\n", "warden.yaml", "m: !replace {z: 3}\n"),
			"{m: {z: 3}}"},
		{"later layers append to a replaced list",
			layers("base", "l: [a]\n", "conf.d", "l: !replace [b]\n", "warden.yaml", "l: [c]\n"),
			"{l: [b, c]}"},
		{"nested !replace",
			layers("base", "policy: {never_touch: [10.0.0.0/8], mode: dryrun}\n", "warden.yaml", "policy: {never_touch: !replace [192.0.2.1]}\n"),
			"{policy: {never_touch: [192.0.2.1], mode: dryrun}}"},
		{"a scalar replaces a map",
			layers("base", "web: {listen: x}\n", "warden.yaml", "web: off\n"),
			"{web: off}"},
		{"an empty key keeps the earlier list",
			layers("base", "l: [a]\n", "warden.yaml", "l:\n"),
			"{l: [a]}"},
		{"empty layers are skipped",
			layers("base", "a: 1\n", "conf.d/empty", "# nothing\n", "warden.yaml", ""),
			"{a: 1}"},
		{"a lone !replace is stripped",
			layers("warden.yaml", "l: !replace [a]\n"),
			"{l: [a]}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Merge(tt.layers)
			if err != nil {
				t.Fatal(err)
			}
			if got := flow(t, m.Root); got != tt.want {
				t.Fatalf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func flow(t *testing.T, n *yaml.Node) string {
	t.Helper()
	var setFlow func(*yaml.Node)
	setFlow = func(n *yaml.Node) {
		n.Style = yaml.FlowStyle
		for _, c := range n.Content {
			setFlow(c)
		}
	}
	setFlow(n)
	b, err := yaml.Marshal(n)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestMergeErrors(t *testing.T) {
	for name, ls := range map[string][]Layer{
		"profiles outside warden.yaml": layers("conf.d/x", "profiles: [ssh]\n", "warden.yaml", "a: 1\n"),
		"top level not a map":          layers("conf.d/x", "- a\n", "warden.yaml", "a: 1\n"),
		"bad yaml":                     layers("conf.d/x", "a: [\n", "warden.yaml", "a: 1\n"),
	} {
		if _, err := Merge(ls); err == nil {
			t.Errorf("%s: no error", name)
		} else if !strings.Contains(err.Error(), "conf.d/x") {
			t.Errorf("%s: error %q does not name the layer", name, err)
		}
	}
}

// withProfiles serves profiles from a map for one test.
func withProfiles(t *testing.T, ps map[string]string) {
	t.Helper()
	old := ProfileFunc
	ProfileFunc = func(name string) ([]byte, string, error) {
		b, ok := ps[name]
		if !ok {
			return nil, "", os.ErrNotExist
		}
		return []byte(b), "test", nil
	}
	t.Cleanup(func() { ProfileFunc = old })
}

func TestLoadLayers(t *testing.T) {
	withProfiles(t, map[string]string{
		"base": "log_level: info\nparsers: [{module: test.nop}]\npolicy: {never_touch: [10.0.0.0/8]}\n",
		"ssh":  "log_level: warn\n",
	})
	dir := t.TempDir()
	path := filepath.Join(dir, "warden.yaml")
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(path, "profiles: [ssh, ssh]\nenforcer: {actuators: [{module: test.nop}]}\npolicy: {never_touch: [192.0.2.1]}\n")
	write(filepath.Join(dir, "conf.d", "20-b.yaml"), "log_level: debug\npolicy: {never_touch: [198.51.100.0/24]}\n")
	write(filepath.Join(dir, "conf.d", "10-a.yml"), "log_level: error\n")
	write(filepath.Join(dir, "conf.d", "README"), "not yaml: [")
	write(filepath.Join(dir, "conf.d", ".hidden.yaml"), "not yaml: [")
	write(filepath.Join(dir, "conf.d", "x.yaml.dpkg-old"), "not yaml: [")

	ls, err := Layers(path)
	if err != nil {
		t.Fatal(err)
	}
	var srcs []string
	for _, l := range ls {
		srcs = append(srcs, filepath.Base(l.Source))
	}
	want := []string{"profile base (test)", "profile ssh (test)", "10-a.yml", "20-b.yaml", "warden.yaml"}
	if strings.Join(srcs, "|") != strings.Join(want, "|") {
		t.Fatalf("layers %q, want %q", srcs, want)
	}

	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.LogLevel != "debug" {
		t.Errorf("log_level %q: conf.d/20-b.yaml should win over profiles and 10-a", c.LogLevel)
	}
	var nt []string
	for _, p := range c.Policy.NeverTouch {
		nt = append(nt, p)
	}
	if got := strings.Join(nt, " "); got != "10.0.0.0/8 198.51.100.0/24 192.0.2.1" {
		t.Errorf("never_touch %s: want base, conf.d, warden.yaml in order", got)
	}

	out, _, err := Explain(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"log_level: debug # " + filepath.Join(dir, "conf.d", "20-b.yaml"),
		"- 10.0.0.0/8 # profile base (test)",
		"- 192.0.2.1 # " + path,
		"- module: test.nop # profile base (test)",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("explain lacks %q:\n%s", want, out)
		}
	}
}

func TestLoadWithoutLayersIsUnchanged(t *testing.T) {
	withProfiles(t, nil) // no profile may be read
	path := filepath.Join(t.TempDir(), "warden.yaml")
	if err := os.WriteFile(path, []byte(base), 0o644); err != nil {
		t.Fatal(err)
	}
	ls, err := Layers(path)
	if err != nil || len(ls) != 1 {
		t.Fatalf("layers %v, %v: want the file alone", ls, err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
}

func TestUnknownProfile(t *testing.T) {
	withProfiles(t, map[string]string{"base": ""})
	path := filepath.Join(t.TempDir(), "warden.yaml")
	if err := os.WriteFile(path, []byte("profiles: [nope]\n"+base), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), `profile "nope"`) {
		t.Fatalf("err %v", err)
	}
}
