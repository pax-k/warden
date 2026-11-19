package catalogue

import (
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestEmbedded(t *testing.T) {
	ts := Embedded()
	want := []string{"host", "docker", "kubernetes-ingress", "kubernetes-node", "detect-only"}
	if got := ts.Names(); len(got) != len(want) {
		t.Fatalf("targets %v, want %v", got, want)
	}
	for _, n := range want {
		if _, ok := ts.Get(n); !ok {
			t.Errorf("missing target %s", n)
		}
	}
	for kind, target := range map[string]string{"metal": "host", "vm": "host", "lxc": "host", "container": "docker", "k8s-pod": "kubernetes-node", "openvz": "detect-only", "gvisor": "detect-only", "unknown": "host"} {
		x, ok := ts.ForKind(kind)
		if !ok || x.Name != target {
			t.Errorf("kind %s: target %q, want %q", kind, x.Name, target)
		}
	}
	d, _ := ts.Get("detect-only")
	if d.ReasonFor("openvz") == d.Reason || d.ReasonFor("other") != d.Reason {
		t.Error("ReasonFor does not prefer the per-cause reason")
	}
}

func TestParseTargetsRejects(t *testing.T) {
	for name, y := range map[string]string{
		"dup":       "targets: [{name: host, enforce: true}, {name: host, enforce: true}, {name: detect-only, reason: x}]",
		"no reason": "targets: [{name: host, enforce: true}, {name: detect-only}]",
		"no host":   "targets: [{name: detect-only, reason: x}]",
		"no name":   "targets: [{enforce: true}]",
	} {
		if _, err := ParseTargets([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadTargetsMissing(t *testing.T) {
	ts, fromFile, err := LoadTargets(t.TempDir() + "/none.yaml")
	if err != nil || fromFile || len(ts.Targets) == 0 {
		t.Fatalf("got %v %v %v", len(ts.Targets), fromFile, err)
	}
}

func TestProfilesAndServices(t *testing.T) {
	names := ProfileNames()
	for _, want := range []string{"base", "ssh", "nginx", "caddy", "traefik"} {
		if !slices.Contains(names, want) {
			t.Errorf("profile %s missing (have %v)", want, names)
		}
	}
	for _, n := range names {
		b, _, err := Profile(n)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := yaml.Unmarshal(b, &m); err != nil {
			t.Errorf("profile %s: %v", n, err)
		}
		if _, ok := m["profiles"]; ok {
			t.Errorf("profile %s names profiles", n)
		}
	}
	svc := EmbeddedServices()
	for _, p := range svc.Profiles() {
		if !slices.Contains(names, p) {
			t.Errorf("services.yaml picks profile %s, which does not exist", p)
		}
	}
	if _, _, err := Profile("../targets"); err == nil {
		t.Error("a path in a profile name was accepted")
	}
	if _, _, err := Profile("nope"); err == nil {
		t.Error("unknown profile accepted")
	}
	if _, err := ParseServices([]byte("services: [{name: a, profile: x}]")); err == nil {
		t.Error("service without logs accepted")
	}
}
