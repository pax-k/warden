package catalogue

import "testing"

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
