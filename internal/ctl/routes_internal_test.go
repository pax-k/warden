package ctl

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/pkg/model"
	"gopkg.in/yaml.v3"
)

// Every matcher of a policy rule reaches the config view; dropping one would
// show the rule as broader than it is.
func TestPolicyRuleViewsKeepEveryMatcher(t *testing.T) {
	kev := false
	v := policyRuleViews([]policy.Rule{{
		Match: policy.Match{Kind: "block_ip", By: "rule:*", MaxTTL: 3600e9, Confidence: ">=2", Spoofable: "<2",
			Attack: "T1110*", Edge: "waf:*", KEV: &kev},
		Decide: model.VerdictAuto,
	}})
	b, _ := json.Marshal(v)
	var got []map[string]any
	if err := json.Unmarshal(b, &got); err != nil || len(got) != 1 {
		t.Fatalf("%s: %v", b, err)
	}
	// Every field of policy.Match, by its yaml name, must be in the view.
	mt := reflect.TypeFor[policy.Match]()
	for i := range mt.NumField() {
		name, _, _ := strings.Cut(mt.Field(i).Tag.Get("yaml"), ",")
		if _, ok := got[0][name]; !ok {
			t.Errorf("config view drops matcher %q: %s", name, b)
		}
	}
	if got[0]["kev"] != false || got[0]["decide"] != "auto" {
		t.Fatalf("got %v", got[0])
	}
}

// The harden plan reads the tree auditor.sshd reads: the host's own root
// for the default path, the fake root of a dev or test tree otherwise.
func TestHardenRootFor(t *testing.T) {
	for _, tc := range []struct {
		yaml string
		want string
	}{
		{"auditors: []", "/"},
		{"auditors: [{module: auditor.sshd}]", "/"},
		{"auditors: [{module: auditor.sshd, config: {path: /etc/ssh/sshd_config}}]", "/"},
		{"auditors: [{module: auditor.sshd, config: {path: testdata/harden/etc/ssh/sshd_config}}]", "testdata/harden"},
		{"auditors: [{module: auditor.sshd, config: {path: /srv/x/sshd.conf}}]", "/"},
		{"auditors: [{module: auditor.sysctl, config: {proc_root: testdata/harden/proc}}]", "/"},
	} {
		var c config.Config
		if err := yaml.Unmarshal([]byte(tc.yaml), &c); err != nil {
			t.Fatal(err)
		}
		if got := hardenRootFor(&c); got != filepath.FromSlash(tc.want) {
			t.Errorf("%s: root %q, want %q", tc.yaml, got, tc.want)
		}
	}
}
