package ctl

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/pkg/model"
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
