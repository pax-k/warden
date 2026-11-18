package ctl

import (
	"encoding/json"
	"maps"
	"testing"

	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/pkg/model"
)

// Every matcher of a policy rule reaches the config view; dropping one would
// show the rule as broader than it is.
func TestPolicyRuleViewsKeepEveryMatcher(t *testing.T) {
	v := policyRuleViews([]policy.Rule{{
		Match:  policy.Match{Kind: "block_ip", By: "rule:*", Confidence: ">=2", Spoofable: "<2", Attack: "T1110*", Edge: "waf:*"},
		Decide: model.VerdictAuto,
	}})
	b, _ := json.Marshal(v)
	var got []map[string]string
	if err := json.Unmarshal(b, &got); err != nil || len(got) != 1 {
		t.Fatalf("%s: %v", b, err)
	}
	want := map[string]string{"kind": "block_ip", "by": "rule:*", "confidence": ">=2", "spoofable": "<2",
		"attack": "T1110*", "edge": "waf:*", "decide": "auto"}
	if !maps.Equal(got[0], want) {
		t.Fatalf("got  %v\nwant %v", got[0], want)
	}
}
