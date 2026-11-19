package threshold

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// `lang:` (G6b): no lang and lang: expr fire the same; another registered
// language is used; an unknown one fails at load.
func TestConditionLang(t *testing.T) {
	RegisterLang("test-prefix", func(src string) (Condition, error) { return prefixCond(src), nil })
	rule := func(lang, when string) string {
		l := ""
		if lang != "" {
			l = "\n    lang: " + lang
		}
		return `rules:
  - id: root-fails
    match: {kind: auth.fail}
    when: '` + when + `'` + l + `
    group_by: src_ip
    count: 3
    window: 1m`
	}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("198.51.100.7")
	fires := func(d *Detector) []int {
		var at []int
		for i, u := range []string{"root", "admin", "root", "root", "rootkit", "root"} {
			if len(d.Observe(&model.Event{Time: t0.Add(time.Duration(i) * time.Second), Kind: model.KindAuthFail, SrcIP: ip, User: u})) > 0 {
				at = append(at, i)
			}
		}
		return at
	}
	plain := fires(newDetector(t, rule("", `user == "root"`)))
	explicit := fires(newDetector(t, rule("expr", `user == "root"`)))
	if len(plain) != 1 || plain[0] != 3 || len(explicit) != 1 || explicit[0] != plain[0] {
		t.Fatalf("no lang %v, lang: expr %v", plain, explicit)
	}
	// The test language matches users starting with "root": events 0, 2, 3 fire at 3.
	if got := fires(newDetector(t, rule("test-prefix", "root"))); len(got) != 1 || got[0] != 3 {
		t.Fatalf("lang: test-prefix %v", got)
	}
	rs, err := ParseRules([]byte(strings.TrimPrefix(rule("cel", "true"), "rules:\n")))
	if err == nil {
		err = ValidateRules(rs)
	}
	if err == nil || !strings.Contains(err.Error(), `unknown lang "cel"`) {
		t.Fatalf("unknown lang: %v", err)
	}
	if err := ValidateRules([]Rule{{ID: "x", Match: map[string]string{"kind": "auth.fail"}, Lang: "expr", GroupBy: GroupBy{"src_ip"}, Count: 1, Window: time.Minute}}); err == nil || !strings.Contains(err.Error(), "without a when") {
		t.Fatalf("lang without when: %v", err)
	}
}

type prefixCond string

func (p prefixCond) Match(env map[string]any) bool {
	u, _ := env["user"].(string)
	return strings.HasPrefix(u, string(p))
}
