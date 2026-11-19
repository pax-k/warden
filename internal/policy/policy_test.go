package policy

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

func cfg(t *testing.T, mode string) *Config {
	t.Helper()
	c := &Config{
		Mode:       mode,
		NeverTouch: []string{"10.0.0.0/8", "203.0.113.7", "2001:db8:7::/48", "::ffff:192.0.2.0/120"},
		RateLimit:  RateLimit{MaxActions: 3, Per: time.Hour},
		Rules: []Rule{
			{Match: Match{Kind: "block_ip", By: "rule:*", MaxTTL: 24 * time.Hour}, Decide: model.VerdictAuto},
			{Match: Match{Kind: "block_ip", By: "analyst:*"}, Decide: model.VerdictAuto}, // must still become ask
			{Match: Match{Kind: "block_ip"}, Decide: model.VerdictAsk},
		},
		Default: model.VerdictDeny,
	}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDecide(t *testing.T) {
	block := func(target, by string, ttl time.Duration) model.Proposal {
		return model.Proposal{Kind: model.ActBlockIP, Target: target, By: by, TTL: ttl}
	}
	tests := []struct {
		name    string
		mode    string
		p       model.Proposal
		st      State
		verdict model.Verdict
		ttl     time.Duration
	}{
		{"rule auto first offense", ModeEnforce, block("198.51.100.1", "rule:ssh", 0), State{}, model.VerdictAuto, time.Hour},
		{"escalates on repeat", ModeEnforce, block("198.51.100.1", "rule:ssh", 0), State{Offenses: 1}, model.VerdictAuto, 24 * time.Hour},
		{"third offense exceeds auto max_ttl -> ask", ModeEnforce, block("198.51.100.1", "rule:ssh", 0), State{Offenses: 5}, model.VerdictAsk, 7 * 24 * time.Hour},
		{"never_touch cidr", ModeEnforce, block("10.1.2.3", "rule:ssh", 0), State{}, model.VerdictDeny, 0},
		{"never_touch bare addr", ModeEnforce, block("203.0.113.7", "rule:ssh", 0), State{}, model.VerdictDeny, 0},
		{"loopback always protected", ModeEnforce, block("127.0.0.1", "rule:ssh", 0), State{}, model.VerdictDeny, 0},
		{"v4-mapped v6 protected", ModeEnforce, block("::ffff:10.0.0.5", "rule:ssh", 0), State{}, model.VerdictDeny, 0},
		{"invalid ip", ModeEnforce, block("not-an-ip", "rule:ssh", 0), State{}, model.VerdictDeny, 0},
		{"multicast", ModeEnforce, block("224.0.0.1", "rule:ssh", 0), State{}, model.VerdictDeny, 0},
		{"zoned v6 never_touch bypass", ModeEnforce, block("2001:db8:7::5%x", "rule:ssh", 0), State{}, model.VerdictDeny, 0},
		{"zoned loopback", ModeEnforce, block("::1%lo", "rule:ssh", 0), State{}, model.VerdictDeny, 0},
		{"zoned public", ModeEnforce, block("2001:db8:9::5%eth0", "rule:ssh", 0), State{}, model.VerdictDeny, 0},
		{"v6 link-local router", ModeEnforce, block("fe80::1", "rule:ssh", 0), State{}, model.VerdictDeny, 0},
		{"cloud metadata", ModeEnforce, block("169.254.169.254", "rule:ssh", 0), State{}, model.VerdictDeny, 0},
		{"mapped never_touch cidr", ModeEnforce, block("192.0.2.9", "rule:ssh", 0), State{}, model.VerdictDeny, 0},
		{"analyst forced to ask", ModeEnforce, block("198.51.100.1", "analyst:claude", 0), State{}, model.VerdictAsk, time.Hour},
		{"rate limited -> dryrun", ModeEnforce, block("198.51.100.1", "rule:ssh", 0), State{RecentActions: 3}, model.VerdictDryRun, time.Hour},
		{"dryrun mode", ModeDryRun, block("198.51.100.1", "rule:ssh", 0), State{}, model.VerdictDryRun, time.Hour},
		{"dryrun mode still denies", ModeDryRun, block("10.0.0.1", "rule:ssh", 0), State{}, model.VerdictDeny, 0},
		{"unknown kind", ModeEnforce, model.Proposal{Kind: "rm_rf", Target: "/"}, State{}, model.VerdictDeny, 0},
		{"ttl capped at max_ttl", ModeEnforce, block("198.51.100.1", "manual:x", 365*24*time.Hour), State{}, model.VerdictAsk, 7 * 24 * time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := cfg(t, tt.mode).Decide(tt.p, tt.st)
			if d.Verdict != tt.verdict || d.TTL != tt.ttl {
				t.Fatalf("got %s ttl=%s (%s), want %s ttl=%s", d.Verdict, d.TTL, d.Reason, tt.verdict, tt.ttl)
			}
		})
	}
}

func TestValidateRejectsBadConfig(t *testing.T) {
	c := &Config{Mode: "yolo", NeverTouch: []string{"nope"}, Rules: []Rule{{Decide: "maybe"}}}
	c.ApplyDefaults()
	if err := c.Validate(); err == nil {
		t.Fatal("expected validation errors")
	}
}

func TestChatProposalsNeverAuto(t *testing.T) {
	c := Config{Mode: ModeEnforce, Rules: []Rule{{Match: Match{Kind: "block_ip"}, Decide: model.VerdictAuto}}}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	p := model.Proposal{Kind: model.ActBlockIP, Target: "198.51.100.7", TTL: time.Hour}
	for by, want := range map[string]model.Verdict{"rule:x": model.VerdictAuto, "chat:anthropic": model.VerdictAsk, "analyst:anthropic": model.VerdictAsk, "agent:investigate": model.VerdictAsk, "hub:web1": model.VerdictAsk} {
		p.By = by
		if d := c.Decide(p, State{}); d.Verdict != want {
			t.Errorf("by=%s: verdict %s, want %s (%s)", by, d.Verdict, want, d.Reason)
		}
	}
	// A hub ban keeps its time left: no escalation, only the max_ttl cap.
	p.By, p.TTL = "hub:web1", 10*time.Minute
	if d := c.Decide(p, State{Offenses: 2}); d.TTL != 10*time.Minute {
		t.Errorf("hub ttl %s, want 10m", d.TTL)
	}
	p.TTL = time.Hour
	// A rule that names hub: proposals still asks (W2, ADR 0013).
	h := Config{Mode: ModeEnforce, Rules: []Rule{{Match: Match{By: "hub:web1"}, Decide: model.VerdictAuto}}}
	h.ApplyDefaults()
	p.By = "hub:web1"
	if d := h.Decide(p, State{}); d.Verdict != model.VerdictAsk {
		t.Errorf("hub rule: verdict %s (%s)", d.Verdict, d.Reason)
	}
}

func TestMonitorMode(t *testing.T) {
	c := cfg(t, ModeEnforce)
	p := model.Proposal{Kind: model.ActBlockIP, Target: "198.51.100.1", By: "rule:new-pack-rule"}
	d := c.Decide(p, State{Monitor: true})
	if d.Verdict != model.VerdictDryRun || !strings.Contains(d.Reason, "monitor") {
		t.Fatalf("monitor rule must dry-run: %+v", d)
	}
	// A monitor rule whose verdict would be "ask" must not create approvals either.
	p.By = "manual:x"
	if d := c.Decide(p, State{Monitor: true}); d.Verdict != model.VerdictDryRun {
		t.Fatalf("monitor ask must dry-run: %+v", d)
	}
	// never_touch still wins.
	p.Target = "10.0.0.1"
	if d := c.Decide(p, State{Monitor: true}); d.Verdict != model.VerdictDeny {
		t.Fatalf("never_touch must deny in monitor too: %+v", d)
	}
}

func TestLabelMatch(t *testing.T) {
	c := &Config{
		Mode: ModeEnforce,
		Rules: []Rule{
			{Match: Match{Kind: "block_ip", Spoofable: ">=2"}, Decide: model.VerdictDeny},
			{Match: Match{Kind: "block_ip", Confidence: "<2"}, Decide: model.VerdictAsk},
			{Match: Match{Kind: "block_ip", Attack: "T1110*"}, Decide: model.VerdictAuto},
		},
		Default: model.VerdictDryRun,
	}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	p := func(l *model.Labels) model.Proposal {
		return model.Proposal{Kind: model.ActBlockIP, Target: "198.51.100.9", By: "rule:x", Labels: l}
	}
	for _, tt := range []struct {
		name string
		l    *model.Labels
		want model.Verdict
	}{
		{"no labels match no label rule", nil, model.VerdictDryRun},
		{"spoofable", &model.Labels{Confidence: 3, Spoofable: 2, Attack: []string{"T1110.001"}}, model.VerdictDeny},
		{"low confidence", &model.Labels{Confidence: 1, Attack: []string{"T1110.001"}}, model.VerdictAsk},
		{"attack glob", &model.Labels{Confidence: 3, Attack: []string{"T1595", "T1110.003"}}, model.VerdictAuto},
		{"other technique", &model.Labels{Confidence: 3, Attack: []string{"T1595"}}, model.VerdictDryRun},
	} {
		if got := c.Decide(p(tt.l), State{}).Verdict; got != tt.want {
			t.Errorf("%s: got %s, want %s", tt.name, got, tt.want)
		}
	}
	for _, bad := range []string{">=4", "high", "=>2"} {
		c := &Config{Mode: ModeEnforce, Default: model.VerdictAsk, Rules: []Rule{{Match: Match{Confidence: bad}, Decide: model.VerdictAsk}}}
		c.ApplyDefaults()
		if err := c.Validate(); err == nil {
			t.Errorf("confidence %q accepted", bad)
		}
	}
}

func TestBenignTargetNeedsConfidentRule(t *testing.T) {
	c := cfg(t, ModeEnforce)
	p := func(conf int, by string) model.Proposal {
		var l *model.Labels
		if conf >= 0 {
			l = &model.Labels{Confidence: conf}
		}
		return model.Proposal{Kind: model.ActBlockIP, Target: "104.16.1.1", By: by, TTL: time.Hour, Labels: l}
	}
	benign := State{Benign: "cloudflare"}
	for _, tt := range []struct {
		name string
		p    model.Proposal
		st   State
		want model.Verdict
	}{
		{"confidence 2 on a CDN address asks", p(2, "rule:http-path-probe"), benign, model.VerdictAsk},
		{"unlabelled rule asks", p(-1, "rule:custom"), benign, model.VerdictAsk},
		{"confident rule still acts", p(3, "rule:ssh-bruteforce"), benign, model.VerdictAuto},
		{"not benign: unchanged", p(2, "rule:http-path-probe"), State{}, model.VerdictAuto},
	} {
		d := c.Decide(tt.p, tt.st)
		if d.Verdict != tt.want {
			t.Errorf("%s: got %s (%s), want %s", tt.name, d.Verdict, d.Reason, tt.want)
		}
		if tt.want == model.VerdictAsk && !strings.Contains(d.Reason, BenignReason) {
			t.Errorf("%s: reason %q lacks the marker", tt.name, d.Reason)
		}
	}
	// never_touch still wins.
	pt := p(3, "rule:x")
	pt.Target = "10.1.2.3"
	if d := c.Decide(pt, benign); d.Verdict != model.VerdictDeny {
		t.Fatalf("never_touch: %s", d.Verdict)
	}
}

func TestEdgeTargetDenied(t *testing.T) {
	c := cfg(t, ModeEnforce)
	p := model.Proposal{Kind: model.ActBlockIP, Target: "104.16.1.1", By: "rule:ssh-bruteforce", TTL: time.Hour, Labels: &model.Labels{Confidence: 3}}
	edge := State{Edge: "waf:cloudflare"}
	if d := c.Decide(p, edge); d.Verdict != model.VerdictDeny || !EdgeDenied(d) || !strings.Contains(d.Reason, "waf:cloudflare") {
		t.Fatalf("edge block must be denied with the reason: %s (%s)", d.Verdict, d.Reason)
	}
	if d := c.Decide(p, State{}); d.Verdict != model.VerdictAuto || EdgeDenied(d) {
		t.Fatalf("non-edge target changed: %s", d.Verdict)
	}
	// Notify proposals are not blocks.
	if d := c.Decide(model.Proposal{Kind: model.ActNotify, Target: "104.16.1.1", By: "rule:x"}, edge); strings.Contains(d.Reason, EdgeReason) {
		t.Fatal("notify must not be denied as an edge block")
	}
	// An operator rule that names edges explicitly lets the block through.
	allow := &Config{Mode: ModeEnforce, Default: model.VerdictDeny, Rules: []Rule{
		{Match: Match{Kind: "block_ip", Edge: "waf:cloudflare"}, Decide: model.VerdictAsk},
		{Match: Match{Kind: "block_ip"}, Decide: model.VerdictAuto},
	}}
	allow.ApplyDefaults()
	if err := allow.Validate(); err != nil {
		t.Fatal(err)
	}
	if d := allow.Decide(p, edge); d.Verdict != model.VerdictAsk {
		t.Fatalf("explicit edge rule: %s (%s)", d.Verdict, d.Reason)
	}
	// The same rule does not match other edges or ordinary addresses.
	if d := allow.Decide(p, State{Edge: "cdn:fastly"}); d.Verdict != model.VerdictDeny {
		t.Fatalf("other edge: %s (%s)", d.Verdict, d.Reason)
	}
	if d := allow.Decide(p, State{}); d.Verdict != model.VerdictAuto {
		t.Fatalf("ordinary address must skip the edge rule: %s (%s)", d.Verdict, d.Reason)
	}
	bad := &Config{Mode: ModeEnforce, Default: model.VerdictAsk, Rules: []Rule{{Match: Match{Edge: "waf:["}, Decide: model.VerdictAsk}}}
	if bad.Validate() == nil {
		t.Fatal("bad edge glob accepted")
	}
}

func TestBlockSetDecide(t *testing.T) {
	c := cfg(t, ModeEnforce)
	set := func(by string, ps ...string) model.Proposal {
		return model.Proposal{Kind: model.ActBlockSet, Target: "spamhaus-drop", By: by, TTL: 90 * 24 * time.Hour,
			Set: &model.SetSpec{Hash: "h", Count: len(ps), Prefixes: ps}}
	}
	d := c.Decide(set("feed:spamhaus-drop", "198.51.100.0/24"), State{})
	if d.Verdict != model.VerdictAuto || d.TTL != c.MaxTTL {
		t.Fatalf("promoted feed: %s ttl %s (%s)", d.Verdict, d.TTL, d.Reason)
	}
	for name, p := range map[string]model.Proposal{
		"not from a feed":      set("rule:x", "198.51.100.0/24"),
		"overlaps never_touch": set("feed:x", "10.1.0.0/16"),
		"contains never_touch": set("feed:x", "203.0.113.0/24"),
		"no prefixes":          set("feed:x"),
		"not canonical":        set("feed:x", "198.51.100.7/24"),
		"half of ipv4":         set("feed:x", "128.0.0.0/1"),
		"wider than /8":        set("feed:x", "64.0.0.0/7"),
		"wider than v6 /16":    set("feed:x", "2000::/3"),
		"private range":        set("feed:x", "172.16.0.0/12"),
		"cloud metadata":       set("feed:x", "169.254.0.0/16"),
		"v6 link-local":        set("feed:x", "fe80::/10"),
		"multicast":            set("feed:x", "224.0.0.0/4"),
		"one bad among good":   set("feed:x", "198.51.100.0/24", "192.168.0.0/16"),
	} {
		if d := c.Decide(p, State{}); d.Verdict != model.VerdictDeny {
			t.Errorf("%s: %s (%s)", name, d.Verdict, d.Reason)
		}
	}
	if d := cfg(t, ModeDryRun).Decide(set("feed:spamhaus-drop", "198.51.100.0/24"), State{}); d.Verdict != model.VerdictDryRun {
		t.Fatalf("global dry-run: %s", d.Verdict)
	}
}

func TestSplitAround(t *testing.T) {
	pp := func(ss ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	kept, touched := SplitAround(pp("198.51.100.0/24", "192.0.2.0/24", "192.0.2.0/25"), pp("198.51.100.128/25", "127.0.0.0/8"))
	var got []string
	for _, p := range kept {
		got = append(got, p.String())
	}
	if strings.Join(got, ",") != "192.0.2.0/24,198.51.100.0/25" || touched != 1 {
		t.Fatalf("got %v touched %d", got, touched)
	}
	if _, touched := SplitAround(kept, pp("198.51.100.128/25")); touched != 0 {
		t.Fatal("a split result must not be cut again")
	}
}

func TestKEVMatch(t *testing.T) {
	yes, no := true, false
	c := &Config{Mode: ModeEnforce, Default: model.VerdictAsk, Rules: []Rule{
		{Match: Match{Kind: "block_ip", KEV: &yes}, Decide: model.VerdictAuto},
		{Match: Match{Kind: "block_ip", KEV: &no, By: "rule:nuclei-*"}, Decide: model.VerdictDryRun},
	}}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	p := model.Proposal{Kind: model.ActBlockIP, Target: "198.51.100.5", TTL: time.Hour, By: "rule:nuclei-cves-path-probe"}
	if d := c.Decide(p, State{KEV: true}); d.Verdict != model.VerdictAuto {
		t.Fatalf("kev: %s", d.Verdict)
	}
	if d := c.Decide(p, State{}); d.Verdict != model.VerdictDryRun {
		t.Fatalf("not kev: %s", d.Verdict)
	}
}

func TestSoarNeedsNamedRule(t *testing.T) {
	c := &Config{Mode: ModeEnforce, Default: model.VerdictAuto, Rules: []Rule{
		{Match: Match{Kind: "block_ip", By: "soar:playbooks"}, Decide: model.VerdictAuto},
		{Match: Match{Kind: "block_ip"}, Decide: model.VerdictAuto},
	}}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	p := func(by string) model.Proposal {
		return model.Proposal{Kind: model.ActBlockIP, Target: "198.51.100.5", TTL: time.Hour, By: by}
	}
	if d := c.Decide(p("soar:playbooks"), State{}); d.Verdict != model.VerdictAuto {
		t.Fatalf("named soar key: %s (%s)", d.Verdict, d.Reason)
	}
	if d := c.Decide(p("soar:other"), State{}); d.Verdict != model.VerdictAsk || !strings.Contains(d.Reason, "soar") {
		t.Fatalf("catch-all rule must not make soar auto: %s (%s)", d.Verdict, d.Reason)
	}
	if d := c.Decide(p("rule:x"), State{}); d.Verdict != model.VerdictAuto {
		t.Fatalf("rules unaffected: %s", d.Verdict)
	}
}

// A max_ttl above the hard cap is capped (as the enforcer does), not reset
// to the 7-day default.
func TestMaxTTLCapped(t *testing.T) {
	c := &Config{MaxTTL: 60 * 24 * time.Hour}
	c.ApplyDefaults()
	if c.MaxTTL != HardMaxTTL {
		t.Fatalf("max_ttl 60d became %s, want %s", c.MaxTTL, HardMaxTTL)
	}
	c = &Config{}
	c.ApplyDefaults()
	if c.MaxTTL != 7*24*time.Hour {
		t.Fatalf("default max_ttl %s", c.MaxTTL)
	}
}

// Configuring escalation for another kind keeps the block_ip ladder; an
// explicit empty list turns it off.
func TestEscalationDefaultsPerKind(t *testing.T) {
	c := &Config{Escalation: map[model.ActionKind][]time.Duration{"block_user": {time.Hour}}}
	c.ApplyDefaults()
	if got := c.Escalation[model.ActBlockIP]; len(got) != 3 || got[2] != 7*24*time.Hour {
		t.Fatalf("block_ip ladder %v, want the default", got)
	}
	if got := c.Escalation["block_user"]; len(got) != 1 {
		t.Fatalf("configured ladder changed: %v", got)
	}
	c = &Config{Escalation: map[model.ActionKind][]time.Duration{model.ActBlockIP: {}}}
	c.ApplyDefaults()
	if got := c.Escalation[model.ActBlockIP]; len(got) != 0 {
		t.Fatalf("explicit empty ladder became %v", got)
	}
}
