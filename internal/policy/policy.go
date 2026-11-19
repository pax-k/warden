// Package policy decides what happens to each proposal. It is pure: given a
// proposal and a snapshot of state it returns a decision, with no side effects.
package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go4.org/netipx"

	"github.com/pax-k/warden/pkg/model"
)

const (
	ModeEnforce = "enforce"
	ModeDryRun  = "dryrun"

	// HardMaxTTL is an absolute cap no config can raise.
	HardMaxTTL = 30 * 24 * time.Hour
)

// Match selects proposals. Empty fields match anything.
type Match struct {
	Kind   string        `yaml:"kind"`    // glob, e.g. "block_ip"
	By     string        `yaml:"by"`      // glob, e.g. "rule:*"
	MaxTTL time.Duration `yaml:"max_ttl"` // matches only if decided TTL <= MaxTTL
	// Label conditions on the proposing rule's labels. Confidence and
	// Spoofable take a comparison such as ">=2", "<3" or "3"; Attack is a
	// glob over technique ids ("T1110*"). A proposal without labels matches
	// no label condition.
	Confidence string `yaml:"confidence,omitempty"`
	Spoofable  string `yaml:"spoofable,omitempty"`
	Attack     string `yaml:"attack,omitempty"`
	// Edge is a glob over the target's CDN/WAF edge, "kind:provider" (e.g.
	// "waf:cloudflare", "cdn:*"). It matches only edge addresses, and it is
	// the only way to let a block of an edge through (step 4c).
	Edge string `yaml:"edge,omitempty"`
	// KEV matches proposals whose labels name a CVE that CISA lists as
	// known exploited (true) or none that is (false).
	KEV *bool `yaml:"kev,omitempty"`
}

// Rule maps a match to a verdict.
type Rule struct {
	Match  Match         `yaml:"match"`
	Decide model.Verdict `yaml:"decide"`
}

type RateLimit struct {
	MaxActions int           `yaml:"max_actions"`
	Per        time.Duration `yaml:"per"`
}

// Config is the policy section of warden.yaml.
type Config struct {
	Mode       string                               `yaml:"mode"`
	NeverTouch []string                             `yaml:"never_touch"`
	RateLimit  RateLimit                            `yaml:"rate_limit"`
	MaxTTL     time.Duration                        `yaml:"max_ttl"`
	Escalation map[model.ActionKind][]time.Duration `yaml:"escalation"`
	Rules      []Rule                               `yaml:"rules"`
	Default    model.Verdict                        `yaml:"default"`

	prefixes []netip.Prefix
}

// AlwaysNeverTouch is added to every never-touch list.
var AlwaysNeverTouch = []string{"127.0.0.0/8", "::1/128", "0.0.0.0/32", "::/128"}

func (c *Config) ApplyDefaults() {
	if c.Mode == "" {
		c.Mode = ModeDryRun
	}
	if c.RateLimit.MaxActions == 0 {
		c.RateLimit.MaxActions = 60
	}
	if c.RateLimit.Per == 0 {
		c.RateLimit.Per = time.Hour
	}
	if c.MaxTTL <= 0 {
		c.MaxTTL = 7 * 24 * time.Hour
	}
	// A larger max_ttl is capped, as the enforcer caps it, not reset to the
	// default.
	c.MaxTTL = min(c.MaxTTL, HardMaxTTL)
	// Defaults apply per kind: configuring another kind's ladder keeps the
	// block_ip one. An explicit empty list turns escalation off for a kind.
	if c.Escalation == nil {
		c.Escalation = map[model.ActionKind][]time.Duration{}
	}
	if _, ok := c.Escalation[model.ActBlockIP]; !ok {
		c.Escalation[model.ActBlockIP] = []time.Duration{time.Hour, 24 * time.Hour, 7 * 24 * time.Hour}
	}
	if c.Default == "" {
		c.Default = model.VerdictAsk
	}
}

// Validate parses CIDRs and checks verdicts.
func (c *Config) Validate() error {
	var errs []error
	if c.Mode != ModeEnforce && c.Mode != ModeDryRun {
		errs = append(errs, fmt.Errorf("policy.mode: must be %q or %q", ModeEnforce, ModeDryRun))
	}
	ps, err := ParsePrefixes(append(append([]string{}, AlwaysNeverTouch...), c.NeverTouch...))
	if err != nil {
		errs = append(errs, fmt.Errorf("policy.never_touch: %w", err))
	}
	c.prefixes = ps
	okVerdict := func(v model.Verdict) bool {
		return v == model.VerdictAuto || v == model.VerdictAsk || v == model.VerdictDeny || v == model.VerdictDryRun
	}
	for i, r := range c.Rules {
		if !okVerdict(r.Decide) {
			errs = append(errs, fmt.Errorf("policy.rules[%d].decide: invalid verdict %q", i, r.Decide))
		}
		for _, c := range []string{r.Match.Confidence, r.Match.Spoofable} {
			if _, _, err := parseCmp(c); err != nil {
				errs = append(errs, fmt.Errorf("policy.rules[%d]: %w", i, err))
			}
		}
		for _, g := range []string{r.Match.Kind, r.Match.By, r.Match.Attack, r.Match.Edge} {
			if _, err := path.Match(g, ""); err != nil {
				errs = append(errs, fmt.Errorf("policy.rules[%d]: bad glob %q", i, g))
			}
		}
	}
	if !okVerdict(c.Default) {
		errs = append(errs, fmt.Errorf("policy.default: invalid verdict %q", c.Default))
	}
	for k, steps := range c.Escalation {
		for _, d := range steps {
			if d <= 0 {
				errs = append(errs, fmt.Errorf("policy.escalation.%s: durations must be > 0", k))
			}
		}
	}
	return errors.Join(errs...)
}

// Prefixes returns the parsed never-touch list (after Validate).
func (c *Config) Prefixes() []netip.Prefix { return c.prefixes }

// ParsePrefixes accepts CIDRs or bare addresses.
func ParsePrefixes(in []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if !strings.Contains(s, "/") {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, err
			}
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, UnmapPrefix(p))
	}
	return out, nil
}

// UnmapPrefix turns an IPv4-mapped IPv6 prefix (::ffff:203.0.113.0/120) into
// its IPv4 form (203.0.113.0/24) and masks it. Targets are unmapped before
// they are checked, so a mapped never_touch entry would otherwise protect
// nothing. A mapped prefix wider than /96 has no IPv4 form and is kept as is.
func UnmapPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

// Protected reports whether addr is inside any prefix. The zone is dropped
// first: a zoned address is never contained in a prefix, so keeping it would
// make every address with "%anything" unprotected.
func Protected(addr netip.Addr, prefixes []netip.Prefix) bool {
	addr = addr.WithZone("").Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// State is the snapshot of history the engine provides to Decide.
type State struct {
	// Offenses is how many times this kind+target was previously actioned
	// (applied or dry-run); drives TTL escalation.
	Offenses int
	// RecentActions is how many auto actions were applied within RateLimit.Per.
	RecentActions int
	// Monitor is set when the proposing rule is in monitor mode (a rule pack
	// that has not been promoted): it decides as usual but never executes.
	Monitor bool
	// Benign names the warninglists the target is on (enricher.warninglist,
	// e.g. "cloudflare"); empty when none.
	Benign string
	// Edge is "kind:provider" when the target is a CDN or WAF edge
	// (enricher.cdncheck, e.g. "waf:cloudflare"); empty otherwise.
	Edge string
	// KEV is set when one of the proposal's CVE labels is on the CISA KEV
	// list (enricher.cve).
	KEV bool
}

var feedNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,40}$`)

// BenignReason marks decisions that step 5 turned from auto into ask.
const BenignReason = "target is on a benign warninglist"

// EdgeReason marks blocks step 4c denied.
const EdgeReason = "target is a CDN/WAF edge; banning it blocks real users and misses the attacker behind it; configure trusted_proxies so bans reach the client address"

// EdgeDenied reports whether d is step 4c's denial of a CDN/WAF edge.
func EdgeDenied(d model.Decision) bool {
	return d.Verdict == model.VerdictDeny && strings.HasPrefix(d.Reason, EdgeReason)
}

// Decide returns the decision for one proposal.
func (c *Config) Decide(p model.Proposal, st State) model.Decision {
	d := model.Decision{Proposal: p}
	deny := func(reason string) model.Decision {
		d.Verdict, d.Reason, d.TTL = model.VerdictDeny, reason, 0
		return d
	}

	// 1. Validate target.
	switch p.Kind {
	case model.ActBlockIP:
		addr, err := netip.ParseAddr(p.Target)
		if err != nil {
			return deny("invalid IP target")
		}
		if err := CheckBanAddr(addr); err != nil {
			return deny(err.Error())
		}
		addr = addr.Unmap()
		if Protected(addr, c.prefixes) {
			return deny("target is in never_touch")
		}
		d.Proposal.Target = addr.String()
	case model.ActNotify:
	case model.ActBlockSet:
		// A promoted feed (ADR 0007). The operator decided by promoting it, so
		// rules, escalation and the rate limit do not apply; never_touch,
		// max_ttl and global dry-run do.
		if !feedNameRE.MatchString(p.Target) || p.Set == nil || len(p.Set.Prefixes) == 0 {
			return deny("block_set needs a feed name and prefixes")
		}
		if !strings.HasPrefix(p.By, "feed:") {
			return deny("block_set comes from promoted feeds only")
		}
		ps, err := ParseSet(p.Set.Prefixes)
		if err != nil {
			return deny("block_set: " + err.Error())
		}
		for _, q := range ps {
			if Overlaps(q, c.prefixes) {
				return deny(fmt.Sprintf("block_set prefix %s overlaps never_touch", q))
			}
		}
		d.TTL = min(p.TTL, c.MaxTTL)
		if d.TTL <= 0 {
			return deny("block_set without TTL")
		}
		d.Verdict, d.Reason = model.VerdictAuto, "feed promoted by operator"
		if c.Mode == ModeDryRun {
			d.Verdict, d.Reason = model.VerdictDryRun, d.Reason+"; mode=dryrun"
		}
		return d
	default:
		return deny("unknown action kind")
	}

	// 2. TTL: escalate by repeat offenses, then cap. A ban shared through
	// the hub keeps what is left of it at its origin: that host's operator
	// chose its length.
	d.TTL = p.TTL
	if steps := c.Escalation[p.Kind]; len(steps) > 0 && !strings.HasPrefix(p.By, "hub:") {
		i := min(st.Offenses, len(steps)-1)
		d.TTL = max(d.TTL, steps[i])
	}
	if d.TTL > c.MaxTTL {
		d.TTL = c.MaxTTL
	}
	if p.Kind == model.ActBlockIP && d.TTL <= 0 {
		return deny("block without TTL")
	}

	// 3. First matching rule, else default.
	d.Verdict, d.Reason = c.Default, "default"
	var matched *Rule
	for i, r := range c.Rules {
		if r.Match.matches(d.Proposal, d.TTL, st) {
			d.Verdict, d.Reason = r.Decide, fmt.Sprintf("rule %d", i)
			matched = &c.Rules[i]
			break
		}
	}

	// 4. Hard limit (ADR 0004, 0005): proposals written by a language model
	// (the analyst, the chat agent or the proactive agent, ADR 0010) never run automatically, whatever the
	// configured rules say. Nor do bans shared from another host through the
	// hub (ADR 0013): that host's operator approved them, not this one's.
	if d.Verdict == model.VerdictAuto {
		switch {
		case strings.HasPrefix(p.By, "analyst:"):
			d.Verdict, d.Reason = model.VerdictAsk, d.Reason+"; analyst proposals require approval"
		case strings.HasPrefix(p.By, "chat:"):
			d.Verdict, d.Reason = model.VerdictAsk, d.Reason+"; chat proposals require approval"
		case strings.HasPrefix(p.By, "agent:"):
			d.Verdict, d.Reason = model.VerdictAsk, d.Reason+"; agent proposals require approval"
		case strings.HasPrefix(p.By, "hub:"):
			d.Verdict, d.Reason = model.VerdictAsk, d.Reason+"; bans shared through the hub require approval"
		}
	}

	// 4a. SOAR / script proposals (integration keys, ADR 0008): operator-
	// configured automation, so they may run automatically, but only under a
	// rule that names them (by: "soar:<key>" or "soar:*"), never through a
	// catch-all rule or the default.
	if d.Verdict == model.VerdictAuto && strings.HasPrefix(p.By, "soar:") && (matched == nil || !strings.HasPrefix(matched.Match.By, "soar:")) {
		d.Verdict, d.Reason = model.VerdictAsk, d.Reason+"; soar proposals need a policy rule with by: soar:<key>"
	}

	// 4b. Warninglists: a CDN, crawler or research scanner is rarely worth an
	// automatic block, and blocking a CDN blocks the real users behind it. Only
	// a confident rule (labels.confidence 3) acts on its own.
	if d.Verdict == model.VerdictAuto && st.Benign != "" && (p.Labels == nil || p.Labels.Confidence < 3) {
		d.Verdict, d.Reason = model.VerdictAsk, fmt.Sprintf("%s; %s (%s) and the rule's confidence is below 3", d.Reason, BenignReason, st.Benign)
	}

	// 4c. CDN/WAF edges: an edge address carries many sites' users, and the
	// attacker is behind it, so a ban hurts users and stops nothing. Denied
	// unless an operator rule names edges explicitly (match.edge).
	if p.Kind == model.ActBlockIP && st.Edge != "" && d.Verdict != model.VerdictDeny && (matched == nil || matched.Match.Edge == "") {
		return deny(fmt.Sprintf("%s (%s)", EdgeReason, st.Edge))
	}

	// 5. Monitor mode: a rule that has not proved itself yet records what it
	// would have done. never_touch and the other refusals above still win.
	if st.Monitor && d.Verdict != model.VerdictDeny {
		d.Verdict, d.Reason = model.VerdictDryRun, d.Reason+"; rule in monitor mode"
	}

	// 6. Rate limit auto actions.
	if d.Verdict == model.VerdictAuto && st.RecentActions >= c.RateLimit.MaxActions {
		d.Verdict, d.Reason = model.VerdictDryRun, d.Reason+"; rate limit exceeded"
	}

	// 7. Global dry-run mode: nothing executes.
	if c.Mode == ModeDryRun && d.Verdict != model.VerdictDeny {
		d.Verdict, d.Reason = model.VerdictDryRun, d.Reason+"; mode=dryrun"
	}
	return d
}

func (m Match) matches(p model.Proposal, ttl time.Duration, st State) bool {
	if m.Edge != "" {
		if ok, _ := path.Match(m.Edge, st.Edge); st.Edge == "" || !ok {
			return false
		}
	}
	if m.KEV != nil && *m.KEV != st.KEV {
		return false
	}
	if m.Kind != "" {
		if ok, _ := path.Match(m.Kind, string(p.Kind)); !ok {
			return false
		}
	}
	if m.By != "" {
		if ok, _ := path.Match(m.By, p.By); !ok {
			return false
		}
	}
	if m.MaxTTL > 0 && ttl > m.MaxTTL {
		return false
	}
	if m.Confidence == "" && m.Spoofable == "" && m.Attack == "" {
		return true
	}
	l := p.Labels
	if l == nil {
		return false
	}
	if m.Confidence != "" && !cmpMatch(m.Confidence, l.Confidence) {
		return false
	}
	if m.Spoofable != "" && !cmpMatch(m.Spoofable, l.Spoofable) {
		return false
	}
	if m.Attack != "" {
		found := false
		for _, a := range l.Attack {
			if ok, _ := path.Match(m.Attack, a); ok {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// parseCmp parses ">=2", "<3", "=1" or "2" (0-3). Empty is no condition.
func parseCmp(s string) (string, int, error) {
	if s == "" {
		return "", 0, nil
	}
	op := "="
	for _, o := range []string{">=", "<=", ">", "<", "="} {
		if rest, ok := strings.CutPrefix(s, o); ok {
			op, s = o, rest
			break
		}
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 0 || n > 3 {
		return "", 0, fmt.Errorf("bad label comparison %q (want e.g. \">=2\", values 0-3)", op+s)
	}
	return op, n, nil
}

func cmpMatch(cond string, v int) bool {
	op, n, err := parseCmp(cond)
	if err != nil {
		return false
	}
	switch op {
	case ">=":
		return v >= n
	case "<=":
		return v <= n
	case ">":
		return v > n
	case "<":
		return v < n
	}
	return v == n
}

// Overlaps reports whether p overlaps any prefix in list.
func Overlaps(p netip.Prefix, list []netip.Prefix) bool {
	for _, q := range list {
		if p.Overlaps(q) {
			return true
		}
	}
	return false
}

// SplitAround returns the parts of prefixes that overlap nothing in cut,
// merged and sorted, and how many input prefixes had to be cut. The daemon
// and the enforcer both run it; the enforcer refuses a set whose prefixes
// would be cut again (ADR 0007).
func SplitAround(prefixes, cut []netip.Prefix) (kept []netip.Prefix, touched int) {
	var b netipx.IPSetBuilder
	for _, p := range prefixes {
		p = p.Masked()
		b.AddPrefix(p)
		if Overlaps(p, cut) {
			touched++
		}
	}
	for _, c := range cut {
		b.RemovePrefix(c.Masked())
	}
	set, err := b.IPSet()
	if err != nil {
		return nil, touched
	}
	return set.Prefixes(), touched
}

// ParseSet parses a block_set's prefixes, rejecting anything that is not a
// masked prefix or that CheckFeedPrefix refuses.
func ParseSet(prefixes []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(prefixes))
	for _, s := range prefixes {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("bad prefix %q", s)
		}
		if p != p.Masked() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
			return nil, fmt.Errorf("prefix %q is not in canonical form", s)
		}
		if err := CheckFeedPrefix(p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// Feed prefixes may be no wider than these. A feed that lists 128.0.0.0/1
// would otherwise drop half of IPv4. Hardcoded on purpose (extensibility map,
// "Keep hardcoded").
const (
	MinFeedBits4 = 8
	MinFeedBits6 = 16
)

// SpecialRanges are never part of a feed set: private networks, loopback,
// link-local (including cloud metadata and IPv6 router addresses), multicast
// and reserved space. Reputation feeds list public addresses; one of these in
// a feed is a mistake or poisoning.
var SpecialRanges = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
	"224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "::ffff:0:0/96", "fc00::/7", "fe80::/10", "ff00::/8",
)

func mustPrefixes(in ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(in))
	for i, s := range in {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// CheckFeedPrefix refuses a feed prefix that is too wide or overlaps a
// special range. The daemon (Decide, intel) and the enforcer both run it.
func CheckFeedPrefix(p netip.Prefix) error {
	minBits := MinFeedBits6
	if p.Addr().Is4() {
		minBits = MinFeedBits4
	}
	if p.Bits() < minBits {
		return fmt.Errorf("prefix %s is wider than /%d", p, minBits)
	}
	if Overlaps(p, SpecialRanges) {
		return fmt.Errorf("prefix %s overlaps a private or reserved range", p)
	}
	return nil
}

// CheckBanAddr refuses a block_ip target that is not a plain unicast
// address. A zone ("fe80::1%eth0", "2001:db8::5%x") is refused: Prefix.Contains
// is always false for a zoned address, so it would slip past never_touch while
// the actuator bans the address without the zone. The daemon and the enforcer
// both run it.
func CheckBanAddr(addr netip.Addr) error {
	if addr.Zone() != "" {
		return errors.New("target has an IPv6 zone")
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() && !addr.IsPrivate() {
		return errors.New("target is not a unicast address")
	}
	return nil
}
