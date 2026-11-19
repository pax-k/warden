// Package evidence turns an incident into facts computed by warden itself
// from stored events: counts, distinct users, success after failures, first
// and last seen, path and User-Agent classes, network owner, reputation and
// warninglist hits, ban state.
//
// Rule: never ask a model for anything code can compute (lists, dates,
// counts). Models judge these facts; raw, attacker-controlled log lines are
// at most quoted as extras.
//
// The output is deterministic (sorted, bucketed, times rounded to the minute)
// so it can be hashed: the same facts give the same Hash, which lets the
// analyst skip incidents whose evidence has not changed.
package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Version changes when the evidence format changes (it is part of the hash).
const Version = 5

// Lookback is how far before the incident opened events are considered.
const Lookback = 24 * time.Hour

// maxEvents bounds the scan per incident.
const maxEvents = 20000

// Evidence is the trusted, code-computed view of an incident.
type Evidence struct {
	Version  int           `json:"v"`
	Incident IncidentFacts `json:"incident"`
	Source   *SourceFacts  `json:"source,omitempty"` // for src_ip incidents
	Network  *NetworkFacts `json:"network,omitempty"`
	Intel    *IntelFacts   `json:"intel,omitempty"`
	History  HistoryFacts  `json:"history"`
	Window   [2]string     `json:"window"` // events considered: from, to (RFC3339, minutes)
	Hash     string        `json:"-"`
}

// IncidentFacts summarize the incident's own signals.
type IncidentFacts struct {
	Key      string   `json:"key"`
	Severity string   `json:"severity"`
	Signals  string   `json:"signals"` // bucketed count
	Rules    []string `json:"rules"`   // distinct rule ids, sorted
	// Labels the rules declared (merged: highest confidence and
	// spoofability, union of ATT&CK techniques).
	Confidence int      `json:"confidence,omitempty"`
	Spoofable  int      `json:"spoofable,omitempty"`
	Attack     []string `json:"attack,omitempty"`
	// CVE ids the matched requests probed for (CVE path-probe packs).
	CVE []string `json:"cve,omitempty"`
	// Exploits says which of them are known exploited (CISA KEV) and how
	// likely exploitation is (FIRST EPSS), KEV first; at most 10.
	Exploits []model.CVEFact `json:"exploits,omitempty"`
	// Linked says why signals with other keys joined: "<rule> via <file,
	// dir or pid> of <anchor rule>", sorted and distinct. Only warden's own
	// rule ids and entity kinds, never the shared value.
	Linked []string `json:"linked,omitempty"`
}

// SourceFacts are computed from the source address's stored events.
type SourceFacts struct {
	Events                string            `json:"events"`                   // bucketed total
	ByKind                map[string]string `json:"by_kind"`                  // kind -> bucketed count
	FirstSeen             string            `json:"first_seen"`               // minute
	LastSeen              string            `json:"last_seen"`                // minute
	Services              []string          `json:"services,omitempty"`       // ssh, http, …
	DistinctUsers         string            `json:"distinct_users,omitempty"` // bucketed; names are attacker-controlled and left out
	FailedLogins          string            `json:"failed_logins,omitempty"`
	SuccessAfterFailures  bool              `json:"success_after_failures"`
	FirstSuccessAfterFail string            `json:"first_success_after_failures,omitempty"`
	HTTPStatus            map[string]string `json:"http_status,omitempty"`  // 2xx/3xx/4xx/5xx -> bucketed
	PathClasses           []string          `json:"path_classes,omitempty"` // what was probed
	UAClasses             []string          `json:"ua_classes,omitempty"`
	Truncated             bool              `json:"truncated,omitempty"`
}

// NetworkFacts come from the GeoIP enricher's fields on the events.
type NetworkFacts struct {
	Country  string `json:"country,omitempty"`
	ASN      string `json:"asn,omitempty"`
	Org      string `json:"org,omitempty"`
	Hosting  bool   `json:"hosting"`
	Provider string `json:"provider,omitempty"`
	// Edge is "kind:provider" when the source is a CDN, WAF or cloud range
	// (enricher.cdncheck), e.g. "waf:cloudflare".
	Edge string `json:"edge,omitempty"`
	// Anon names anonymiser networks the source exits from ("tor"), from
	// enricher.iplist lists with an anon label: the real client is unknown
	// and its next attempt may come from another exit.
	Anon []string `json:"anon,omitempty"`
}

// IntelFacts come from the reputation and warninglist enrichers' fields.
type IntelFacts struct {
	Lists      []string `json:"lists,omitempty"`      // reputation lists the address is on
	Confidence int      `json:"confidence,omitempty"` // highest confidence of those lists (0-3)
	Count      int      `json:"count,omitempty"`      // most independent providers listing it at once (intel.count)
	Benign     []string `json:"benign,omitempty"`     // warninglists: CDN, crawler or research scanner
}

// HistoryFacts are about earlier handling of this key.
type HistoryFacts struct {
	PastIncidents string `json:"past_incidents"` // bucketed, excluding this one
	BannedNow     bool   `json:"banned_now"`
	BanExpires    string `json:"ban_expires,omitempty"`
	Protected     bool   `json:"never_touch,omitempty"`
}

// Bucket turns a count into a stable label: exact up to 10, then ranges.
// Small changes in large counts then do not change the evidence hash.
func Bucket(n int) string {
	switch {
	case n <= 10:
		return itoa(n)
	case n < 50:
		return "10+"
	case n < 100:
		return "50+"
	case n < 1000:
		return "100+"
	default:
		return "1000+"
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func minute(t time.Time) string { return t.UTC().Truncate(time.Minute).Format(time.RFC3339) }

// pathClasses maps a probed path or URI to what it was after. Lower-case
// substrings, checked in order.
var pathClasses = []struct{ class, marker string }{
	{"traversal", "../"}, {"traversal", "..%2f"}, {"traversal", "/etc/passwd"}, {"traversal", "/proc/self"},
	{"injection", "<script"}, {"injection", "union select"}, {"injection", "${jndi:"}, {"injection", "{{"},
	{"secrets", "/.env"}, {"secrets", "/.aws"}, {"secrets", "/.ssh"}, {"secrets", "/.htpasswd"}, {"secrets", "/config.json"}, {"secrets", "/wp-config"},
	{"vcs", "/.git"}, {"vcs", "/.svn"}, {"vcs", "/.hg"}, {"vcs", "/.ds_store"},
	{"wordpress", "/wp-"}, {"wordpress", "/xmlrpc.php"},
	{"admin", "/phpmyadmin"}, {"admin", "/pma/"}, {"admin", "/adminer"}, {"admin", "/admin"}, {"admin", "/server-status"}, {"admin", "/actuator"}, {"admin", "/manager/"},
	{"exploit", "/vendor/phpunit"}, {"exploit", "/cgi-bin/"}, {"exploit", "/boaform"}, {"exploit", "/hnap1"}, {"exploit", "/shell"},
}

// PathClass returns the class of a request path/URI, or "".
func PathClass(pathOrURI string) string {
	lo := strings.ToLower(pathOrURI)
	for _, pc := range pathClasses {
		if strings.Contains(lo, pc.marker) {
			return pc.class
		}
	}
	return ""
}

// Store is what Build reads.
type Store interface {
	ScanEvents(ctx context.Context, q module.EventQuery, fn func(model.Event) bool) error
	CountPastIncidents(ctx context.Context, key, exclude string, limit int) (int, error)
	ActiveReceipts(ctx context.Context, now time.Time) ([]model.Receipt, error)
}

var _ Store = store.Backend(nil)

// Build computes the evidence for an incident. protected reports whether an
// address is in never_touch (may be nil).
// cves, when not nil, looks up KEV and EPSS facts for the incident's CVE labels.
func Build(ctx context.Context, st Store, inc *model.Incident, now time.Time, protected func(netip.Addr) bool, cves func([]string) []model.CVEFact) (*Evidence, error) {
	ev := &Evidence{Version: Version}
	rules := map[string]bool{}
	for _, s := range inc.Signals {
		rules[s.RuleID] = true
	}
	ev.Incident = IncidentFacts{Key: inc.Key, Severity: inc.Severity.String(), Signals: Bucket(len(inc.Signals)), Rules: sorted(rules)}
	if len(inc.Links) > 0 {
		linked := map[string]bool{}
		for _, l := range inc.Links {
			linked[l.Rule+" via "+l.Via+" of "+l.Anchor] = true
		}
		ev.Incident.Linked = sorted(linked)
	}
	if l := inc.Labels; l != nil {
		ev.Incident.Confidence, ev.Incident.Spoofable = l.Confidence, l.Spoofable
		ev.Incident.Attack = slices.Sorted(slices.Values(l.Attack))
		if len(l.CVE) > 0 {
			ev.Incident.CVE = slices.Sorted(slices.Values(l.CVE))
			if cves != nil {
				ev.Incident.Exploits = cves(ev.Incident.CVE)
				if len(ev.Incident.Exploits) > 10 {
					ev.Incident.Exploits = ev.Incident.Exploits[:10]
				}
			}
		}
	}
	from, to := inc.Opened.Add(-Lookback), inc.Updated.Add(time.Minute)
	ev.Window = [2]string{minute(from), minute(to)}

	// Counted in SQL, up to the top bucket (1000+), instead of decoding them.
	n, err := st.CountPastIncidents(ctx, inc.Key, inc.ID, 1000)
	if err != nil {
		return nil, err
	}
	ev.History.PastIncidents = Bucket(n)

	ipStr, ok := model.KeyField(inc.Key, "src_ip")
	addr, err := netip.ParseAddr(ipStr)
	if !ok || err != nil {
		return finish(ev)
	}
	if protected != nil && protected(addr) {
		ev.History.Protected = true
	}
	if rs, err := st.ActiveReceipts(ctx, now); err == nil {
		for _, r := range rs {
			if r.Kind == model.ActBlockIP && r.Target == addr.String() {
				ev.History.BannedNow, ev.History.BanExpires = true, minute(r.Expires)
			}
		}
	}

	var (
		total, failed                int
		byKind                       = map[string]int{}
		users, services              = map[string]bool{}, map[string]bool{}
		paths, uas                   = map[string]bool{}, map[string]bool{}
		status                       = map[string]int{}
		first, last, failSeen, okAft time.Time
		net                          NetworkFacts
		lists, benign, anon          = map[string]bool{}, map[string]bool{}, map[string]bool{}
		intelConf, intelCount        int
		truncated                    bool
	)
	// Order matters for "success after failures": collect, then sort by time.
	var auth []model.Event
	err = st.ScanEvents(ctx, module.EventQuery{SrcIP: addr.String(), Since: from, Until: to}, func(e model.Event) bool {
		total++
		if total > maxEvents {
			truncated = true
			return false
		}
		byKind[e.Kind]++
		if first.IsZero() || e.Time.Before(first) {
			first = e.Time
		}
		if e.Time.After(last) {
			last = e.Time
		}
		if s := e.Fields["service"]; s != "" {
			services[s] = true
		}
		if e.User != "" {
			users[e.User] = true
		}
		switch e.Kind {
		case model.KindAuthFail, model.KindAuthOK, model.KindAuthInvalid:
			auth = append(auth, e)
		case model.KindHTTPRequest:
			if c := e.Fields["status"]; len(c) == 3 {
				status[c[:1]+"xx"]++
			}
			if pc := PathClass(e.Fields["uri"]); pc != "" {
				paths[pc] = true
			} else if pc := PathClass(e.Fields["path"]); pc != "" {
				paths[pc] = true
			}
			if c := e.Fields["ua_class"]; c != "" {
				uas[c] = true
			}
		}
		if c := e.Fields["geo.country"]; c != "" && net.Country == "" {
			net.Country = c
		}
		if a := e.Fields["geo.asn"]; a != "" && net.ASN == "" {
			net.ASN, net.Org = a, e.Fields["geo.org"]
		}
		if e.Fields["geo.hosting"] == "true" {
			net.Hosting, net.Provider = true, e.Fields["geo.provider"]
		}
		if k := e.Fields["cdn.kind"]; k != "" && net.Edge == "" {
			net.Edge = k + ":" + e.Fields["cdn.provider"]
		}
		for l := range strings.SplitSeq(e.Fields["intel.lists"], ",") {
			if l != "" {
				lists[l] = true
			}
		}
		for l := range strings.SplitSeq(e.Fields["intel.benign"], ",") {
			if l != "" {
				benign[l] = true
			}
		}
		if c, err := strconv.Atoi(e.Fields["intel.confidence"]); err == nil {
			intelConf = max(intelConf, c)
		}
		if c, err := strconv.Atoi(e.Fields["intel.count"]); err == nil {
			intelCount = max(intelCount, c)
		}
		for a := range strings.SplitSeq(e.Fields["net.anon"], ",") {
			if a != "" {
				anon[a] = true
			}
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if total == 0 {
		return finish(ev)
	}
	sort.SliceStable(auth, func(i, j int) bool { return auth[i].Time.Before(auth[j].Time) })
	for _, a := range auth {
		switch a.Kind {
		case model.KindAuthFail, model.KindAuthInvalid:
			failed++
			if failSeen.IsZero() {
				failSeen = a.Time
			}
		case model.KindAuthOK:
			if !failSeen.IsZero() && okAft.IsZero() {
				okAft = a.Time
			}
		}
	}
	src := &SourceFacts{
		Events: Bucket(total), ByKind: map[string]string{}, FirstSeen: minute(first), LastSeen: minute(last),
		Services: sorted(services), PathClasses: sorted(paths), UAClasses: sorted(uas), Truncated: truncated,
	}
	for k, n := range byKind {
		src.ByKind[k] = Bucket(n)
	}
	if len(users) > 0 {
		src.DistinctUsers = Bucket(len(users))
	}
	if failed > 0 {
		src.FailedLogins = Bucket(failed)
	}
	if !okAft.IsZero() {
		src.SuccessAfterFailures, src.FirstSuccessAfterFail = true, minute(okAft)
	}
	if len(status) > 0 {
		src.HTTPStatus = map[string]string{}
		for k, n := range status {
			src.HTTPStatus[k] = Bucket(n)
		}
	}
	ev.Source = src
	if len(anon) > 0 {
		net.Anon = sorted(anon)
	}
	if net.Country != "" || net.ASN != "" || net.Org != "" || net.Hosting || net.Provider != "" || net.Edge != "" || len(net.Anon) > 0 {
		ev.Network = &net
	}
	if len(lists) > 0 || len(benign) > 0 {
		ev.Intel = &IntelFacts{Lists: sorted(lists), Confidence: intelConf, Count: intelCount, Benign: sorted(benign)}
		if len(ev.Intel.Lists) == 0 {
			ev.Intel.Lists = nil
		}
		if len(ev.Intel.Benign) == 0 {
			ev.Intel.Benign = nil
		}
	}
	return finish(ev)
}

func sorted(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// finish computes the hash. encoding/json sorts map keys, so the encoding is
// stable.
func finish(ev *Evidence) (*Evidence, error) {
	b, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	ev.Hash = hex.EncodeToString(sum[:])
	return ev, nil
}

// JSON renders the evidence (indented) for a prompt.
func (ev *Evidence) JSON() string {
	b, _ := json.MarshalIndent(ev, "", "  ")
	return string(b)
}
