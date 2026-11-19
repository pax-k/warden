package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// ScorerVersion changes when the scorer state's format changes (it is part
// of the state hash, so cached answers for the old format are not reused).
const ScorerVersion = 1

// HostFacts are what the operator's config says about this host that a
// judgement needs (Jev defaults: from config only, short fixed fields).
type HostFacts struct {
	Services  []string `json:"services,omitempty"` // ssh, http: what warden reads logs for
	BehindCDN bool     `json:"behind_cdn"`         // trusted_proxies is set
}

// ScorerState is the evidence rewritten for a scorer (J1): the behaviour,
// never the identity. It carries no address (only the key's type), no user
// name, no path or User-Agent string (only their classes), no raw line and
// no timestamp (only code-computed durations). Two sources that behave the
// same way from different addresses give the same state and the same hash.
type ScorerState struct {
	Version  int             `json:"v"`
	Incident ScorerIncident  `json:"incident"`
	Source   *ScorerSource   `json:"source,omitempty"`
	Network  *ScorerNetwork  `json:"network,omitempty"`
	Intel    *IntelFacts     `json:"intel,omitempty"`
	History  ScorerHistory   `json:"history"`
	Host     HostFacts       `json:"host"`
	Exploits []ScorerExploit `json:"exploits,omitempty"`

	hash string
	raw  []byte
}

// ScorerIncident is IncidentFacts without the key's value.
type ScorerIncident struct {
	KeyType    string   `json:"key_type"` // src_ip, user, src_ip+user
	Severity   string   `json:"severity"`
	Signals    string   `json:"signals"`
	Rules      []string `json:"rules"`
	Confidence int      `json:"confidence,omitempty"`
	Spoofable  int      `json:"spoofable,omitempty"`
	Attack     []string `json:"attack,omitempty"`
	CVE        []string `json:"cve,omitempty"`
}

// ScorerExploit is a CVE fact without its dates.
type ScorerExploit struct {
	ID         string  `json:"id"`
	KEV        bool    `json:"kev"`
	Ransomware bool    `json:"ransomware,omitempty"`
	EPSS       float64 `json:"epss,omitempty"`
}

func scorerExploits(in []model.CVEFact) []ScorerExploit {
	var out []ScorerExploit
	for _, c := range in {
		out = append(out, ScorerExploit{ID: c.ID, KEV: c.KEV, Ransomware: c.Ransomware, EPSS: c.EPSS})
	}
	return out
}

// ScorerSource is SourceFacts with durations instead of times.
type ScorerSource struct {
	Events               string            `json:"events"`
	ByKind               map[string]string `json:"by_kind,omitempty"`
	Services             []string          `json:"services,omitempty"`
	DistinctUsers        string            `json:"distinct_users,omitempty"`
	FailedLogins         string            `json:"failed_logins,omitempty"`
	SuccessAfterFailures bool              `json:"success_after_failures"`
	ActiveFor            string            `json:"active_for,omitempty"`
	HTTPStatus           map[string]string `json:"http_status,omitempty"`
	PathClasses          []string          `json:"path_classes,omitempty"`
	UAClasses            []string          `json:"ua_classes,omitempty"`
	Truncated            bool              `json:"truncated,omitempty"`
}

// ScorerNetwork keeps what the source's network is, not which one.
type ScorerNetwork struct {
	Hosting  bool     `json:"hosting"`
	Provider string   `json:"provider,omitempty"` // a cloud provider class from the GeoIP data
	Edge     string   `json:"edge,omitempty"`     // cdn:cloudflare, ...
	Anon     []string `json:"anon,omitempty"`     // tor, ...
}

// ScorerHistory is HistoryFacts with the ban's time left, not its expiry.
type ScorerHistory struct {
	PastIncidents string `json:"past_incidents"`
	BannedNow     bool   `json:"banned_now"`
	BanLeft       string `json:"ban_left,omitempty"`
	NeverTouch    bool   `json:"never_touch,omitempty"`
}

// Scorer rewrites evidence into the scorer state. now is the engine's
// clock, for the ban's time left.
func Scorer(ev *Evidence, host HostFacts, now time.Time) *ScorerState {
	st := &ScorerState{
		Version: ScorerVersion,
		Incident: ScorerIncident{
			KeyType: KeyType(ev.Incident.Key), Severity: ev.Incident.Severity, Signals: ev.Incident.Signals,
			Rules: ev.Incident.Rules, Confidence: ev.Incident.Confidence, Spoofable: ev.Incident.Spoofable,
			Attack: ev.Incident.Attack, CVE: ev.Incident.CVE,
		},
		Intel:    ev.Intel,
		Exploits: scorerExploits(ev.Incident.Exploits),
		History: ScorerHistory{
			PastIncidents: ev.History.PastIncidents, BannedNow: ev.History.BannedNow,
			BanLeft: durationBucket(now, ev.History.BanExpires), NeverTouch: ev.History.Protected,
		},
		Host: host,
	}
	if s := ev.Source; s != nil {
		st.Source = &ScorerSource{
			Events: s.Events, ByKind: s.ByKind, Services: s.Services, DistinctUsers: s.DistinctUsers,
			FailedLogins: s.FailedLogins, SuccessAfterFailures: s.SuccessAfterFailures,
			ActiveFor: between(s.FirstSeen, s.LastSeen), HTTPStatus: s.HTTPStatus,
			PathClasses: s.PathClasses, UAClasses: s.UAClasses, Truncated: s.Truncated,
		}
	}
	if n := ev.Network; n != nil {
		st.Network = &ScorerNetwork{Hosting: n.Hosting, Provider: n.Provider, Edge: n.Edge, Anon: n.Anon}
	}
	b, _ := json.Marshal(st) // encoding/json sorts map keys
	sum := sha256.Sum256(b)
	st.hash, st.raw = hex.EncodeToString(sum[:]), b
	return st
}

// Hash covers exactly the JSON that is sent.
func (st *ScorerState) Hash() string { return st.hash }

// JSON is the state as sent: the bytes the hash was computed over.
func (st *ScorerState) JSON() json.RawMessage { return st.raw }

// KeyType is an incident key's field names without their values:
// "src_ip:198.51.100.7|user:root" → "src_ip+user". Values can be attacker
// text and are never part of a scorer state.
func KeyType(key string) string {
	// A value may itself hold "|" or ":" (a user name is attacker text), so
	// only segments that look like a field name count, each once.
	var parts []string
	for _, seg := range strings.Split(key, "|") {
		name, _, ok := strings.Cut(seg, ":")
		if ok && isFieldName(name) && !slices.Contains(parts, name) {
			parts = append(parts, name)
		}
	}
	if len(parts) == 0 {
		return "other"
	}
	return strings.Join(parts, "+")
}

func isFieldName(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' && r != '.' {
			return false
		}
	}
	return true
}

// between buckets the time from one evidence minute to another.
func between(from, to string) string {
	a, err1 := time.Parse(time.RFC3339, from)
	b, err2 := time.Parse(time.RFC3339, to)
	if err1 != nil || err2 != nil {
		return ""
	}
	return DurationLabel(b.Sub(a))
}

// durationBucket buckets the time from now until an evidence minute; ""
// when it is past or missing.
func durationBucket(now time.Time, until string) string {
	t, err := time.Parse(time.RFC3339, until)
	if err != nil || !t.After(now) {
		return ""
	}
	return DurationLabel(t.Sub(now))
}

// DurationLabel turns a duration into a coarse label: models compare dates
// poorly, and small changes then don't change the state hash.
func DurationLabel(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "under 1 min"
	case d < 10*time.Minute:
		return "1+ min"
	case d < time.Hour:
		return "10+ min"
	case d < 6*time.Hour:
		return "1+ h"
	case d < 24*time.Hour:
		return "6+ h"
	default:
		return "1+ d"
	}
}
