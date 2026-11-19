// Package intel downloads, validates and loads IP reputation lists (Spamhaus
// DROP, abuse.ch Feodo, blocklist.de, or the operator's own) into immutable
// prefix sets. enricher.iplist reads them; `warden intel update` keeps them
// current.
//
// A list is evidence, not a verdict: rules and the analyst weigh a hit, and
// nothing is blocked only because an address is listed.
package intel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"go4.org/netipx"

	"github.com/pax-k/warden/internal/policy"
)

// List describes one source.
type List struct {
	Name       string        `yaml:"name" json:"name"`
	URL        string        `yaml:"url" json:"url"`
	Format     string        `yaml:"format" json:"format"`         // plain | spamhaus-json | threatfox-json | taxii | misp | auto (default)
	Refresh    time.Duration `yaml:"refresh" json:"refresh"`       // how often `intel update` downloads it
	Confidence int           `yaml:"confidence" json:"confidence"` // 0-3: how sure a listed address is hostile
	Licence    string        `yaml:"licence_note" json:"licence_note"`
	MaxBytes   int64         `yaml:"max_bytes" json:"max_bytes"` // download size cap
	MaxAge     time.Duration `yaml:"max_age" json:"max_age"`     // older copies are not used
	// MinRatio is the shrink guard: a download with fewer than MinRatio
	// times the previous copy's prefixes is refused (the previous copy
	// stays), because a list that halves overnight is more often broken
	// upstream than suddenly clean. 0 means DefaultMinRatio; lists whose
	// previous copy had fewer than ShrinkMinPrev prefixes are not checked.
	MinRatio float64 `yaml:"min_ratio" json:"min_ratio,omitempty"`
	// KeyEnv names an environment variable holding the operator's API key
	// for a keyed source; it is sent in the KeyHeader request header. The
	// key never appears in config files, metadata or logs.
	KeyEnv    string `yaml:"key_env" json:"key_env,omitempty"`
	KeyHeader string `yaml:"key_header" json:"key_header,omitempty"`
	// BlockSet makes the list a feed set (ADR 0007): it starts in monitor
	// mode, and once an operator promotes it, its addresses are dropped by the
	// enforcer. Off by default: a list is evidence only.
	BlockSet bool `yaml:"block_set" json:"block_set,omitempty"`
	// PostBody, when set, is sent as a JSON POST instead of a GET (APIs
	// such as ThreatFox's).
	PostBody string `yaml:"post_body" json:"post_body,omitempty"`
	// NoRedistribute marks lists whose terms forbid passing them on: a feed
	// set made from one is never served to other systems (decisions stream).
	NoRedistribute bool `yaml:"no_redistribute" json:"no_redistribute,omitempty"`
	// Provider groups lists that come from the same source (abuse.ch runs
	// both feodo and threatfox): intel.count counts providers, not lists,
	// so one provider's lists never corroborate each other. Empty means the
	// list is its own provider.
	Provider string `yaml:"provider" json:"provider,omitempty"`
	// Anon, when set, makes the list a label instead of a reputation list:
	// a hit sets net.anon=<Anon> (e.g. "tor") and is not in intel.lists,
	// intel.confidence or intel.count. Anonymiser exits carry many people's
	// traffic; being one is not hostile.
	Anon string `yaml:"anon" json:"anon,omitempty"`
}

// ProviderName is the list's provider, or its name when it has none.
func (l List) ProviderName() string {
	if l.Provider != "" {
		return l.Provider
	}
	return l.Name
}

// Shrink guard defaults (List.MinRatio).
const (
	DefaultMinRatio = 0.5
	ShrinkMinPrev   = 100
)

// ErrShrunk marks a download refused by the shrink guard; `warden intel
// update --allow-shrink` accepts it once.
var ErrShrunk = errors.New("list shrank")

// Builtin lists need no account or key. All are off until enabled in the
// enricher.iplist config.
var Builtin = []List{
	{
		Name: "spamhaus-drop", URL: "https://www.spamhaus.org/drop/drop_v4.json", Format: "spamhaus-json",
		Refresh: 12 * time.Hour, Confidence: 3, Provider: "spamhaus",
		Licence: "Spamhaus DROP (Don't Route Or Peer): netblocks hijacked or leased by criminals. Free to use; see https://www.spamhaus.org/drop/ and its terms. Fetch at most once an hour.",
	},
	{
		Name: "spamhaus-drop-v6", URL: "https://www.spamhaus.org/drop/drop_v6.json", Format: "spamhaus-json",
		Refresh: 12 * time.Hour, Confidence: 3, Provider: "spamhaus",
		Licence: "Spamhaus DROP for IPv6; same terms as spamhaus-drop.",
	},
	{
		Name: "feodo", URL: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", Format: "plain",
		Refresh: 6 * time.Hour, Confidence: 3, Provider: "abuse.ch",
		Licence: "abuse.ch Feodo Tracker botnet C2 servers, CC0 (https://feodotracker.abuse.ch/blocklist/).",
	},
	{
		Name: "blocklist-de", URL: "https://lists.blocklist.de/lists/all.txt", Format: "plain",
		Refresh: 6 * time.Hour, Confidence: 2, Provider: "blocklist.de",
		Licence: "blocklist.de: addresses reported by fail2ban users for attacks in the last 48 hours. Free to use (https://www.blocklist.de). Noisier: confidence 2.",
	},
	{
		Name: "cins-army", URL: "https://cinsscore.com/list/ci-badguys.txt", Format: "plain",
		Refresh: 6 * time.Hour, Confidence: 2, Provider: "cins", NoRedistribute: true,
		Licence: "CINS Army list (Sentinel IPS / Collective Intelligence Network Security): addresses seen attacking its sensors, about 15k. Free download; no licence is published, so it is not redistributed (https://cinsscore.com).",
	},
	{
		Name: "et-compromised", URL: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", Format: "plain",
		Refresh: 12 * time.Hour, Confidence: 2, Provider: "proofpoint-et", NoRedistribute: true,
		Licence: "Proofpoint Emerging Threats compromised hosts: addresses known to be compromised and attacking. Free download from the ET Open rule server; no separate licence is published for the list, so it is not redistributed (https://rules.emergingthreats.net).",
	},
	{
		Name: "greensnow", URL: "https://blocklist.greensnow.co/greensnow.txt", Format: "plain",
		Refresh: 6 * time.Hour, Confidence: 2, Provider: "greensnow", NoRedistribute: true,
		Licence: "GreenSnow: addresses seen brute-forcing or scanning (SSH, FTP, mail, web) on its sensors. Free download; no licence is published, so it is not redistributed (https://greensnow.co).",
	},
	// A label, not a reputation list: sets net.anon=tor.
	{
		Name: "tor-exits", URL: "https://check.torproject.org/torbulkexitlist", Format: "plain",
		Refresh: 1 * time.Hour, Confidence: 0, Provider: "tor-project", Anon: "tor",
		Licence: "Tor Project exit relay addresses (https://check.torproject.org/torbulkexitlist), public data from the Tor Project. Sets net.anon=tor, not intel.lists: a Tor exit carries many people's traffic, and the attacker's next attempt comes from another exit.",
	},
	// Keyed: these need the operator's own (free) account key.
	{
		Name: "threatfox", URL: "https://threatfox-api.abuse.ch/api/v1/", Format: "threatfox-json",
		PostBody: `{"query":"get_iocs","days":1}`, KeyEnv: "THREATFOX_AUTH_KEY", KeyHeader: "Auth-Key",
		Refresh: 6 * time.Hour, Confidence: 2, Provider: "abuse.ch",
		Licence: "abuse.ch ThreatFox IOCs of the last day (IP and IP:port, mostly malware C2), CC0; needs a free abuse.ch Auth-Key in THREATFOX_AUTH_KEY (https://threatfox.abuse.ch).",
	},
	{
		Name: "abuseipdb", URL: "https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90&plaintext", Format: "plain",
		KeyEnv: "ABUSEIPDB_KEY", KeyHeader: "Key", NoRedistribute: true,
		Refresh: 24 * time.Hour, Confidence: 2, Provider: "abuseipdb",
		Licence: "AbuseIPDB blacklist (abuse confidence >= 90); needs your AbuseIPDB APIv2 key in ABUSEIPDB_KEY. Its terms forbid redistributing the list; the free plan allows a few downloads a day (https://www.abuseipdb.com).",
	},
}

// Defaults fills unset fields from the built-in list of the same name and
// general defaults.
func (l List) Defaults() List {
	for _, b := range Builtin {
		if b.Name == l.Name {
			if l.URL == "" {
				l.URL = b.URL
			}
			if l.Format == "" {
				l.Format = b.Format
			}
			if l.Refresh == 0 {
				l.Refresh = b.Refresh
			}
			if l.Confidence == 0 {
				l.Confidence = b.Confidence
			}
			if l.Licence == "" {
				l.Licence = b.Licence
			}
			if l.PostBody == "" {
				l.PostBody = b.PostBody
			}
			l.NoRedistribute = l.NoRedistribute || b.NoRedistribute
			if l.Provider == "" {
				l.Provider = b.Provider
			}
			if l.Anon == "" {
				l.Anon = b.Anon
			}
			if l.KeyEnv == "" && l.KeyHeader == "" {
				l.KeyEnv, l.KeyHeader = b.KeyEnv, b.KeyHeader
			}
		}
	}
	if l.Format == "" {
		l.Format = "auto"
	}
	if l.Refresh == 0 {
		l.Refresh = 24 * time.Hour
	}
	if l.MaxBytes == 0 {
		l.MaxBytes = 32 << 20
	}
	if l.MaxAge == 0 {
		l.MaxAge = 7 * 24 * time.Hour
	}
	if l.MinRatio == 0 {
		l.MinRatio = DefaultMinRatio
	}
	return l
}

var (
	nameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,40}$`)
	envRE    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	headerRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	labelRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,40}$`)
)

// Validate checks a list after Defaults.
func (l List) Validate() error {
	switch {
	case !nameRE.MatchString(l.Name):
		return fmt.Errorf("intel list %q: name must be lowercase letters, digits and dashes", l.Name)
	case l.URL == "":
		return fmt.Errorf("intel list %s: url is required (not a built-in list)", l.Name)
	case !strings.HasPrefix(l.URL, "https://") && !strings.HasPrefix(l.URL, "http://") && !strings.HasPrefix(l.URL, "file://"):
		return fmt.Errorf("intel list %s: url must be http(s):// or file://", l.Name)
	case l.KeyEnv != "" && PlainHTTP(l.URL):
		return fmt.Errorf("intel list %s: an API key is never sent over plain http; use an https:// url", l.Name)
	case l.Confidence < 0 || l.Confidence > 3:
		return fmt.Errorf("intel list %s: confidence is 0-3", l.Name)
	case l.MinRatio < 0 || l.MinRatio > 1:
		return fmt.Errorf("intel list %s: min_ratio is between 0 and 1 (0.01 all but turns the shrink guard off)", l.Name)
	case !validFormats[l.Format]:
		return fmt.Errorf("intel list %s: format must be plain, spamhaus-json, threatfox-json, taxii, misp or auto", l.Name)
	case l.Format == "taxii" && l.PostBody != "":
		return fmt.Errorf("intel list %s: a TAXII collection is read with GET; post_body does not apply", l.Name)
	case l.PostBody != "" && !json.Valid([]byte(l.PostBody)):
		return fmt.Errorf("intel list %s: post_body must be JSON", l.Name)
	case (l.KeyEnv == "") != (l.KeyHeader == ""):
		return fmt.Errorf("intel list %s: key_env and key_header go together", l.Name)
	case l.KeyEnv != "" && !envRE.MatchString(l.KeyEnv):
		return fmt.Errorf("intel list %s: key_env must be an environment variable name", l.Name)
	case l.KeyHeader != "" && !headerRE.MatchString(l.KeyHeader):
		return fmt.Errorf("intel list %s: key_header must be a header name", l.Name)
	case l.Provider != "" && !labelRE.MatchString(l.Provider):
		return fmt.Errorf("intel list %s: provider must be lowercase letters, digits, dots and dashes", l.Name)
	case l.Anon != "" && !labelRE.MatchString(l.Anon):
		return fmt.Errorf("intel list %s: anon must be lowercase letters, digits, dots and dashes", l.Name)
	}
	return nil
}

// Parse reads a list in the given format into sorted, de-duplicated
// prefixes. Plain lists hold one address or CIDR per line; '#' and ';' start
// comments, and anything after the first field is ignored. Spamhaus JSON is
// one object per line with a "cidr" field.
var validFormats = map[string]bool{"auto": true, "plain": true, "spamhaus-json": true, "threatfox-json": true, "taxii": true, "misp": true}

func Parse(r io.Reader, format string) ([]netip.Prefix, error) {
	switch format {
	case "threatfox-json":
		return parseThreatFox(r)
	case "taxii":
		return parseTAXII(r, time.Now())
	case "misp":
		return parseMISP(r)
	}
	br := bufio.NewReader(r)
	if format == "" || format == "auto" {
		format = "plain"
		if b, err := br.Peek(64); err == nil || len(b) > 0 {
			if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '{' {
				format = "spamhaus-json"
			}
		}
	}
	var b netipx.IPSetBuilder
	sc := bufio.NewScanner(br)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	n, bad := 0, 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		var tok string
		if format == "spamhaus-json" {
			var rec struct {
				CIDR string `json:"cidr"`
			}
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				bad++
				continue
			}
			if rec.CIDR == "" {
				continue // the metadata record
			}
			tok = rec.CIDR
		} else {
			f := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == ';' || r == '#' || r == ',' })
			if len(f) == 0 {
				continue
			}
			tok = f[0]
		}
		p, err := parsePrefix(tok)
		if errors.Is(err, errTooWide) {
			continue // well-formed but refused; not a format problem
		}
		if err != nil {
			bad++
			continue
		}
		b.AddPrefix(p)
		n++
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if bad > 0 && bad > n/10 {
		return nil, fmt.Errorf("%d of %d entries do not parse; wrong format?", bad, bad+n)
	}
	set, err := cleanSet(&b)
	if err != nil {
		return nil, err
	}
	return set.Prefixes(), nil
}

// errTooWide marks a prefix wider than policy allows for any feed or list.
var errTooWide = errors.New("prefix too wide")

// cleanSet builds the set with the special ranges (private, loopback,
// link-local, multicast, reserved) cut out. A reputation list never needs
// them, and a poisoned one must not turn them into a ban or a feed set.
func cleanSet(b *netipx.IPSetBuilder) (*netipx.IPSet, error) {
	for _, p := range policy.SpecialRanges {
		b.RemovePrefix(p)
	}
	return b.IPSet()
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return p, err
		}
		if p.Addr().Is4In6() && p.Bits() < 96 {
			// Wider than all of IPv4; also has no IPv4 form.
			return netip.Prefix{}, fmt.Errorf("%w: %s", errTooWide, s)
		}
		p = policy.UnmapPrefix(p)
		minBits := policy.MinFeedBits6
		if p.Addr().Is4() {
			minBits = policy.MinFeedBits4
		}
		if p.Bits() < minBits {
			return netip.Prefix{}, fmt.Errorf("%w: %s", errTooWide, p)
		}
		return p, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Meta is stored next to each downloaded list.
type Meta struct {
	Name     string    `json:"name"`
	URL      string    `json:"url"`
	Updated  time.Time `json:"updated"`
	Prefixes int       `json:"prefixes"`
	// SHA256 is the hash of the stored prefixes (one per line, sorted), so
	// two downloads with the same content have the same hash.
	SHA256 string `json:"sha256,omitempty"`
}

// Paths returns where a list and its metadata live in dir.
func Paths(dir, name string) (list, meta string) {
	return filepath.Join(dir, name+".txt"), filepath.Join(dir, name+".meta.json")
}

// ReadMeta reads a list's metadata; ok is false when it has never been
// downloaded.
func ReadMeta(dir, name string) (Meta, bool) {
	_, mp := Paths(dir, name)
	b, err := os.ReadFile(mp)
	if err != nil {
		return Meta{}, false
	}
	var m Meta
	if json.Unmarshal(b, &m) != nil {
		return Meta{}, false
	}
	return m, true
}

// Update downloads every list that is due (or all with force), checks it and
// replaces the local copy atomically. A failed or suspicious download leaves
// the previous copy in place.
func Update(ctx context.Context, client *http.Client, dir string, lists []List, now time.Time, force bool) []UpdateResult {
	return UpdateSources(ctx, client, ListSources(dir, lists), now, force)
}

func updateOne(ctx context.Context, client *http.Client, dir string, l List, prev Meta, had, allowShrink bool, now time.Time) (int, error) {
	if err := l.Validate(); err != nil {
		return 0, err
	}
	var body []byte
	var err error
	if l.Format == "taxii" && !strings.HasPrefix(l.URL, "file://") {
		var objs []json.RawMessage
		if objs, err = TAXIIObjects(ctx, client, l); err == nil {
			body, err = json.Marshal(objs)
		}
	} else {
		body, err = fetch(ctx, client, l)
	}
	if err != nil {
		return 0, err
	}
	prefixes, err := Parse(bytes.NewReader(body), l.Format)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", l.Name, err)
	}
	if len(prefixes) == 0 && had && prev.Prefixes > 0 {
		return 0, fmt.Errorf("%s: download is empty but the last copy had %d entries; keeping it", l.Name, prev.Prefixes)
	}
	if ratio := l.MinRatio; !allowShrink && had && prev.Prefixes >= ShrinkMinPrev && ratio > 0 && float64(len(prefixes)) < ratio*float64(prev.Prefixes) {
		return 0, fmt.Errorf("%s: %w from %d to %d prefixes (below min_ratio %.2f); keeping the last copy. If the source really shrank, run `warden intel update --allow-shrink` once, or lower min_ratio", l.Name, ErrShrunk, prev.Prefixes, len(prefixes), ratio)
	}
	var content bytes.Buffer
	for _, p := range prefixes {
		content.WriteString(p.String())
		content.WriteByte('\n')
	}
	sum := sha256.Sum256(content.Bytes())
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "# %s from %s, %s\n", l.Name, l.URL, now.UTC().Format(time.RFC3339))
	buf.Write(content.Bytes())
	lp, mp := Paths(dir, l.Name)
	if err := writeAtomic(lp, buf.Bytes()); err != nil {
		return 0, err
	}
	mb, _ := json.Marshal(Meta{Name: l.Name, URL: l.URL, Updated: now.UTC(), Prefixes: len(prefixes), SHA256: hex.EncodeToString(sum[:])})
	return len(prefixes), writeAtomic(mp, mb)
}

func fetch(ctx context.Context, client *http.Client, l List) ([]byte, error) {
	var r io.ReadCloser
	if path, ok := strings.CutPrefix(l.URL, "file://"); ok {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		r = f
	} else {
		method, reqBody := http.MethodGet, io.Reader(nil)
		if l.PostBody != "" {
			method, reqBody = http.MethodPost, strings.NewReader(l.PostBody)
		}
		req, err := http.NewRequestWithContext(ctx, method, l.URL, reqBody)
		if err != nil {
			return nil, err
		}
		if l.PostBody != "" {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
		}
		req.Header.Set("User-Agent", "warden-intel/1 (+https://github.com/pax-k/warden)")
		if err := authorize(req, l); err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", l.Name, err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("%s: %s returned %s", l.Name, l.URL, resp.Status)
		}
		r = resp.Body
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, l.MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", l.Name, err)
	}
	if int64(len(b)) > l.MaxBytes {
		return nil, fmt.Errorf("%s: larger than max_bytes (%d); not used", l.Name, l.MaxBytes)
	}
	return b, nil
}

func writeAtomic(name string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(name), "."+filepath.Base(name)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), name)
}

// Set is an immutable group of loaded lists.
type Set struct {
	lists []loaded
}

type loaded struct {
	List
	set     *netipx.IPSet
	meta    Meta
	modTime time.Time
}

// Hit is a lookup result.
type Hit struct {
	Lists      []string // reputation lists, sorted names
	Confidence int      // highest of those lists
	// Count is how many independent providers list the address: lists of
	// one provider (feodo and threatfox, both abuse.ch) count once.
	Count int
	// Anon holds the labels of anonymiser lists (List.Anon, e.g. "tor")
	// the address is on, sorted; they are not part of Lists or Count.
	Anon []string
}

// ListHit is one list that contains an address, with the time of the copy
// that says so: the provenance of an intel.lists field.
type ListHit struct {
	List       string
	Provider   string
	Confidence int
	Anon       string    // anonymiser label, e.g. "tor"; empty for reputation lists
	Updated    time.Time // when the copy in use was downloaded
}

// Explain reports every list in use that contains addr, sorted by name.
func (s *Set) Explain(addr netip.Addr) []ListHit {
	if s == nil || !addr.IsValid() {
		return nil
	}
	addr = addr.Unmap()
	var out []ListHit
	for _, l := range s.lists {
		if l.set.Contains(addr) {
			out = append(out, ListHit{List: l.Name, Provider: l.ProviderName(), Confidence: l.Confidence, Anon: l.Anon, Updated: l.meta.Updated})
		}
	}
	return out
}

// Lookup reports which lists contain addr. ok is true when any list,
// reputation or anonymiser, does.
func (s *Set) Lookup(addr netip.Addr) (Hit, bool) {
	var h Hit
	if s == nil {
		return h, false
	}
	addr = addr.Unmap()
	var providers map[string]bool
	for _, l := range s.lists {
		if !l.set.Contains(addr) {
			continue
		}
		if l.Anon != "" {
			if !slices.Contains(h.Anon, l.Anon) {
				h.Anon = append(h.Anon, l.Anon)
			}
			continue
		}
		h.Lists = append(h.Lists, l.Name)
		h.Confidence = max(h.Confidence, l.Confidence)
		if providers == nil {
			providers = map[string]bool{}
		}
		providers[l.ProviderName()] = true
	}
	h.Count = len(providers)
	sort.Strings(h.Anon)
	return h, len(h.Lists) > 0 || len(h.Anon) > 0
}

// List states in ListStatus.
const (
	StateOK      = "ok"      // in use
	StateMissing = "missing" // never downloaded
	StateExpired = "expired" // older than max_age: not used
	StateBroken  = "broken"  // does not load, and there is no last good copy
	StateKept    = "kept"    // reload failed; the last good copy is still in use
)

// ListStatus describes one loaded (or missing) list.
type ListStatus struct {
	Name     string
	Prefixes int
	Updated  time.Time
	Problem  string // empty when in use
	State    string // StateOK, StateMissing, …
	Refresh  time.Duration
	MaxAge   time.Duration
	// From the list's definition, so the dashboard can say where it comes from.
	Provider   string // ProviderName()
	URL        string
	Licence    string
	Confidence int
	Anon       string
	BlockSet   bool
}

// statusOf starts a ListStatus from a list's definition.
func statusOf(l List) ListStatus {
	return ListStatus{
		Name: l.Name, State: StateOK, Refresh: l.Refresh, MaxAge: l.MaxAge,
		Provider: l.ProviderName(), URL: l.URL, Licence: l.Licence,
		Confidence: l.Confidence, Anon: l.Anon, BlockSet: l.BlockSet,
	}
}

// Status lists every configured list and whether it is in use.
func (s *Set) Status() []ListStatus {
	if s == nil {
		return nil
	}
	out := make([]ListStatus, 0, len(s.lists))
	for _, l := range s.lists {
		st := statusOf(l.List)
		st.Prefixes, st.Updated = l.meta.Prefixes, l.meta.Updated
		out = append(out, st)
	}
	return out
}

// Load reads the configured lists from dir into a new Set. Lists that are
// missing, unreadable or older than their max_age are left out and reported;
// prev, when given, supplies the last good copy of a list that fails to load.
func Load(dir string, lists []List, now time.Time, prev *Set) (*Set, []ListStatus, error) {
	s := &Set{}
	var status []ListStatus
	var errs []error
	for _, l := range lists {
		l = l.Defaults()
		lp, _ := Paths(dir, l.Name)
		st := statusOf(l)
		meta, ok := ReadMeta(dir, l.Name)
		fi, err := os.Stat(lp)
		switch {
		case !ok || err != nil:
			st.Problem, st.State = "not downloaded yet; run `warden intel update`", StateMissing
		case now.Sub(meta.Updated) > l.MaxAge:
			st.Problem, st.State = fmt.Sprintf("last updated %s, older than max_age %s; not used", meta.Updated.Format(time.RFC3339), l.MaxAge), StateExpired
			st.Updated = meta.Updated
		}
		if st.Problem != "" {
			status = append(status, st)
			continue
		}
		if old := prev.find(l.Name); old != nil && old.modTime.Equal(fi.ModTime()) && old.meta.Updated.Equal(meta.Updated) && old.meta.Prefixes == meta.Prefixes {
			old.List = l // config (confidence) may have changed
			s.lists = append(s.lists, *old)
			st.Prefixes, st.Updated = meta.Prefixes, meta.Updated
			status = append(status, st)
			continue
		}
		set, err := loadFile(lp)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", l.Name, err))
			if old := prev.find(l.Name); old != nil {
				s.lists = append(s.lists, *old)
				st.Problem, st.State = "reload failed, keeping the last good copy: "+err.Error(), StateKept
				st.Prefixes, st.Updated = old.meta.Prefixes, old.meta.Updated
			} else {
				st.Problem, st.State = "does not load: "+err.Error(), StateBroken
			}
			status = append(status, st)
			continue
		}
		s.lists = append(s.lists, loaded{List: l, set: set, meta: meta, modTime: fi.ModTime()})
		st.Prefixes, st.Updated = meta.Prefixes, meta.Updated
		status = append(status, st)
	}
	sort.Slice(s.lists, func(i, j int) bool { return s.lists[i].Name < s.lists[j].Name })
	return s, status, errors.Join(errs...)
}

func (s *Set) find(name string) *loaded {
	if s == nil {
		return nil
	}
	for i := range s.lists {
		if s.lists[i].Name == name {
			l := s.lists[i]
			return &l
		}
	}
	return nil
}

// ReadPrefixes reads a downloaded list's prefixes and metadata.
func ReadPrefixes(dir, name string) ([]netip.Prefix, Meta, error) {
	meta, ok := ReadMeta(dir, name)
	if !ok {
		return nil, meta, fmt.Errorf("%s: not downloaded yet; run `warden intel update`", name)
	}
	lp, _ := Paths(dir, name)
	set, err := loadFile(lp)
	if err != nil {
		return nil, meta, err
	}
	return set.Prefixes(), meta, nil
}

func loadFile(name string) (*netipx.IPSet, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	prefixes, err := Parse(f, "plain")
	if err != nil {
		return nil, err
	}
	var b netipx.IPSetBuilder
	for _, p := range prefixes {
		b.AddPrefix(p)
	}
	return cleanSet(&b)
}

// parseThreatFox reads a ThreatFox API answer ({"query_status":"ok",
// "data":[{"ioc":"1.2.3.4:443","ioc_type":"ip:port"},…]}); only IP IOCs count.
func parseThreatFox(r io.Reader) ([]netip.Prefix, error) {
	var doc struct {
		Status string `json:"query_status"`
		Data   []struct {
			IOC  string `json:"ioc"`
			Type string `json:"ioc_type"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(r, 256<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("not a ThreatFox API answer: %w", err)
	}
	if doc.Status != "ok" && doc.Status != "no_result" {
		return nil, fmt.Errorf("ThreatFox query_status %q", doc.Status)
	}
	var b netipx.IPSetBuilder
	for _, d := range doc.Data {
		ioc := d.IOC
		switch d.Type {
		case "ip:port":
			if i := strings.LastIndexByte(ioc, ':'); i > 0 {
				ioc = strings.Trim(ioc[:i], "[]")
			}
		case "ip":
		default:
			continue
		}
		if p, err := parsePrefix(ioc); err == nil {
			b.AddPrefix(p)
		}
	}
	set, err := cleanSet(&b)
	if err != nil {
		return nil, err
	}
	return set.Prefixes(), nil
}
