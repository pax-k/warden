package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"go4.org/netipx"
)

// Indicator sources (I5): a TAXII 2.1 collection (also how OpenCTI serves
// its indicators) and MISP's attribute search. Only indicators that are pure
// IP equality become list entries; everything else is counted and ignored,
// so a feed can never smuggle in a broader match.

// TAXIIObjects fetches a TAXII 2.1 objects endpoint page by page (more /
// next) and returns every object, up to the list's size cap.
func TAXIIObjects(ctx context.Context, client *http.Client, l List) ([]json.RawMessage, error) {
	var all []json.RawMessage
	next, size := "", int64(0)
	for page := 0; page < 10000; page++ {
		u, err := url.Parse(l.URL)
		if err != nil {
			return nil, err
		}
		q := u.Query()
		if next != "" {
			q.Set("next", next)
		}
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/taxii+json;version=2.1")
		req.Header.Set("User-Agent", "warden-intel/1 (+https://github.com/pax-k/warden)")
		if err := authorize(req, l); err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", l.Name, err)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, l.MaxBytes-size+1))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: TAXII server returned %s", l.Name, resp.Status)
		}
		size += int64(len(b))
		if size > l.MaxBytes {
			return nil, fmt.Errorf("%s: larger than max_bytes (%d); not used", l.Name, l.MaxBytes)
		}
		var env struct {
			More    bool              `json:"more"`
			Next    string            `json:"next"`
			Objects []json.RawMessage `json:"objects"`
		}
		if err := json.Unmarshal(b, &env); err != nil {
			return nil, fmt.Errorf("%s: not a TAXII 2.1 envelope: %w", l.Name, err)
		}
		all = append(all, env.Objects...)
		if !env.More || env.Next == "" {
			return all, nil
		}
		next = env.Next
	}
	return nil, fmt.Errorf("%s: more than 10000 TAXII pages", l.Name)
}

// authorize adds the list's key header, if it has one.
func authorize(req *http.Request, l List) error {
	if l.KeyEnv == "" {
		return nil
	}
	key := os.Getenv(l.KeyEnv)
	if key == "" {
		return fmt.Errorf("%s: key_env %s is not set; not downloading", l.Name, l.KeyEnv)
	}
	req.Header.Set(l.KeyHeader, key)
	return nil
}

// STIXIndicator is the part of a STIX 2.1 indicator warden reads.
type STIXIndicator struct {
	Type        string `json:"type"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	Pattern     string `json:"pattern"`
	PatternType string `json:"pattern_type"`
	ValidUntil  string `json:"valid_until"`
	Revoked     bool   `json:"revoked"`
}

// Usable reports whether an indicator still applies at now.
func (i STIXIndicator) Usable(now time.Time) bool {
	if i.Type != "indicator" || i.Revoked {
		return false
	}
	if i.ValidUntil != "" {
		if t, err := time.Parse(time.RFC3339, i.ValidUntil); err == nil && !t.After(now) {
			return false
		}
	}
	return true
}

var (
	ipCompRE = regexp.MustCompile(`(?i)(ipv4-addr|ipv6-addr):value\s*=\s*'([^']+)'`)
	ipRestRE = regexp.MustCompile(`(?i)[\[\]\s]|\bOR\b`)
)

// IPPattern returns the addresses of a STIX pattern that is only IP
// equality comparisons joined by OR, e.g. [ipv4-addr:value = '1.2.3.4'] OR
// [ipv4-addr:value = '5.6.7.0/24']. Anything else (AND, ports, other
// objects, qualifiers) returns ok false.
func IPPattern(pattern string) ([]netip.Prefix, bool) {
	ms := ipCompRE.FindAllStringSubmatch(pattern, -1)
	if len(ms) == 0 {
		return nil, false
	}
	if strings.TrimSpace(ipRestRE.ReplaceAllString(ipCompRE.ReplaceAllString(pattern, ""), "")) != "" {
		return nil, false
	}
	var out []netip.Prefix
	for _, m := range ms {
		p, err := parsePrefix(m[2])
		if err != nil {
			return nil, false
		}
		out = append(out, p)
	}
	return out, true
}

// parseTAXII reads the object array TAXIIObjects stored.
func parseTAXII(r io.Reader, now time.Time) ([]netip.Prefix, error) {
	var objs []STIXIndicator
	if err := json.NewDecoder(io.LimitReader(r, 512<<20)).Decode(&objs); err != nil {
		return nil, fmt.Errorf("not a list of STIX objects: %w", err)
	}
	var b netipx.IPSetBuilder
	for _, o := range objs {
		if !o.Usable(now) || (o.PatternType != "" && o.PatternType != "stix") {
			continue
		}
		if ps, ok := IPPattern(o.Pattern); ok {
			for _, p := range ps {
				b.AddPrefix(p)
			}
		}
	}
	set, err := cleanSet(&b)
	if err != nil {
		return nil, err
	}
	return set.Prefixes(), nil
}

// parseMISP reads a MISP attributes/restSearch answer; only ip-src / ip-dst
// (and their |port forms) marked to_ids count.
func parseMISP(r io.Reader) ([]netip.Prefix, error) {
	var doc struct {
		Response struct {
			Attribute []struct {
				Type  string `json:"type"`
				Value string `json:"value"`
				ToIDs bool   `json:"to_ids"`
			} `json:"Attribute"`
		} `json:"response"`
	}
	if err := json.NewDecoder(io.LimitReader(r, 512<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("not a MISP restSearch answer: %w", err)
	}
	var b netipx.IPSetBuilder
	for _, a := range doc.Response.Attribute {
		if !a.ToIDs {
			continue
		}
		v := a.Value
		switch a.Type {
		case "ip-src", "ip-dst":
		case "ip-src|port", "ip-dst|port":
			v, _, _ = strings.Cut(v, "|")
		default:
			continue
		}
		if p, err := parsePrefix(v); err == nil {
			b.AddPrefix(p)
		}
	}
	set, err := cleanSet(&b)
	if err != nil {
		return nil, err
	}
	return set.Prefixes(), nil
}
