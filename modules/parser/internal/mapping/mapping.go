// Package mapping is what parser.regex and parser.json share: routing
// records by tag or journald identifier, validating kinds and field names,
// parsing times, and building the event from mapped values.
package mapping

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pax-k/warden/modules/parser/internal/httpx"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
)

// MaxLine bounds the records a config-driven parser reads. Longer records are
// skipped and counted. Kept hardcoded: lines are attacker-controlled.
const MaxLine = 64 << 10

// MaxFields bounds how many fields one mapping may set.
const MaxFields = 64

// Route selects the records a parser handles.
type Route struct {
	// Tags are source tags (`tag:` on a source).
	Tags []string `yaml:"tags"`
	// Idents are journald SYSLOG_IDENTIFIER values. Any local user can set
	// one (`logger -t`), so pair them with Comms where it matters.
	Idents []string `yaml:"idents"`
	// Comms, when set, are the only journald _COMM values (set by journald
	// itself) accepted for records routed by ident.
	Comms []string `yaml:"comms"`
}

// Empty reports a route that accepts nothing.
func (r Route) Empty() bool { return len(r.Tags) == 0 && len(r.Idents) == 0 }

// Accepts reports whether the record is routed to this parser.
func (r Route) Accepts(rec *model.RawRecord) bool {
	for _, t := range r.Tags {
		if rec.Tag == t {
			return true
		}
	}
	if id := rec.Meta["ident"]; id != "" {
		for _, t := range r.Idents {
			if id == t {
				return true
			}
		}
	}
	return false
}

// Trusted reports whether a record routed by ident came from an accepted
// process. Records routed by tag, and routes without comms, are trusted.
func (r Route) Trusted(rec *model.RawRecord) bool {
	if len(r.Comms) == 0 || rec.Meta["ident"] == "" {
		return true
	}
	for _, t := range r.Tags {
		if rec.Tag == t {
			return true
		}
	}
	comm := rec.Meta["comm"]
	for _, c := range r.Comms {
		if comm == c {
			return true
		}
	}
	return false
}

// CheckKind validates a configured event kind against the schema.
func CheckKind(k string) error {
	if !model.KnownKind(k) {
		return fmt.Errorf("kind %q is not a declared event kind (see model.Kinds; use custom.<name> for your own)", k)
	}
	return nil
}

var fieldRE = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,47}$`)

// Reserved names are mapped onto Event itself, not into Fields.
const (
	SrcIP = "src_ip"
	User  = "user"
	Time  = "time"
)

// CheckField validates a field name. Names in reserved (src_ip, user, time)
// are allowed only where the caller says.
func CheckField(name string, allowReserved bool) error {
	if !fieldRE.MatchString(name) {
		return fmt.Errorf("field name %q: use lower-case letters, digits, '_' and '.'", name)
	}
	switch name {
	case SrcIP, User, Time:
		if !allowReserved {
			return fmt.Errorf("field %q is set from its own key, not as a field", name)
		}
	case "kind", "source":
		return fmt.Errorf("field name %q is reserved", name)
	}
	return nil
}

// CheckTimeLayout validates a time layout by parsing its own rendering.
func CheckTimeLayout(layout string) error {
	switch strings.ToLower(layout) {
	case "", "rfc3339", "unix", "unix_ms", "unix_us", "unix_ns", "common":
		return nil
	}
	if !strings.ContainsAny(layout, "0123456789") {
		return fmt.Errorf("time layout %q: give a Go layout (2006-01-02T15:04:05Z07:00) or rfc3339, unix, unix_ms, unix_us, unix_ns, common", layout)
	}
	ref := time.Date(2006, 1, 2, 15, 4, 5, 0, time.UTC).Format(layout)
	if _, err := time.Parse(layout, ref); err != nil {
		return fmt.Errorf("time layout %q: %w", layout, err)
	}
	return nil
}

// ParseTime parses s with a layout CheckTimeLayout accepted.
func ParseTime(layout, s string) (time.Time, error) {
	switch strings.ToLower(layout) {
	case "", "rfc3339":
		return time.Parse(time.RFC3339Nano, s)
	case "common":
		return time.Parse("02/Jan/2006:15:04:05 -0700", s)
	case "unix", "unix_ms", "unix_us", "unix_ns":
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return time.Time{}, err
		}
		scale := map[string]float64{"unix": 1e9, "unix_ms": 1e6, "unix_us": 1e3, "unix_ns": 1}[strings.ToLower(layout)]
		ns := f * scale
		if ns < 0 || ns > 1<<62 {
			return time.Time{}, fmt.Errorf("time %q out of range", s)
		}
		return time.Unix(0, int64(ns)).UTC(), nil
	}
	return time.Parse(layout, s)
}

// Values are what a mapping extracted from one record.
type Values struct {
	SrcIP, User, Time string
	Fields            map[string]string
}

// Problem says why a record was dropped; it names the counter reason.
type Problem string

const (
	BadSrcIP Problem = "bad_src_ip"
	NoSrcIP  Problem = "no_src_ip"
)

// Event builds the event for one record. Static fields win over extracted
// ones. A record whose src_ip does not parse is dropped, never attributed to
// another address. needIP drops records without one.
func Event(rec *model.RawRecord, kind, timeLayout string, v Values, static map[string]string, needIP bool, clk clock.Clock) (model.Event, Problem) {
	ev := model.Event{Source: rec.Source, Kind: kind, Raw: rec.Line, User: v.User, Fields: make(map[string]string, len(v.Fields)+len(static)+3)}
	if v.SrcIP != "" {
		a, err := netip.ParseAddr(strings.Trim(v.SrcIP, "[]"))
		if err != nil {
			return ev, BadSrcIP
		}
		ev.SrcIP = a.Unmap()
	} else if needIP {
		return ev, NoSrcIP
	}
	for k, x := range v.Fields {
		ev.Fields[k] = x
	}
	for k, x := range static {
		ev.Fields[k] = x
	}
	if kind == model.KindHTTPRequest {
		httpx.Fill(ev.Fields)
	}
	if v.Time != "" {
		if t, err := ParseTime(timeLayout, v.Time); err == nil {
			ev.Time = t
		}
	}
	if ev.Time.IsZero() {
		ev.Time = rec.Time
	}
	if ev.Time.IsZero() {
		ev.Time = clk.Now()
	}
	ev.ID = model.NewID(ev.Time)
	return ev, ""
}
