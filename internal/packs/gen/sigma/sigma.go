// Package sigma converts Sigma rules (detection and correlation, spec 2.x)
// into a warden rule pack. It is an offline converter, not a runtime engine:
// what it cannot translate faithfully it reports and leaves out, never
// guesses.
//
// Supported log sources: category webserver, and product linux with service
// sshd, auth or syslog. A detection becomes one threshold rule whose `when`
// is the Sigma condition in expr-lang; correlation rules map to the I1
// types (event_count, value_count, temporal, temporal_ordered).
package sigma

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Mapping maps Sigma field names to warden event fields, per log source
// ("webserver", "linux"). Lookups are case-insensitive.
type Mapping map[string]map[string]string

// DefaultMapping covers the common webserver (W3C / Apache-style) names and
// the few Linux ones.
var DefaultMapping = Mapping{
	"webserver": {
		"c-uri": "uri", "cs-uri": "uri", "cs-uri-query": "uri", "cs-uri-stem": "path", "c-uri-stem": "path",
		"cs-method": "method", "sc-status": "status", "cs-user-agent": "ua", "c-useragent": "ua",
		"cs-referer": "referer", "cs-referrer": "referer", "c-ip": "src_ip", "clientip": "src_ip", "src_ip": "src_ip",
		"cs-username": "user", "user": "user",
	},
	"linux": {
		"user": "user", "username": "user", "src_ip": "src_ip", "sourceip": "src_ip", "source_ip": "src_ip",
	},
}

// LoadMapping reads a mapping file (YAML: {webserver: {sigma: warden}, linux: {...}})
// and merges it over the defaults.
func LoadMapping(file string) (Mapping, error) {
	m := Mapping{}
	for k, v := range DefaultMapping {
		m[k] = map[string]string{}
		for a, b := range v {
			m[k][a] = b
		}
	}
	if file == "" {
		return m, nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var extra Mapping
	if err := yaml.Unmarshal(b, &extra); err != nil {
		return nil, fmt.Errorf("mapping %s: %w", file, err)
	}
	for k, v := range extra {
		if m[k] == nil {
			m[k] = map[string]string{}
		}
		for a, f := range v {
			m[k][strings.ToLower(a)] = f
		}
	}
	return m, nil
}

// Options control a conversion.
type Options struct {
	PackID  string
	Mapping Mapping
	Propose bool          // detections propose block_ip on src_ip (default: alert only)
	Window  time.Duration // timespan of single-event detections (default 10m)
}

// Skipped is a rule that was not converted, and why.
type Skipped struct {
	File, Rule, Reason string
}

// Result is a converted pack and what was left out.
type Result struct {
	Pack      []byte
	Converted []string
	Skipped   []Skipped
}

type sigmaDoc struct {
	Title       string         `yaml:"title"`
	ID          string         `yaml:"id"`
	Name        string         `yaml:"name"`
	Description string         `yaml:"description"`
	Level       string         `yaml:"level"`
	Tags        []string       `yaml:"tags"`
	References  []string       `yaml:"references"`
	Status      string         `yaml:"status"`
	Logsource   map[string]any `yaml:"logsource"`
	Detection   map[string]any `yaml:"detection"`
	Correlation *struct {
		Type      string         `yaml:"type"`
		Rules     any            `yaml:"rules"`
		GroupBy   any            `yaml:"group-by"`
		Timespan  string         `yaml:"timespan"`
		Condition map[string]any `yaml:"condition"`
		Generate  *bool          `yaml:"generate"`
	} `yaml:"correlation"`
	file string
}

// unsupportedErr marks a construct that is reported, not converted.
type unsupportedErr string

func (e unsupportedErr) Error() string { return string(e) }

func unsupported(f string, a ...any) error { return unsupportedErr(fmt.Sprintf(f, a...)) }

var slugRE = regexp.MustCompile(`[^a-z0-9]+`)

func slug(s string) string {
	s = strings.Trim(slugRE.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(s) > 56 {
		s = strings.TrimRight(s[:56], "-")
	}
	return s
}

// rule is the warden rule being built, in pack YAML order.
type rule struct {
	ID          string            `yaml:"id"`
	Description string            `yaml:"description,omitempty"`
	Type        string            `yaml:"type,omitempty"`
	Match       map[string]string `yaml:"match,omitempty"`
	When        string            `yaml:"when,omitempty"`
	Rules       []string          `yaml:"rules,omitempty"`
	GroupBy     any               `yaml:"group_by,omitempty"`
	Distinct    string            `yaml:"distinct,omitempty"`
	Count       int               `yaml:"count,omitempty"`
	Timespan    string            `yaml:"timespan,omitempty"`
	Severity    string            `yaml:"severity,omitempty"`
	Propose     map[string]string `yaml:"propose,omitempty"`
	Labels      map[string]any    `yaml:"labels,omitempty"`
}

// Convert reads every .yml / .yaml under dir (or one file) and builds a pack.
func Convert(path string, o Options) (*Result, error) {
	if o.Mapping == nil {
		o.Mapping = DefaultMapping
	}
	if o.Window == 0 {
		o.Window = 10 * time.Minute
	}
	if o.PackID == "" {
		o.PackID = "sigma-import"
	}
	var files []string
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && (strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")) {
				files = append(files, p)
			}
			return err
		})
	} else {
		files = []string{path}
	}
	sort.Strings(files)
	res := &Result{}
	var docs []*sigmaDoc
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		for {
			d := &sigmaDoc{file: f}
			if err := dec.Decode(d); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				res.Skipped = append(res.Skipped, Skipped{f, "", "not valid YAML: " + err.Error()})
				break
			}
			if d.Detection == nil && d.Correlation == nil {
				continue // e.g. an action: global document
			}
			docs = append(docs, d)
		}
	}

	byRef := map[string]*sigmaDoc{}
	for _, d := range docs {
		for _, k := range []string{d.ID, d.Name} {
			if k != "" {
				byRef[k] = d
			}
		}
	}
	ids := map[*sigmaDoc]string{}
	idOf := func(d *sigmaDoc) string {
		if id, ok := ids[d]; ok {
			return id
		}
		base := "sigma-" + slug(firstNonEmpty(d.Name, d.Title, d.ID))
		id := base
		for n := 2; ; n++ {
			taken := false
			for _, v := range ids {
				if v == id {
					taken = true
				}
			}
			if !taken {
				break
			}
			id = fmt.Sprintf("%s-%d", base, n)
		}
		ids[d] = id
		return id
	}

	// Detections referenced by a correlation become match building blocks.
	referenced := map[*sigmaDoc]bool{}
	silent := map[*sigmaDoc]bool{}
	for _, d := range docs {
		if d.Correlation == nil {
			continue
		}
		for _, r := range list(d.Correlation.Rules) {
			if b := byRef[r]; b != nil {
				referenced[b] = true
				if d.Correlation.Generate != nil && !*d.Correlation.Generate {
					silent[b] = true
				}
			}
		}
	}

	var out []rule
	type built struct {
		match map[string]string
		when  string
	}
	conv := map[*sigmaDoc]built{}
	for _, d := range docs {
		if d.Detection == nil {
			continue
		}
		m, when, err := convertDetection(d, o.Mapping)
		if err != nil {
			res.Skipped = append(res.Skipped, Skipped{d.file, firstNonEmpty(d.Title, d.ID), err.Error()})
			continue
		}
		conv[d] = built{m, when}
		id := idOf(d)
		if referenced[d] {
			out = append(out, rule{ID: id, Description: d.Title, Type: "match", Match: m, When: when})
			if silent[d] {
				continue
			}
			id += "-alert"
		}
		r := rule{ID: id, Description: d.Title, Type: "event_count", Match: m, When: when, GroupBy: "src_ip", Count: 1,
			Timespan: o.Window.String(), Severity: severity(d.Level), Labels: labels(d.Tags)}
		if o.Propose {
			r.Propose = map[string]string{"kind": "block_ip"}
		}
		out = append(out, r)
		res.Converted = append(res.Converted, id)
	}

	for _, d := range docs {
		c := d.Correlation
		if c == nil {
			continue
		}
		name := firstNonEmpty(d.Title, d.Name, d.ID)
		r, err := func() (rule, error) {
			span, err := sigmaDuration(c.Timespan)
			if err != nil {
				return rule{}, err
			}
			refs := list(c.Rules)
			var steps []*sigmaDoc
			for _, ref := range refs {
				b := byRef[ref]
				if b == nil {
					return rule{}, unsupported("references rule %q, which is not in the input", ref)
				}
				if _, ok := conv[b]; !ok {
					return rule{}, unsupported("references rule %q, which could not be converted", ref)
				}
				steps = append(steps, b)
			}
			gb := list(c.GroupBy)
			var group []string
			for _, g := range gb {
				f, err := field(g, logsourceOf(steps[0]), o.Mapping)
				if err != nil {
					return rule{}, err
				}
				group = append(group, f)
			}
			if len(group) == 0 {
				group = []string{"src_ip"}
			}
			r := rule{ID: idOf(d), Description: name, Severity: severity(d.Level), Labels: labels(d.Tags), Timespan: span.String()}
			if len(group) == 1 {
				r.GroupBy = group[0]
			} else {
				r.GroupBy = group
			}
			if o.Propose && group[0] == "src_ip" {
				r.Propose = map[string]string{"kind": "block_ip"}
			}
			count, cfield, err := countCondition(c.Condition)
			switch c.Type {
			case "event_count", "value_count":
				if len(steps) != 1 {
					return rule{}, unsupported("%s over %d rules (warden counts one rule's events)", c.Type, len(steps))
				}
				if err != nil {
					return rule{}, err
				}
				b := conv[steps[0]]
				r.Type, r.Match, r.When, r.Count = c.Type, b.match, b.when, count
				if c.Type == "value_count" {
					if cfield == "" {
						return rule{}, unsupported("value_count without condition.field")
					}
					if r.Distinct, err = field(cfield, logsourceOf(steps[0]), o.Mapping); err != nil {
						return rule{}, err
					}
				}
			case "temporal", "temporal_ordered":
				r.Type = c.Type
				for _, s := range steps {
					r.Rules = append(r.Rules, idOf(s))
				}
				if c.Condition != nil && count > 1 {
					return rule{}, unsupported("%s with a count condition", c.Type)
				}
			default:
				return rule{}, unsupported("correlation type %q", c.Type)
			}
			return r, nil
		}()
		if err != nil {
			res.Skipped = append(res.Skipped, Skipped{d.file, name, err.Error()})
			continue
		}
		out = append(out, r)
		res.Converted = append(res.Converted, r.ID)
	}

	if len(res.Converted) == 0 {
		res.Pack = nil
		return res, nil
	}
	res.Pack, err = render(o.PackID, out, res)
	return res, err
}

func render(id string, rules []rule, res *Result) ([]byte, error) {
	pack := map[string]any{"id": id, "version": 1, "mode": "monitor",
		"description": fmt.Sprintf("%d rules converted from Sigma by warden rules import sigma", len(res.Converted))}
	var b bytes.Buffer
	b.WriteString("# Converted by `warden rules import sigma`. Review before promoting: it starts\n")
	b.WriteString("# in monitor mode. Add tests (samples with expectations) before relying on it.\n")
	if len(res.Skipped) > 0 {
		fmt.Fprintf(&b, "# %d Sigma rules were left out (see the command's report).\n", len(res.Skipped))
	}
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(map[string]any{"pack": pack, "threshold": rules}); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func list(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, x := range t {
			out = append(out, fmt.Sprint(x))
		}
		return out
	}
	return nil
}

func severity(level string) string {
	switch level {
	case "informational":
		return "info"
	case "low", "medium", "high", "critical":
		return level
	}
	return "medium"
}

var attackRE = regexp.MustCompile(`^attack\.(t\d{4}(\.\d{3})?)$`)

func labels(tags []string) map[string]any {
	var tech []string
	for _, t := range tags {
		if m := attackRE.FindStringSubmatch(strings.ToLower(t)); m != nil {
			tech = append(tech, strings.ToUpper(m[1]))
		}
	}
	if len(tech) == 0 {
		return nil
	}
	return map[string]any{"attack": tech}
}

func sigmaDuration(s string) (time.Duration, error) {
	if s == "" {
		return 0, unsupported("correlation without timespan")
	}
	n, err := strconv.Atoi(strings.TrimRight(s, "smhd"))
	if err != nil || n <= 0 {
		return 0, unsupported("timespan %q", s)
	}
	switch s[len(s)-1] {
	case 's':
		return time.Duration(n) * time.Second, nil
	case 'm':
		return time.Duration(n) * time.Minute, nil
	case 'h':
		return time.Duration(n) * time.Hour, nil
	case 'd':
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return 0, unsupported("timespan %q", s)
}

// countCondition reads condition {gte: N} or {gt: N}, with an optional field.
func countCondition(c map[string]any) (int, string, error) {
	if c == nil {
		return 1, "", nil
	}
	f, _ := c["field"].(string)
	for op, v := range c {
		n, ok := v.(int)
		if op == "field" {
			continue
		}
		if !ok {
			return 0, "", unsupported("condition %s: %v", op, v)
		}
		switch op {
		case "gte":
			return n, f, nil
		case "gt":
			return n + 1, f, nil
		default:
			return 0, "", unsupported("condition operator %s (warden fires at a minimum count)", op)
		}
	}
	return 1, f, nil
}

func logsourceOf(d *sigmaDoc) string {
	if d == nil {
		return ""
	}
	ls, _ := logsource(d)
	return ls
}

// logsource returns the mapping key and the match that narrows events.
func logsource(d *sigmaDoc) (string, map[string]string) {
	str := func(k string) string { s, _ := d.Logsource[k].(string); return strings.ToLower(s) }
	switch {
	case str("category") == "webserver":
		return "webserver", map[string]string{"kind": "http.req"}
	case str("product") == "linux" && (str("service") == "sshd" || str("service") == "auth"):
		return "linux", map[string]string{"service": "ssh"}
	case str("product") == "linux" && str("service") == "syslog" && str("category") == "":
		return "linux", map[string]string{}
	}
	return "", nil
}

func field(name, ls string, m Mapping) (string, error) {
	if f, ok := m[ls][strings.ToLower(name)]; ok {
		return f, nil
	}
	return "", unsupported("field %q has no mapping for %s (add it to a --mapping file)", name, ls)
}

// ref is how an expr condition reads a warden field.
func ref(f string) string {
	switch f {
	case "src_ip", "user", "kind", "source":
		return f
	}
	return fmt.Sprintf(`(fields[%q] ?? "")`, f)
}

func convertDetection(d *sigmaDoc, m Mapping) (map[string]string, string, error) {
	ls, match := logsource(d)
	if ls == "" {
		return nil, "", unsupported("log source %v is not supported (category webserver; product linux with service sshd, auth or syslog)", d.Logsource)
	}
	cond, ok := d.Detection["condition"]
	if !ok {
		return nil, "", unsupported("detection without condition")
	}
	cs, ok := cond.(string)
	if !ok {
		return nil, "", unsupported("several conditions in one rule")
	}
	if strings.Contains(cs, "|") {
		return nil, "", unsupported("aggregation in the condition (use a correlation rule)")
	}
	sel := map[string]string{}
	for name, body := range d.Detection {
		switch name {
		case "condition":
			continue
		case "timeframe":
			return nil, "", unsupported("timeframe (use a correlation rule)")
		}
		e, err := selection(body, ls, m)
		if err != nil {
			return nil, "", fmt.Errorf("selection %s: %w", name, err)
		}
		sel[name] = e
	}
	expr, err := parseCondition(cs, sel)
	if err != nil {
		return nil, "", err
	}
	return match, expr, nil
}

// selection: a map (AND of fields) or a list of maps (OR). A list of plain
// strings is a keyword search over the raw line, which warden rules cannot
// see.
func selection(body any, ls string, m Mapping) (string, error) {
	switch t := body.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			e, err := fieldExpr(k, t[k], ls, m)
			if err != nil {
				return "", err
			}
			parts = append(parts, e)
		}
		return "(" + strings.Join(parts, " && ") + ")", nil
	case []any:
		if len(t) > 0 {
			if _, ok := t[0].(map[string]any); !ok {
				return keywords(t, ls)
			}
		}
		var parts []string
		for _, x := range t {
			if _, ok := x.(map[string]any); !ok {
				return "", unsupported("a selection mixing keywords and field maps")
			}
			e, err := selection(x, ls, m)
			if err != nil {
				return "", err
			}
			parts = append(parts, e)
		}
		return "(" + strings.Join(parts, " || ") + ")", nil
	}
	return "", unsupported("selection of type %T", body)
}

// keywords: a Sigma keyword search over the log line. Every access-log line
// becomes an event with its raw text, so webserver keywords translate
// faithfully to case-insensitive matches on raw. warden keeps only the sshd
// and syslog lines its parsers understand, so a Linux keyword rule would
// silently never fire: reported instead.
func keywords(vals []any, ls string) (string, error) {
	if ls != "webserver" {
		return "", unsupported("keyword search over %s lines (warden keeps only the lines its parsers understand, so it would never fire)", ls)
	}
	var parts []string
	for _, v := range vals {
		s, ok := v.(string)
		if !ok {
			return "", unsupported("keyword of type %T", v)
		}
		if strings.ContainsAny(strings.NewReplacer(`\*`, "", `\?`, "").Replace(s), "*?") {
			parts = append(parts, "raw matches "+strconv.Quote("(?i)"+globRE(s)))
		} else {
			parts = append(parts, "lower(raw) contains "+strconv.Quote(strings.ToLower(unescape(s))))
		}
	}
	return "(" + strings.Join(parts, " || ") + ")", nil
}

func fieldExpr(key string, val any, ls string, m Mapping) (string, error) {
	parts := strings.Split(key, "|")
	f, err := field(parts[0], ls, m)
	if err != nil {
		return "", err
	}
	mods, all := []string{}, false
	for _, md := range parts[1:] {
		switch md {
		case "all":
			all = true
		case "contains", "startswith", "endswith", "re":
			mods = append(mods, md)
		default:
			return "", unsupported("modifier |%s", md)
		}
	}
	if len(mods) > 1 {
		return "", unsupported("modifiers |%s together", strings.Join(mods, "|"))
	}
	mod := ""
	if len(mods) == 1 {
		mod = mods[0]
	}
	var vals []any
	switch t := val.(type) {
	case []any:
		vals = t
	default:
		vals = []any{t}
	}
	var out []string
	for _, v := range vals {
		e, err := valueExpr(ref(f), mod, v)
		if err != nil {
			return "", err
		}
		out = append(out, e)
	}
	join := " || "
	if all {
		join = " && "
	}
	return "(" + strings.Join(out, join) + ")", nil
}

func valueExpr(r, mod string, v any) (string, error) {
	if v == nil {
		return r + ` == ""`, nil
	}
	s := fmt.Sprint(v)
	lower := "lower(" + r + ")"
	q := func(x string) string { return strconv.Quote(strings.ToLower(x)) }
	switch mod {
	case "contains":
		return lower + " contains " + q(unescape(s)), nil
	case "startswith":
		return lower + " startsWith " + q(unescape(s)), nil
	case "endswith":
		return lower + " endsWith " + q(unescape(s)), nil
	case "re":
		if _, err := regexp.Compile(s); err != nil {
			return "", unsupported("regular expression %q is not RE2", s)
		}
		return r + " matches " + strconv.Quote(s), nil
	}
	if strings.ContainsAny(s, "*?") {
		return r + " matches " + strconv.Quote("(?i)^"+globRE(s)+"$"), nil
	}
	return lower + " == " + q(unescape(s)), nil
}

// globRE turns a Sigma wildcard value into a regular expression (\* and \?
// are literal).
func globRE(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && strings.ContainsRune(`*?\`, rune(s[i+1])):
			b.WriteString(regexp.QuoteMeta(string(s[i+1])))
			i++
		case c == '*':
			b.WriteString(".*")
		case c == '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return b.String()
}

func unescape(s string) string {
	return strings.NewReplacer(`\*`, `*`, `\?`, `?`, `\\`, `\`).Replace(s)
}

// parseCondition translates a Sigma condition: names, "and", "or", "not",
// parentheses, "1 of x*", "all of x*", "1 of them", "all of them".
func parseCondition(c string, sel map[string]string) (string, error) {
	toks := tokenize(c)
	p := &condParser{toks: toks, sel: sel}
	e, err := p.or()
	if err != nil {
		return "", err
	}
	if p.i != len(toks) {
		return "", unsupported("condition %q: unexpected %q", c, toks[p.i])
	}
	return e, nil
}

func tokenize(c string) []string {
	c = strings.NewReplacer("(", " ( ", ")", " ) ").Replace(c)
	return strings.Fields(c)
}

type condParser struct {
	toks []string
	i    int
	sel  map[string]string
}

func (p *condParser) peek() string {
	if p.i < len(p.toks) {
		return strings.ToLower(p.toks[p.i])
	}
	return ""
}

func (p *condParser) or() (string, error) {
	l, err := p.and()
	if err != nil {
		return "", err
	}
	for p.peek() == "or" {
		p.i++
		r, err := p.and()
		if err != nil {
			return "", err
		}
		l = "(" + l + " || " + r + ")"
	}
	return l, nil
}

func (p *condParser) and() (string, error) {
	l, err := p.not()
	if err != nil {
		return "", err
	}
	for p.peek() == "and" {
		p.i++
		r, err := p.not()
		if err != nil {
			return "", err
		}
		l = "(" + l + " && " + r + ")"
	}
	return l, nil
}

func (p *condParser) not() (string, error) {
	if p.peek() == "not" {
		p.i++
		e, err := p.not()
		return "!" + e, err
	}
	return p.atom()
}

func (p *condParser) atom() (string, error) {
	t := p.peek()
	switch {
	case t == "(":
		p.i++
		e, err := p.or()
		if err != nil {
			return "", err
		}
		if p.peek() != ")" {
			return "", unsupported("unbalanced parentheses in the condition")
		}
		p.i++
		return e, nil
	case t == "1" || t == "all" || t == "any":
		if p.i+2 >= len(p.toks) || strings.ToLower(p.toks[p.i+1]) != "of" {
			return "", unsupported("condition near %q", t)
		}
		pattern := p.toks[p.i+2]
		p.i += 3
		var names []string
		for n := range p.sel {
			if ok, _ := filepath.Match(pattern, n); ok || pattern == "them" {
				names = append(names, n)
			}
		}
		if len(names) == 0 {
			return "", unsupported("no selection matches %q", pattern)
		}
		sort.Strings(names)
		var parts []string
		for _, n := range names {
			parts = append(parts, p.sel[n])
		}
		join := " || "
		if t == "all" {
			join = " && "
		}
		return "(" + strings.Join(parts, join) + ")", nil
	case t == "":
		return "", unsupported("condition ends early")
	}
	e, ok := p.sel[p.toks[p.i]]
	if !ok {
		return "", unsupported("condition names %q, which is not a selection", p.toks[p.i])
	}
	p.i++
	return e, nil
}
