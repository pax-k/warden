package scan

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// yrRule is one rule of a yr pack's source as yrRules reads it: enough for
// the catalogue (name and meta) and for the pack generator (its span). yargo
// cannot parse most third-party rules, and the daemon never runs yr, so a
// yr section's metadata comes from this small lexer; `yr compile` in the
// job (and `warden rules check --yr`) is the real check of the source.
type yrRule struct {
	Name    string
	Private bool // never reported by yr
	Meta    map[string]string
	// Start and End are the rule's bytes in the source, from its first
	// modifier or "rule" to its closing brace.
	Start, End int
}

type yrLexer struct {
	src  string
	pos  int
	prev string // the last token, to tell a regex from a division
}

func (l *yrLexer) errf(format string, a ...any) error {
	line := strings.Count(l.src[:min(l.pos, len(l.src))], "\n") + 1
	return fmt.Errorf("line %d: %s", line, fmt.Sprintf(format, a...))
}

func (l *yrLexer) eof() bool { return l.pos >= len(l.src) }

func (l *yrLexer) peek() byte {
	if l.eof() {
		return 0
	}
	return l.src[l.pos]
}

// space skips white space and comments.
func (l *yrLexer) space() error {
	for !l.eof() {
		switch c := l.src[l.pos]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			l.pos++
		case strings.HasPrefix(l.src[l.pos:], "//"):
			if i := strings.IndexByte(l.src[l.pos:], '\n'); i >= 0 {
				l.pos += i + 1
			} else {
				l.pos = len(l.src)
			}
		case strings.HasPrefix(l.src[l.pos:], "/*"):
			i := strings.Index(l.src[l.pos+2:], "*/")
			if i < 0 {
				return l.errf("comment not closed")
			}
			l.pos += i + 4
		default:
			return nil
		}
	}
	return nil
}

func isIdent(c byte, first bool) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || !first && c >= '0' && c <= '9'
}

func (l *yrLexer) ident() string {
	start := l.pos
	for !l.eof() && isIdent(l.src[l.pos], l.pos == start) {
		l.pos++
	}
	return l.src[start:l.pos]
}

// str reads a "text string" and returns its value with the usual escapes.
func (l *yrLexer) str() (string, error) {
	l.pos++ // "
	var b strings.Builder
	for !l.eof() {
		c := l.src[l.pos]
		switch {
		case c == '"':
			l.pos++
			return b.String(), nil
		case c == '\n':
			return "", l.errf("text string not closed on its line")
		case c == '\\' && l.pos+1 < len(l.src):
			l.pos += 2
			switch e := l.src[l.pos-1]; e {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case 'x':
				if l.pos+2 <= len(l.src) {
					if v, err := strconv.ParseUint(l.src[l.pos:l.pos+2], 16, 8); err == nil {
						b.WriteByte(byte(v))
						l.pos += 2
						continue
					}
				}
				b.WriteString(`\x`)
			default:
				b.WriteByte(e)
			}
		default:
			b.WriteByte(c)
			l.pos++
		}
	}
	return "", l.errf("text string not closed")
}

// regex skips a /regular expression/ and its flags, as YARA lexes it.
func (l *yrLexer) regex() error {
	l.pos++ // /
	for !l.eof() {
		switch l.src[l.pos] {
		case '\\':
			l.pos += 2
		case '\n':
			return l.errf("regular expression not closed on its line")
		case '/':
			l.pos++
			for !l.eof() && isIdent(l.src[l.pos], false) {
				l.pos++
			}
			return nil
		default:
			l.pos++
		}
	}
	return l.errf("regular expression not closed")
}

// hex skips a { hex string }, comments included.
func (l *yrLexer) hex() error {
	l.pos++ // {
	for {
		if err := l.space(); err != nil {
			return err
		}
		switch {
		case l.eof():
			return l.errf("hex string not closed")
		case l.src[l.pos] == '}':
			l.pos++
			return nil
		case l.src[l.pos] == '{' || l.src[l.pos] == '"':
			return l.errf("unexpected %q in a hex string", l.src[l.pos])
		default:
			l.pos++
		}
	}
}

// section reports whether an identifier followed by ':' starts here, and
// which, without moving.
func (l *yrLexer) section() string {
	save := l.pos
	defer func() { l.pos = save }()
	name := l.ident()
	if name == "" || l.space() != nil || l.peek() != ':' {
		return ""
	}
	return name
}

// yrRules lexes YARA-X source into its rules. It refuses include (a pack
// is one self-contained source) and what it cannot lex; it does not check
// what yr would.
func yrRules(src string) ([]yrRule, error) {
	l := &yrLexer{src: src}
	var out []yrRule
	seen := map[string]bool{}
	for {
		if err := l.space(); err != nil {
			return nil, err
		}
		if l.eof() {
			return out, nil
		}
		start := l.pos
		r := yrRule{Meta: map[string]string{}}
		var word string
		for {
			word = l.ident()
			if word != "private" && word != "global" {
				break
			}
			r.Private = r.Private || word == "private"
			if err := l.space(); err != nil {
				return nil, err
			}
		}
		switch word {
		case "import":
			if err := l.space(); err != nil {
				return nil, err
			}
			if l.peek() != '"' {
				return nil, l.errf("import needs a module name in quotes")
			}
			if _, err := l.str(); err != nil {
				return nil, err
			}
			continue
		case "include":
			return nil, l.errf("include is not allowed: a pack's source stands alone")
		case "rule":
		case "":
			return nil, l.errf("unexpected %q", l.peek())
		default:
			return nil, l.errf("unexpected %q", word)
		}
		r.Start = start
		if err := l.rule(&r); err != nil {
			return nil, err
		}
		r.End = l.pos
		if seen[r.Name] {
			return nil, fmt.Errorf("rule %s is defined twice", r.Name)
		}
		seen[r.Name] = true
		out = append(out, r)
	}
}

func (l *yrLexer) rule(r *yrRule) error {
	if err := l.space(); err != nil {
		return err
	}
	if r.Name = l.ident(); r.Name == "" {
		return l.errf("a rule needs a name")
	}
	if err := l.space(); err != nil {
		return err
	}
	if l.peek() == ':' { // tags
		l.pos++
		for {
			if err := l.space(); err != nil {
				return err
			}
			if l.ident() == "" {
				break
			}
		}
	}
	if l.peek() != '{' {
		return l.errf("rule %s: expected {", r.Name)
	}
	l.pos++
	sect := ""
	for {
		if err := l.space(); err != nil {
			return err
		}
		if l.eof() {
			return l.errf("rule %s is not closed", r.Name)
		}
		if s := l.section(); s != "" && (sect != "condition" || s == "condition") {
			switch s {
			case "meta", "strings", "condition":
			default:
				return l.errf("rule %s: unknown section %s", r.Name, s)
			}
			sect = s
			l.ident()
			_ = l.space()
			l.pos++ // :
			l.prev = ":"
			continue
		}
		var err error
		switch sect {
		case "meta":
			err = l.meta(r)
		case "strings", "condition":
			var done bool
			done, err = l.token(sect)
			if done {
				return nil
			}
		default:
			if l.peek() == '}' {
				return l.errf("rule %s has no condition", r.Name)
			}
			err = l.errf("rule %s: expected meta:, strings: or condition:", r.Name)
		}
		if err != nil {
			return err
		}
	}
}

// meta reads one key = value. Values are text, numbers or booleans; the
// first value of a key wins.
func (l *yrLexer) meta(r *yrRule) error {
	key := l.ident()
	if key == "" {
		return l.errf("rule %s: expected a meta key", r.Name)
	}
	if err := l.space(); err != nil {
		return err
	}
	if l.peek() != '=' {
		return l.errf("rule %s: meta %s needs =", r.Name, key)
	}
	l.pos++
	if err := l.space(); err != nil {
		return err
	}
	var val string
	if l.peek() == '"' {
		v, err := l.str()
		if err != nil {
			return err
		}
		val = v
	} else {
		start := l.pos
		for !l.eof() && (isIdent(l.src[l.pos], false) || strings.IndexByte("-+.", l.src[l.pos]) >= 0) {
			l.pos++
		}
		if val = l.src[start:l.pos]; val == "" {
			return l.errf("rule %s: meta %s has no value", r.Name, key)
		}
	}
	if _, dup := r.Meta[key]; !dup {
		r.Meta[key] = val
	}
	return nil
}

// token skips one token of a strings or condition section. It reports
// done at the brace that closes the rule.
func (l *yrLexer) token(sect string) (done bool, err error) {
	c := l.peek()
	tok := string(c)
	switch {
	case c == '"':
		_, err = l.str()
	case c == '/' && (l.prev == "=" || l.prev == "matches"):
		err = l.regex()
	case c == '{' && sect == "strings" && l.prev == "=":
		err = l.hex()
	case c == '{':
		return false, l.errf("unexpected {")
	case c == '}':
		l.pos++
		return true, nil
	case isIdent(c, true):
		tok = l.ident()
	case c == '$' || c == '#' || c == '@' || c == '!':
		l.pos++
		for !l.eof() && (isIdent(l.src[l.pos], false) || l.src[l.pos] == '*') {
			l.pos++
		}
	default:
		l.pos++
	}
	l.prev = tok
	return false, err
}

// errNoRules is a yr source without a public rule.
var errNoRules = errors.New("no rule that yr would report (all private, or none)")

var importRE = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+"[A-Za-z0-9_.]+"[ \t\r]*$`)

// SelectYR copies the rules keep accepts out of a YARA-X source, after the
// source's imports and with every private and global rule (kept rules may
// use them). It is for vendoring third-party rule files (warden packs gen
// yara); kept lists the public rules it copied.
func SelectYR(src string, keep func(name string, meta map[string]string) bool) (out string, kept []string, err error) {
	rs, err := yrRules(src)
	if err != nil {
		return "", nil, err
	}
	var b strings.Builder
	for _, imp := range importRE.FindAllString(src, -1) {
		b.WriteString(strings.TrimSpace(imp) + "\n")
	}
	for _, r := range rs {
		text := src[r.Start:r.End]
		if !r.Private && !strings.HasPrefix(text, "global") {
			if !keep(r.Name, r.Meta) {
				continue
			}
			kept = append(kept, r.Name)
		}
		b.WriteString("\n" + text + "\n")
	}
	return b.String(), kept, nil
}
