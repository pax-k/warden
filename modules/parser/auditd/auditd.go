// Package auditd turns auditd's execve records into proc.exec events (E5):
// the SYSCALL, EXECVE and CWD records of one audit event, put together by
// their serial. The strongest sign that a web exploit worked is the web
// server's user running a program; the documented audit rule
// (deploy/audit/warden-exec.rules) records exactly that, with the key
// warden-exec.
//
// It reads /var/log/audit/audit.log (root:adm 0640 on Debian and Ubuntu),
// which only auditd writes. The arguments, the working directory and the
// program names are the exploited process's own: untrusted text, decoded,
// bounded and kept as text.
package auditd

import (
	"context"
	"encoding/hex"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("parser.auditd", func() module.Module { return &Parser{} })
	module.DeclareSends("parser.auditd", module.SendsNothing, "")
}

// Bounds on what one audit event may make the parser hold.
const (
	maxPending = 32   // audit events being put together
	maxArgs    = 64   // arguments kept per exec
	maxArg     = 256  // bytes per argument
	maxArgv    = 2048 // bytes for all of them
	maxRaw     = 2048 // bytes of the EXECVE record kept as the raw line
	maxPIDs    = 1024 // pid → program, for the parent of a later exec
	// stale is how much older than the newest record a group may get
	// before it is emitted without its closing PROCTITLE.
	stale = 2 * time.Second
)

// Parser implements module.Parser.
type Parser struct {
	tags  map[string]bool
	count func(string, uint64)

	mu      sync.Mutex
	pending map[string]*group
	order   []string          // serials, oldest first
	comms   map[string]string // pid → program, from earlier execs
}

type config struct {
	Tags []string `yaml:"tags"` // default [auditd]
}

// group is one audit event's records so far.
type group struct {
	serial  string
	t       time.Time
	sys     map[string]string // the SYSCALL record's fields (kernel part)
	names   map[string]string // its ENRICHED part (UID="www-data", …)
	args    map[string]string // the EXECVE record's fields
	execRaw string
	cwd     string
	exec    bool // an EXECVE record was seen
}

func (p *Parser) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg := config{Tags: []string{"auditd"}}
	if c != nil {
		if err := c.Decode(&cfg); err != nil {
			return err
		}
	}
	p.tags = map[string]bool{}
	for _, t := range cfg.Tags {
		p.tags[t] = true
	}
	p.count = d.Count
	p.pending, p.comms = map[string]*group{}, map[string]string{}
	return nil
}

// Emits implements module.KindEmitter.
func (p *Parser) Emits() []string { return []string{model.KindProcExec} }

func (p *Parser) Accepts(r *model.RawRecord) bool { return p.tags[r.Tag] }

// Parse takes one audit.log line. It returns the proc.exec events that the
// line completes: its own, when it is the event's PROCTITLE or EOE, or
// earlier ones left without one.
func (p *Parser) Parse(r *model.RawRecord) ([]model.Event, error) {
	typ, serial, t, kernel, names, ok := header(r.Line)
	if !ok {
		return nil, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending == nil {
		p.pending, p.comms = map[string]*group{}, map[string]string{}
	}
	var out []model.Event
	// Groups that never got their closing record: emit what they have.
	for len(p.order) > 0 {
		g := p.pending[p.order[0]]
		if g.serial == serial || (len(p.order) < maxPending && t.Sub(g.t) < stale) {
			break
		}
		out = p.flush(out, g)
	}
	g := p.pending[serial]
	if g == nil {
		switch typ {
		case "SYSCALL", "EXECVE", "CWD":
		default:
			return out, nil // not part of an exec we hold
		}
		g = &group{serial: serial, t: t}
		p.pending[serial] = g
		p.order = append(p.order, serial)
	}
	switch typ {
	case "SYSCALL":
		g.sys, g.names = fields(kernel), fields(names)
	case "EXECVE":
		g.args, g.exec = fields(kernel), true
		g.execRaw = clip(r.Line, maxRaw)
	case "CWD":
		g.cwd = untrusted(fields(kernel)["cwd"])
	case "PROCTITLE", "EOE":
		out = p.flush(out, g)
	}
	return out, nil
}

// flush removes g and adds its event, if it was an exec.
func (p *Parser) flush(out []model.Event, g *group) []model.Event {
	delete(p.pending, g.serial)
	for i, s := range p.order {
		if s == g.serial {
			p.order = append(p.order[:i], p.order[i+1:]...)
			break
		}
	}
	if !g.exec || g.sys == nil {
		if g.exec && p.count != nil {
			p.count(`warden_parser_auditd_incomplete_total`, 1)
		}
		return out
	}
	s := g.sys
	exe, comm := untrusted(s["exe"]), untrusted(s["comm"])
	f := map[string]string{
		model.FieldExe:      clip(exe, maxArg),
		model.FieldComm:     clip(comm, 64),
		model.FieldArgv:     argv(g.args),
		model.FieldUID:      s["uid"],
		model.FieldAUID:     s["auid"],
		model.FieldPID:      s["pid"],
		model.FieldPPID:     s["ppid"],
		model.FieldAuditKey: clip(untrusted(s["key"]), 64),
		"success":           s["success"],
	}
	if g.cwd != "" {
		f[model.FieldCwd] = clip(g.cwd, maxArg)
	}
	if pc, ok := p.comms[s["ppid"]]; ok {
		f[model.FieldParentComm] = pc
	}
	if len(p.comms) >= maxPIDs {
		p.comms = map[string]string{}
	}
	if s["pid"] != "" {
		p.comms[s["pid"]] = path.Base(f[model.FieldExe])
	}
	user := strings.Trim(g.names["UID"], `"`)
	if user == "" {
		user = s["uid"]
	}
	return append(out, model.Event{
		ID: model.NewID(g.t), Time: g.t, Kind: model.KindProcExec, User: clip(user, 64), Fields: f, Raw: g.execRaw,
	})
}

// header splits `type=X msg=audit(SECS.MS:SERIAL): fields…` and the
// ENRICHED part after 0x1d.
func header(line string) (typ, serial string, t time.Time, kernel, names string, ok bool) {
	rest, ok := strings.CutPrefix(line, "type=")
	if !ok {
		return
	}
	typ, rest, ok = strings.Cut(rest, " msg=audit(")
	if !ok {
		return
	}
	stamp, rest, ok := strings.Cut(rest, "):")
	if !ok {
		return
	}
	secs, serial, ok := strings.Cut(stamp, ":")
	if !ok || serial == "" {
		return "", "", time.Time{}, "", "", false
	}
	f, err := strconv.ParseFloat(secs, 64)
	if err != nil {
		return "", "", time.Time{}, "", "", false
	}
	t = time.UnixMilli(int64(f*1000 + 0.5)).UTC()
	kernel, names, _ = strings.Cut(rest, "\x1d")
	return typ, serial, t, kernel, names, true
}

// fields splits `k=v k2="v2"` on spaces. Audit hex-encodes any untrusted
// value with a space, quote or control character, so values never hold
// spaces themselves. At most 256 fields.
func fields(s string) map[string]string {
	out := map[string]string{}
	for _, tok := range strings.Fields(s) {
		if len(out) >= 256 {
			break
		}
		if k, v, ok := strings.Cut(tok, "="); ok && k != "" {
			out[k] = v
		}
	}
	return out
}

// untrusted decodes an audit value: "quoted" text, or hex for text with
// spaces, quotes or control characters; anything else ((null), (none)) as
// it is.
func untrusted(v string) string {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return v[1 : len(v)-1]
	}
	if len(v) > 0 && len(v)%2 == 0 && isHex(v) {
		if b, err := hex.DecodeString(v); err == nil {
			return string(b)
		}
	}
	return v
}

func isHex(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// argv rebuilds the arguments from an EXECVE record (aN, or aN_len with
// aN[i] parts for a long one), each shown as it would be typed: plain, or
// Go-quoted when it has spaces, quotes or control characters.
func argv(rec map[string]string) string {
	argc, _ := strconv.Atoi(rec["argc"])
	n := min(max(argc, 0), maxArgs)
	var b strings.Builder
	for i := range n {
		k := "a" + strconv.Itoa(i)
		v, ok := rec[k]
		if !ok {
			if _, long := rec[k+"_len"]; !long {
				break
			}
			var parts strings.Builder
			for j := 0; j < 128; j++ {
				part, ok := rec[k+"["+strconv.Itoa(j)+"]"]
				if !ok || parts.Len() > maxArg {
					break
				}
				parts.WriteString(untrusted(part))
			}
			v = parts.String()
		} else {
			v = untrusted(v)
		}
		a := shown(clip(v, maxArg))
		if b.Len()+len(a)+1 > maxArgv {
			b.WriteString(" …")
			break
		}
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(a)
	}
	if argc > n && !strings.HasSuffix(b.String(), " …") {
		b.WriteString(" …")
	}
	return b.String()
}

func shown(a string) string {
	if a == "" {
		return `""`
	}
	for _, c := range a {
		if c <= ' ' || c == '"' || c == '\'' || c == '\\' || c == 0x7f || c > 0x7e {
			return strconv.Quote(a)
		}
	}
	return a
}

// clip bounds s to n bytes without splitting a UTF-8 sequence.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}
