// Package journald follows the systemd journal by running
// `journalctl -f -o json` (no cgo / libsystemd needed).
package journald

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("source.journald", func() module.Module { return &Source{} })
	module.DeclareSends("source.journald", module.SendsNothing, "")
}

type config struct {
	Units       []string `yaml:"units"`       // -u filters
	Identifiers []string `yaml:"identifiers"` // SYSLOG_IDENTIFIER filters, e.g. [sshd, sshd-session]
	Journalctl  string   `yaml:"journalctl"`
	// Fields are extra journal fields (UNIT, COREDUMP_EXE, …) copied into
	// record meta under their own upper-case names, for parsers to read.
	Fields []string `yaml:"fields"`
	// Matches are journal matches (FIELD=value), ANDed within a group and
	// ORed between groups (journalctl's "+"), e.g. the faults source:
	// [[SYSLOG_IDENTIFIER=systemd-coredump], [_PID=1]]. Kernel adds the
	// group [_TRANSPORT=kernel]. Both are for a source of their own: they
	// don't mix with units and identifiers.
	Matches [][]string `yaml:"matches"`
	Kernel  bool       `yaml:"kernel"`
}

// maxFields bounds the fields list; fieldRE keeps names to journal field
// syntax, so they never collide with the lower-case meta keys.
const maxFields = 32

var fieldRE = regexp.MustCompile(`^[A-Z0-9_]{1,64}$`)

// matchRE is one journal match: a field name and a plain value.
var matchRE = regexp.MustCompile(`^_{0,2}[A-Z0-9_]{1,64}=[^\s+=]{1,256}$`)

// Fault-related journal fields every record carries in meta (when set), so
// parser.fault can read structured core dumps and unit names.
var faultFields = []string{"UNIT", "_TRANSPORT", "COREDUMP_UNIT", "COREDUMP_PID", "COREDUMP_COMM", "COREDUMP_UID", "COREDUMP_SIGNAL_NAME", "COREDUMP_EXE"}

// FaultTag is the tag of records from the journal's own trusted fault
// origins (the kernel, systemd-coredump, PID 1), for parser.fault.
const FaultTag = "fault"

type Source struct {
	cfg  config
	deps module.Deps
	key  string
}

func (s *Source) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg := config{Journalctl: "journalctl"}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	if len(cfg.Fields) > maxFields {
		return fmt.Errorf("source.journald: fields: at most %d", maxFields)
	}
	for _, f := range cfg.Fields {
		if !fieldRE.MatchString(f) {
			return fmt.Errorf("source.journald: fields: %q is not a journal field name (upper-case letters, digits, '_')", f)
		}
	}
	if (len(cfg.Matches) > 0 || cfg.Kernel) && (len(cfg.Units) > 0 || len(cfg.Identifiers) > 0) {
		return fmt.Errorf("source.journald: matches and kernel go in a source of their own, without units or identifiers")
	}
	if len(cfg.Matches) > maxFields {
		return fmt.Errorf("source.journald: matches: at most %d groups", maxFields)
	}
	for _, g := range cfg.Matches {
		if len(g) == 0 || len(g) > 8 {
			return fmt.Errorf("source.journald: matches: each group has 1 to 8 FIELD=value matches")
		}
		for _, m := range g {
			if !matchRE.MatchString(m) {
				return fmt.Errorf("source.journald: matches: %q is not FIELD=value", m)
			}
		}
	}
	s.cfg, s.deps, s.key = cfg, d, "source.journald:"+d.Name
	return nil
}

func (s *Source) args(cursor string) []string {
	a := []string{"-f", "-o", "json", "--no-pager", "-q"}
	if cursor != "" {
		a = append(a, "--after-cursor="+cursor)
	} else {
		a = append(a, "--since=now")
	}
	for _, u := range s.cfg.Units {
		a = append(a, "-u", u)
	}
	for _, id := range s.cfg.Identifiers {
		a = append(a, "-t", id)
	}
	groups := s.cfg.Matches
	if s.cfg.Kernel {
		groups = append(append([][]string{}, groups...), []string{"_TRANSPORT=kernel"})
	}
	for i, g := range groups {
		if i > 0 {
			a = append(a, "+")
		}
		a = append(a, g...)
	}
	return a
}

// entry fields are usually strings but may be byte arrays for binary data.
type field struct{ s string }

func (f *field) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		return json.Unmarshal(b, &f.s)
	}
	var bs []byte
	if err := json.Unmarshal(b, &bs); err == nil {
		f.s = string(bs)
		return nil
	}
	// A field logged more than once is an array of values; keep the first.
	var vs []json.RawMessage
	if err := json.Unmarshal(b, &vs); err == nil && len(vs) > 0 {
		return f.UnmarshalJSON(vs[0])
	}
	return nil
}

type entry struct {
	Message  field `json:"MESSAGE"`
	Realtime field `json:"__REALTIME_TIMESTAMP"`
	Cursor   field `json:"__CURSOR"`
	Ident    field `json:"SYSLOG_IDENTIFIER"`
	Unit     field `json:"_SYSTEMD_UNIT"`
	PID      field `json:"_PID"`
	// Trusted fields: journald sets these itself, the logging process
	// cannot. SYSLOG_IDENTIFIER is whatever the client says
	// (`logger -t sshd ...`), so parsers that must know who wrote a line
	// check these instead.
	Comm field `json:"_COMM"`
	UID  field `json:"_UID"`
	Exe  field `json:"_EXE"`
	// Fault fields (faultFields), read in the same pass.
	Transport field `json:"_TRANSPORT"`
	UnitField field `json:"UNIT"`
	CDUnit    field `json:"COREDUMP_UNIT"`
	CDPID     field `json:"COREDUMP_PID"`
	CDComm    field `json:"COREDUMP_COMM"`
	CDUID     field `json:"COREDUMP_UID"`
	CDSignal  field `json:"COREDUMP_SIGNAL_NAME"`
	CDExe     field `json:"COREDUMP_EXE"`
}

// record builds the raw record for one entry, copying the configured fields.
func (s *Source) record(line []byte, e *entry, t time.Time) model.RawRecord {
	meta := map[string]string{"ident": e.Ident.s, "unit": e.Unit.s, "pid": e.PID.s,
		"comm": e.Comm.s, "uid": e.UID.s, "exe": e.Exe.s}
	for i, v := range []string{e.UnitField.s, e.Transport.s, e.CDUnit.s, e.CDPID.s, e.CDComm.s, e.CDUID.s, e.CDSignal.s, e.CDExe.s} {
		if v != "" {
			meta[faultFields[i]] = v
		}
	}
	if len(s.cfg.Fields) > 0 {
		var all map[string]field
		if json.Unmarshal(line, &all) == nil {
			for _, f := range s.cfg.Fields {
				if v, ok := all[f]; ok {
					meta[f] = v.s
				}
			}
		}
	}
	r := model.RawRecord{Time: t, Line: e.Message.s, Meta: meta}
	if trustedFault(meta) {
		r.Tag = FaultTag
	}
	return r
}

// trustedFault reports whether a record comes from one of the journal's
// fault origins, judged by fields journald itself sets (a client can't):
// the kernel transport, systemd-coredump running as root, or PID 1.
func trustedFault(meta map[string]string) bool {
	switch {
	case meta["_TRANSPORT"] == "kernel":
		return true
	case meta["comm"] == "systemd-coredump" && meta["uid"] == "0":
		return true
	case meta["pid"] == "1" && meta["uid"] == "0":
		return true
	}
	return false
}

// maxEntry bounds one journal entry (a JSON line). Larger entries are
// skipped and counted; reading continues with the next one.
const maxEntry = 1 << 20

func (s *Source) Run(ctx context.Context, emit func(model.RawRecord) bool) error {
	backoff := time.Second
	for ctx.Err() == nil {
		cursor := ""
		if s.deps.State != nil {
			cursor, _, _ = s.deps.State.GetState(ctx, s.key)
		}
		start := time.Now()
		err := s.follow(ctx, cursor, emit)
		if ctx.Err() != nil {
			return nil
		}
		s.deps.Log.Warn("journalctl exited; restarting", "err", err, "backoff", backoff)
		s.deps.Add(`warden_source_restarts_total{source="`+s.deps.Name+`"}`, 1)
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
	return nil
}

func (s *Source) follow(ctx context.Context, cursor string, emit func(model.RawRecord) bool) error {
	cmd := exec.CommandContext(ctx, s.cfg.Journalctl, s.args(cursor)...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	last, lastSave := "", time.Now()
	readErr := readEntries(out, func(line []byte) {
		var e entry
		if err := json.Unmarshal(line, &e); err != nil {
			s.deps.Add(`warden_source_lines_skipped_total{source="`+s.deps.Name+`",reason="bad_json"}`, 1)
			return
		}
		var t time.Time
		if us, err := strconv.ParseInt(e.Realtime.s, 10, 64); err == nil {
			t = time.UnixMicro(us).UTC()
		}
		emit(s.record(line, &e, t))
		last = e.Cursor.s
		if s.deps.State != nil && last != "" && time.Since(lastSave) > 2*time.Second {
			_ = s.deps.State.SetState(ctx, s.key, last)
			lastSave = time.Now()
		}
	}, func() {
		s.deps.Add(`warden_source_lines_skipped_total{source="`+s.deps.Name+`",reason="too_long"}`, 1)
	})
	if s.deps.State != nil && last != "" {
		_ = s.deps.State.SetState(context.WithoutCancel(ctx), s.key, last)
	}
	// Stop journalctl before waiting: if reading stopped early, it may be
	// blocked writing to a pipe nobody reads, and Wait would never return.
	_ = cmd.Process.Kill()
	waitErr := cmd.Wait()
	if readErr != nil {
		return readErr
	}
	return waitErr
}

// readEntries calls line for each newline-terminated entry in r, and
// tooLong for each entry over maxEntry, which is skipped without being held
// in memory. It returns at EOF (nil) or on a read error.
func readEntries(r io.Reader, line func([]byte), tooLong func()) error {
	br := bufio.NewReaderSize(r, 64<<10)
	var buf []byte
	skipping := false
	for {
		chunk, err := br.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			if !skipping && len(buf)+len(chunk) > maxEntry {
				skipping, buf = true, buf[:0]
				tooLong()
			}
			if !skipping {
				buf = append(buf, chunk...)
			}
			continue
		case err != nil:
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if skipping {
			skipping = false
			continue
		}
		if len(buf) > 0 {
			buf = append(buf, chunk...)
			chunk = buf
		}
		if len(chunk) > maxEntry {
			tooLong()
		} else {
			line(chunk)
		}
		buf = buf[:0]
	}
}
