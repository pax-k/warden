// Package journald follows the systemd journal by running
// `journalctl -f -o json` (no cgo / libsystemd needed).
package journald

import (
	"bufio"
	"context"
	"encoding/json"
	"os/exec"
	"strconv"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() { module.Register("source.journald", func() module.Module { return &Source{} }) }

type config struct {
	Units       []string `yaml:"units"`       // -u filters
	Identifiers []string `yaml:"identifiers"` // SYSLOG_IDENTIFIER filters, e.g. [sshd, sshd-session]
	Journalctl  string   `yaml:"journalctl"`
}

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
}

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
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	last, lastSave := "", time.Now()
	for sc.Scan() {
		var e entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			continue
		}
		var t time.Time
		if us, err := strconv.ParseInt(e.Realtime.s, 10, 64); err == nil {
			t = time.UnixMicro(us).UTC()
		}
		emit(model.RawRecord{
			Time: t,
			Line: e.Message.s,
			Meta: map[string]string{"ident": e.Ident.s, "unit": e.Unit.s, "pid": e.PID.s},
		})
		last = e.Cursor.s
		if s.deps.State != nil && last != "" && time.Since(lastSave) > 2*time.Second {
			_ = s.deps.State.SetState(ctx, s.key, last)
			lastSave = time.Now()
		}
	}
	if s.deps.State != nil && last != "" {
		_ = s.deps.State.SetState(context.WithoutCancel(ctx), s.key, last)
	}
	return cmd.Wait()
}
