//go:build unix

// Package file tails a log file. It handles rotation (rename + new file) and
// truncation (copytruncate), and persists its position across restarts.
//
// It polls instead of using inotify: one stat per interval is negligible, and
// polling behaves identically across filesystems and containers.
package file

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("source.file", func() module.Module { return &Source{} })
	module.DeclareSends("source.file", module.SendsNothing, "")
}

const maxLine = 64 * 1024

type config struct {
	Path    string        `yaml:"path"`
	StartAt string        `yaml:"start_at"` // "end" (default) or "beginning" when no saved position
	Poll    time.Duration `yaml:"poll"`
}

type Source struct {
	cfg  config
	deps module.Deps
	key  string
}

func (s *Source) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg := config{StartAt: "end", Poll: 250 * time.Millisecond}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	if cfg.Path == "" {
		return errors.New("source.file: path is required")
	}
	if cfg.StartAt != "end" && cfg.StartAt != "beginning" {
		return errors.New("source.file: start_at must be end or beginning")
	}
	s.cfg, s.deps = cfg, d
	s.key = "source.file:" + d.Name + ":" + cfg.Path
	return nil
}

func inode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}

type position struct {
	ino uint64
	off int64
}

func (s *Source) loadPos(ctx context.Context) (position, bool) {
	if s.deps.State == nil {
		return position{}, false
	}
	v, ok, err := s.deps.State.GetState(ctx, s.key)
	if err != nil || !ok {
		return position{}, false
	}
	a, b, found := strings.Cut(v, ":")
	if !found {
		return position{}, false
	}
	ino, err1 := strconv.ParseUint(a, 10, 64)
	off, err2 := strconv.ParseInt(b, 10, 64)
	if err1 != nil || err2 != nil {
		return position{}, false
	}
	return position{ino, off}, true
}

func (s *Source) savePos(ctx context.Context, p position) {
	if s.deps.State != nil {
		_ = s.deps.State.SetState(ctx, s.key, fmt.Sprintf("%d:%d", p.ino, p.off))
	}
}

func (s *Source) Run(ctx context.Context, emit func(model.RawRecord) bool) error {
	var (
		f     *os.File
		r     *bufio.Reader
		pos   position
		fi    os.FileInfo
		buf   strings.Builder
		first = true
	)
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	lastSave := time.Now()
	tick := time.NewTicker(s.cfg.Poll)
	defer tick.Stop()

	open := func(fromStart bool) error {
		nf, err := os.Open(s.cfg.Path)
		if err != nil {
			return err
		}
		nfi, err := nf.Stat()
		if err != nil {
			nf.Close()
			return err
		}
		off := int64(0)
		if first {
			first = false
			if saved, ok := s.loadPos(ctx); ok && saved.ino == inode(nfi) && saved.off <= nfi.Size() {
				off = saved.off
			} else if s.cfg.StartAt == "end" {
				off = nfi.Size()
			}
		} else if !fromStart {
			off = nfi.Size()
		}
		if _, err := nf.Seek(off, io.SeekStart); err != nil {
			nf.Close()
			return err
		}
		if f != nil {
			f.Close()
		}
		f, fi, r = nf, nfi, bufio.NewReaderSize(nf, 64*1024)
		pos = position{inode(nfi), off}
		buf.Reset()
		return nil
	}

	truncated := false // the current line went over maxLine
	readAvailable := func() {
		for {
			// ReadSlice, not ReadString: a huge region without a newline
			// costs at most maxLine plus the reader's buffer, not its size.
			chunk, err := r.ReadSlice('\n')
			pos.off += int64(len(chunk))
			if room := maxLine - buf.Len(); room > 0 {
				buf.Write(chunk[:min(len(chunk), room)])
			}
			if len(chunk) > 0 && buf.Len() >= maxLine && !truncated {
				truncated = true
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			if err != nil { // EOF: keep the partial line for later
				return
			}
			line := strings.TrimRight(buf.String(), "\r\n")
			buf.Reset()
			if truncated {
				truncated = false
				s.deps.Add(`warden_source_lines_skipped_total{source="`+s.deps.Name+`",reason="truncated"}`, 1)
			}
			if line != "" {
				emit(model.RawRecord{Line: line, Meta: map[string]string{"path": s.cfg.Path}})
			}
		}
	}

	for {
		if f == nil {
			if err := open(false); err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					s.deps.Log.Warn("open failed", "path", s.cfg.Path, "err", err)
				}
			}
		}
		if f != nil {
			readAvailable()
			if cur, err := os.Stat(s.cfg.Path); err == nil {
				switch {
				case !os.SameFile(fi, cur): // rotated: start the new file from the top
					s.deps.Log.Info("file rotated", "path", s.cfg.Path)
					// The writer may have added lines to the old file
					// between the read above and the stat; read them first.
					readAvailable()
					if err := open(true); err != nil {
						s.deps.Log.Warn("reopen failed", "err", err)
					}
				case cur.Size() < pos.off: // truncated
					s.deps.Log.Info("file truncated", "path", s.cfg.Path)
					if _, err := f.Seek(0, io.SeekStart); err == nil {
						r.Reset(f)
						pos.off = 0
						buf.Reset()
						fi = cur
					}
				}
			}
			if time.Since(lastSave) > 2*time.Second {
				s.savePos(ctx, pos)
				lastSave = time.Now()
			}
		}
		select {
		case <-ctx.Done():
			if f != nil {
				s.savePos(context.WithoutCancel(ctx), pos)
			}
			return nil
		case <-tick.C:
		}
	}
}
