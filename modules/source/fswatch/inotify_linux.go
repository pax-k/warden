//go:build linux

package fswatch

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/pax-k/warden/pkg/model"
)

// Run watches until ctx ends. A file is reported when it is closed after
// writing, or moved in (IN_CLOSE_WRITE, IN_MOVED_TO); directories created
// below a recursive path are watched too.
func (s *Source) Run(ctx context.Context, emit func(model.RawRecord) bool) error {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return fmt.Errorf("source.fswatch: inotify: %w", err)
	}
	defer unix.Close(fd)
	w := &watcher{fd: fd, s: s, dirs: map[int32]string{}}
	for _, p := range s.cfg.Paths {
		if err := w.addTree(p, nil); err != nil {
			return err
		}
	}
	buf := make([]byte, 64<<10)
	for {
		if ctx.Err() != nil {
			return nil
		}
		// Poll with a timeout, so ctx is honoured without closing fd under a read.
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, 500)
		if err != nil && !errors.Is(err, unix.EINTR) {
			return fmt.Errorf("source.fswatch: poll: %w", err)
		}
		if n <= 0 {
			continue
		}
		got, err := unix.Read(fd, buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return fmt.Errorf("source.fswatch: read: %w", err)
		}
		w.handle(buf[:got], emit)
	}
}

type watcher struct {
	fd   int
	s    *Source
	dirs map[int32]string // watch descriptor → directory
}

const dirMask = unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_CREATE | unix.IN_ONLYDIR | unix.IN_EXCL_UNLINK

// add watches one directory; past max_watches it counts and skips.
func (w *watcher) add(dir string) error {
	if len(w.dirs) >= w.s.cfg.MaxWatches {
		w.s.deps.Add("warden_fswatch_unwatched_total", 1)
		return nil
	}
	wd, err := unix.InotifyAddWatch(w.fd, dir, dirMask)
	if err != nil {
		if errors.Is(err, unix.ENOSPC) {
			w.s.deps.Add("warden_fswatch_unwatched_total", 1) // the kernel's max_user_watches
			return nil
		}
		return err
	}
	w.dirs[int32(wd)] = dir
	return nil
}

// addTree watches dir and, when recursive, the directories below it. A
// root that cannot be watched is an error; a subdirectory is counted. With
// emit set (a directory created while watching), the files already in it
// are reported: they may have been written before its watch was added.
func (w *watcher) addTree(root string, emit func(model.RawRecord) bool) error {
	if err := w.add(root); err != nil {
		return fmt.Errorf("source.fswatch: watch %s: %w", root, err)
	}
	if !*w.s.cfg.Recursive {
		return nil
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return nil
		}
		switch {
		case d.IsDir():
			if err := w.add(p); err != nil {
				w.s.deps.Add("warden_fswatch_unwatched_total", 1)
			}
		case emit != nil && d.Type().IsRegular():
			w.report(p, "written", emit)
		}
		return nil
	})
}

func (w *watcher) handle(b []byte, emit func(model.RawRecord) bool) {
	for len(b) >= unix.SizeofInotifyEvent {
		ev := (*unix.InotifyEvent)(unsafe.Pointer(&b[0]))
		size := unix.SizeofInotifyEvent + int(ev.Len)
		if size > len(b) {
			return
		}
		name := string(b[unix.SizeofInotifyEvent:size])
		for len(name) > 0 && name[len(name)-1] == 0 {
			name = name[:len(name)-1]
		}
		b = b[size:]
		if ev.Mask&unix.IN_Q_OVERFLOW != 0 {
			w.s.deps.Add("warden_fswatch_overflow_total", 1)
			continue
		}
		dir, ok := w.dirs[ev.Wd]
		if !ok || name == "" {
			continue
		}
		if ev.Mask&unix.IN_IGNORED != 0 {
			delete(w.dirs, ev.Wd)
			continue
		}
		p := filepath.Join(dir, name)
		if ev.Mask&unix.IN_ISDIR != 0 {
			if ev.Mask&(unix.IN_CREATE|unix.IN_MOVED_TO) != 0 && *w.s.cfg.Recursive {
				_ = w.addTree(p, emit)
			}
			continue
		}
		if ev.Mask&(unix.IN_CLOSE_WRITE|unix.IN_MOVED_TO) == 0 {
			continue // IN_CREATE of a file: wait for its close
		}
		op := "written"
		if ev.Mask&unix.IN_MOVED_TO != 0 {
			op = "moved"
		}
		w.report(p, op, emit)
	}
}

func (w *watcher) report(p, op string, emit func(model.RawRecord) bool) {
	if !emit(model.RawRecord{Tag: Tag, Time: w.s.clock.Now(), Line: p, Meta: map[string]string{"op": op}}) {
		w.s.deps.Add("warden_fswatch_dropped_total", 1)
	}
}
