// Package fswatch is source.fswatch (I8b): it watches upload and tmp
// directories with inotify and emits a record for each file written into
// them. It reads names only: it never opens a file. The daemon queues the
// paths under scan.roots for warden-scan-queue.service, which scans them
// (ADR 0006: the daemon never scans).
//
//	sources:
//	  - module: source.fswatch
//	    config:
//	      paths: [/var/www/html/wp-content/uploads, /tmp, /dev/shm]
//
// Linux only (inotify, through golang.org/x/sys; no cgo).
package fswatch

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/module"
)

// Tag routes the records to parser.fswatch.
const Tag = "fswatch"

func init() {
	module.Register("source.fswatch", func() module.Module { return &Source{} })
	module.DeclareSends("source.fswatch", module.SendsNothing, "")
}

type config struct {
	Paths []string `yaml:"paths"`
	// Recursive also watches the directories below each path, including
	// ones created later (default true).
	Recursive *bool `yaml:"recursive"`
	// MaxWatches bounds the watched directories (default 4096); past it,
	// new directories are not watched and are counted.
	MaxWatches int `yaml:"max_watches"`
}

func (c *config) validate() error {
	if len(c.Paths) == 0 {
		return errors.New("source.fswatch: paths: give at least one directory")
	}
	for i, p := range c.Paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return fmt.Errorf("source.fswatch: paths[%d] %q must be an absolute, clean directory other than /", i, p)
		}
		for _, sys := range []string{"/proc", "/sys", "/dev"} {
			if (p == sys || strings.HasPrefix(p, sys+"/")) && p != "/dev/shm" && !strings.HasPrefix(p, "/dev/shm/") {
				return fmt.Errorf("source.fswatch: paths[%d] %q is a kernel file system", i, p)
			}
		}
	}
	if c.MaxWatches == 0 {
		c.MaxWatches = 4096
	}
	if c.MaxWatches < 1 || c.MaxWatches > 65536 {
		return errors.New("source.fswatch: max_watches is between 1 and 65536")
	}
	if c.Recursive == nil {
		t := true
		c.Recursive = &t
	}
	return nil
}

// Source implements module.Source (see inotify_linux.go for Run).
type Source struct {
	cfg   config
	deps  module.Deps
	clock clock.Clock
}

func (s *Source) Provision(_ context.Context, d module.Deps, c module.Config) error {
	var cfg config
	if c != nil {
		if err := c.Decode(&cfg); err != nil {
			return err
		}
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	s.cfg, s.deps, s.clock = cfg, d, d.Clock
	if s.clock == nil {
		s.clock = clock.Real{}
	}
	return nil
}
