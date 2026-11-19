// Package replay reads a log file once from the beginning and stops. It is
// used by `warden replay` and tests.
package replay

import (
	"bufio"
	"context"
	"errors"
	"os"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("source.replay", func() module.Module { return &Source{} })
	module.DeclareSends("source.replay", module.SendsNothing, "")
}

type config struct {
	Path string `yaml:"path"`
}

type Source struct{ path string }

// NewPath returns a replay source for a file without YAML config.
func NewPath(p string) *Source { return &Source{path: p} }

func (s *Source) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	if s.path != "" {
		return nil
	}
	var cfg config
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	if cfg.Path == "" {
		return errors.New("source.replay: path is required")
	}
	s.path = cfg.Path
	return nil
}

func (s *Source) Run(ctx context.Context, emit func(model.RawRecord) bool) error {
	f, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if ctx.Err() != nil {
			return nil
		}
		if line := sc.Text(); line != "" {
			emit(model.RawRecord{Line: line, Meta: map[string]string{"path": s.path}})
		}
	}
	return sc.Err()
}
