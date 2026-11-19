// Package stdout prints reports (useful under systemd: they land in the journal).
package stdout

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("notifier.stdout", func() module.Module { return &Notifier{} })
	module.DeclareSends("notifier.stdout", module.SendsNothing, "")
}

type config struct {
	Format      string         `yaml:"format"` // text | json
	MinSeverity model.Severity `yaml:"min_severity"`
}

type Notifier struct {
	mu  sync.Mutex
	cfg config
	w   io.Writer
}

func (n *Notifier) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	n.cfg = config{Format: "text"}
	n.w = os.Stdout
	return c.Decode(&n.cfg)
}

func (n *Notifier) Notify(_ context.Context, r model.Report) error {
	if r.Severity < n.cfg.MinSeverity && r.Kind != model.ReportApproval {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.cfg.Format == "json" {
		return json.NewEncoder(n.w).Encode(r)
	}
	_, err := fmt.Fprintf(n.w, "=== %s\n%s\n", r.Title, r.Body)
	return err
}
