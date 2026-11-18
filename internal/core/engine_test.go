package core

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/enforcer"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/modules/actuator/dryrun"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"

	_ "github.com/pax-k/warden/modules/detector/threshold"
	_ "github.com/pax-k/warden/modules/parser/sshd"
)

const cfgYAML = `
host: test
parsers: [{module: parser.sshd}]
detectors:
  - module: detector.threshold
    config:
      rules:
        - id: ssh-bruteforce
          match: {kind: auth.fail}
          group_by: src_ip
          count: 3
          window: 10m
          severity: high
          propose: {kind: block_ip}
policy:
  mode: enforce
  default: ask
enforcer:
  actuators: [{module: actuator.dryrun}]
`

func TestApproveAndUnban(t *testing.T) {
	ctx := context.Background()
	cfg, err := config.Parse([]byte(cfgYAML))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"), store.Options{Lossless: true})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	act := dryrun.New()
	_ = act.Provision(ctx, module.Deps{Log: slog.Default(), Clock: clock.Real{}}, module.EmptyConfig{})
	enf, _ := enforcer.NewLocal([]module.Actuator{act}, cfg.NeverTouch(), 0, clock.Real{}, slog.Default())
	e, err := New(ctx, cfg, Options{Store: st, Enforcer: enf, Sources: []NamedSource{}})
	if err != nil {
		t.Fatal(err)
	}

	for i := range 4 {
		e.process(ctx, model.RawRecord{Tag: "sshd", Line: fmt.Sprintf("Nov 18 10:00:0%d h sshd[1]: Failed password for root from 198.51.100.7 port 1 ssh2", i)})
	}
	pending, _ := st.ListActions(ctx, model.ActionPending, 10)
	if len(pending) != 1 {
		t.Fatalf("want 1 pending action (default: ask), got %d", len(pending))
	}
	if len(act.Active()) != 0 {
		t.Fatal("nothing should be applied before approval")
	}
	a, err := e.Approve(ctx, pending[0].ID)
	if err != nil || a.Status != model.ActionApplied {
		t.Fatalf("approve: %v %+v", err, a)
	}
	if _, ok := act.Active()["198.51.100.7"]; !ok {
		t.Fatal("approved action not applied")
	}
	if _, err := e.Approve(ctx, pending[0].ID); err != ErrNotPending {
		t.Fatalf("double approve should fail, got %v", err)
	}
	if n, err := e.Unban(ctx, "198.51.100.7"); err != nil || n != 1 {
		t.Fatalf("unban: %d %v", n, err)
	}
	if len(act.Active()) != 0 {
		t.Fatal("unban did not revert")
	}
	if s, err := e.Status(ctx); err != nil || s.Counts["actions_pending"] != 0 {
		t.Fatalf("status: %+v %v", s, err)
	}
}
