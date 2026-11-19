package core

import (
	"context"
	"testing"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// inventoryAuditor reports no findings but an inventory, like auditor.runtime.
type inventoryAuditor struct{}

func (inventoryAuditor) Provision(context.Context, module.Deps, module.Config) error { return nil }
func (inventoryAuditor) Audit(context.Context) ([]model.Finding, error)              { return nil, nil }
func (inventoryAuditor) Runtimes() []model.Runtime {
	return []model.Runtime{{Kind: "nginx", PID: 100, Unit: "nginx.service", Stale: true}, {Kind: "jvm", PID: 200, Bundled: true}}
}

func init() { module.Register("auditor.inventory", func() module.Module { return inventoryAuditor{} }) }

func TestAuditStoresRuntimes(t *testing.T) {
	ctx := context.Background()
	e, st, _ := newTestEngine(t, cfgYAML+"auditors: [{module: auditor.inventory}]\n")
	if _, err := e.RunAudit(ctx); err != nil {
		t.Fatal(err)
	}
	at, rs, err := st.LatestRuntimes(ctx)
	if err != nil || at.IsZero() || len(rs) != 2 || rs[0].Kind != "nginx" || !rs[0].Stale {
		t.Fatalf("stored inventory: %v %+v %v", at, rs, err)
	}

	// Without an inventory auditor nothing is written (the last one stays).
	e2, st2, _ := newTestEngine(t, cfgYAML)
	if _, err := e2.RunAudit(ctx); err != nil {
		t.Fatal(err)
	}
	if at, _, _ := st2.LatestRuntimes(ctx); !at.IsZero() {
		t.Fatal("an inventory was written without an auditor that takes one")
	}
}
