//go:build linux && itest

package nftables

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func nftList(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("nft", "list", "table", "inet", "warden_itest").CombinedOutput()
	if err != nil {
		t.Fatalf("nft list: %v\n%s", err, out)
	}
	return string(out)
}

func TestNftables(t *testing.T) {
	ctx := context.Background()
	a := &Actuator{}
	cfg := yamlCfg(t, "table: warden_itest")
	if err := a.Provision(ctx, module.Deps{}, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", "warden_itest").Run() })

	// Reconcile builds the table from scratch with the given receipts.
	keep := model.Receipt{Kind: model.ActBlockIP, Target: "198.51.100.5", Expires: time.Now().Add(time.Hour)}
	if err := a.Reconcile(ctx, []model.Receipt{keep}); err != nil {
		t.Fatal(err)
	}
	if out := nftList(t); !strings.Contains(out, "198.51.100.5") || !strings.Contains(out, "hook prerouting") {
		t.Fatalf("reconcile did not create expected state:\n%s", out)
	}

	r4, err := a.Apply(ctx, model.Action{ID: "a1", Kind: model.ActBlockIP, Target: "198.51.100.6", TTL: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(ctx, model.Action{ID: "a2", Kind: model.ActBlockIP, Target: "2001:db8::6", TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	out := nftList(t)
	if !strings.Contains(out, "198.51.100.6") || !strings.Contains(out, "2001:db8::6") {
		t.Fatalf("apply missing:\n%s", out)
	}

	// Kernel timeouts expire elements on their own.
	time.Sleep(3 * time.Second)
	if strings.Contains(nftList(t), "198.51.100.6") {
		t.Fatal("element did not expire")
	}
	_ = r4

	// Revert removes; reverting again is harmless.
	r6 := model.Receipt{Kind: model.ActBlockIP, Target: "2001:db8::6"}
	if err := a.Revert(ctx, r6); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(nftList(t), "2001:db8::6") {
		t.Fatal("revert did not remove element")
	}

	// Simulate a reboot/flush, then reconcile restores.
	_ = exec.Command("nft", "delete", "table", "inet", "warden_itest").Run()
	a.ready = false
	if err := a.Reconcile(ctx, []model.Receipt{keep}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(nftList(t), "198.51.100.5") {
		t.Fatal("reconcile after flush did not restore ban")
	}
}
