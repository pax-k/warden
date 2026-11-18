//go:build linux

package nftables

import (
	"context"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/module"
)

// Reconcile deletes and rebuilds the whole table, so it must be warden's own.
func TestTableName(t *testing.T) {
	for name, ok := range map[string]bool{
		"warden": true, "warden_itest": true, "warden-2": true,
		"filter": false, "nat": false, "": false, "warden table": false, "Warden": false,
	} {
		var n yaml.Node
		if err := yaml.Unmarshal([]byte("table: \""+name+"\""), &n); err != nil {
			t.Fatal(err)
		}
		err := (&Actuator{}).Provision(context.Background(), module.Deps{}, module.Config(n.Content[0]))
		if (err == nil) != ok {
			t.Errorf("table %q: err=%v, want ok=%v", name, err, ok)
		}
	}
}
