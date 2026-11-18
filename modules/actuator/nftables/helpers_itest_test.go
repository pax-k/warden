//go:build linux && itest

package nftables

import (
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/module"
)

func yamlCfg(t *testing.T, s string) module.Config {
	t.Helper()
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(s), &n); err != nil {
		t.Fatal(err)
	}
	return n.Content[0]
}
