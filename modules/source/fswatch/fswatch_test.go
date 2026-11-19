package fswatch

import (
	"context"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/module"
)

func TestConfig(t *testing.T) {
	for in, want := range map[string]string{
		"paths: []":                      "paths",
		"paths: [uploads]":               "absolute",
		"paths: [/]":                     "absolute",
		"paths: [/proc/1]":               "kernel",
		"paths: [/tmp], max_watches: -1": "max_watches",
		"paths: [/tmp, /dev/shm]":        "",
	} {
		var n yaml.Node
		_ = yaml.Unmarshal([]byte("{"+in+"}"), &n)
		err := (&Source{}).Provision(context.Background(), module.Deps{}, n.Content[0])
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v", in, err)
		}
	}
}
