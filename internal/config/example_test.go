package config

import (
	"os"
	"testing"

	"gopkg.in/yaml.v3"
)

// The shipped example config must decode: a value of the wrong type (such
// as a bare 0 for a duration) breaks every install that copies it. Module
// registration is checked by `make smoke`; this catches type errors in
// `make test`.
func TestExampleConfigDecodes(t *testing.T) {
	b, err := os.ReadFile("../../deploy/warden.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		t.Fatalf("deploy/warden.example.yaml: %v", err)
	}
	if c.Pipeline.IncidentRetention != 0 || c.Pipeline.ActionRetention != 0 || c.Store.Retention != (StoreRetention{}) || c.Store.WarnBytes != 0 {
		t.Fatalf("history retention must default to keeping everything: %+v %+v", c.Pipeline, c.Store)
	}
}
