package config

import (
	"strings"
	"testing"

	"context"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

type nopActuator struct{}

func (nopActuator) Provision(context.Context, module.Deps, module.Config) error { return nil }

func init() { module.Register("test.nop", func() module.Module { return nopActuator{} }) }

const base = `
parsers: [{module: test.nop}]
enforcer: {actuators: [{module: test.nop}]}
`

func TestSeverityDefaults(t *testing.T) {
	c, err := Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	if c.Analyst.MinSeverity != model.SevHigh || c.Reporting.AlertMinSeverity != model.SevHigh {
		t.Fatalf("defaults: %s %s", c.Analyst.MinSeverity, c.Reporting.AlertMinSeverity)
	}
	// "info" is severity 0 and must not be mistaken for "unset".
	c, err = Parse([]byte(base + "analyst: {min_severity: info}\nreporting: {alert_min_severity: info}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Analyst.MinSeverity != model.SevInfo || c.Reporting.AlertMinSeverity != model.SevInfo {
		t.Fatalf("explicit info lost: %s %s", c.Analyst.MinSeverity, c.Reporting.AlertMinSeverity)
	}
	if c.Policy.Mode != "dryrun" {
		t.Fatalf("policy must default to dryrun, got %q", c.Policy.Mode)
	}
}

func TestValidateErrors(t *testing.T) {
	_, err := Parse([]byte(`
parsers: [{module: parser.nope}]
analyst: {min_severity: extreme}
`))
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{"unknown severity"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q should mention %q", err, want)
		}
	}
	_, err = Parse([]byte(`parsers: [{module: parser.nope}]`))
	if err == nil || !strings.Contains(err.Error(), "not registered") || !strings.Contains(err.Error(), "at least one actuator") {
		t.Fatalf("missing validation errors: %v", err)
	}
}
