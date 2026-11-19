package anthropic

import (
	"context"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/module"
)

func provision(t *testing.T, cfg string) *Analyst {
	t.Helper()
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(cfg), &n); err != nil {
		t.Fatal(err)
	}
	var c module.Config = module.EmptyConfig{}
	if n.Kind != 0 {
		c = n.Content[0]
	}
	a := &Analyst{}
	if err := a.Provision(context.Background(), module.Deps{}, c); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestIdleWithoutKey(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "")
	t.Setenv("WARDEN_TEST_KEY", "")
	if got := provision(t, "").Idle(); !strings.Contains(got, "no API key") || !strings.Contains(got, "ANTHROPIC_API_KEY") {
		t.Fatalf("no key: Idle %q", got)
	}
	if got := provision(t, "api_key_env: WARDEN_TEST_KEY").Idle(); !strings.Contains(got, "WARDEN_TEST_KEY") {
		t.Fatalf("custom env: Idle %q", got)
	}
	t.Setenv("WARDEN_TEST_KEY", "k")
	if got := provision(t, "api_key_env: WARDEN_TEST_KEY").Idle(); got != "" {
		t.Fatalf("with a key: Idle %q", got)
	}
	t.Setenv("WARDEN_TEST_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "k")
	if got := provision(t, "api_key_env: WARDEN_TEST_KEY").Idle(); got != "" {
		t.Fatalf("the SDK falls back to ANTHROPIC_API_KEY: Idle %q", got)
	}
	t.Setenv("ANTHROPIC_API_KEY", "")
	if got := provision(t, "base_url: http://127.0.0.1:1").Idle(); got != "" {
		t.Fatalf("a base_url (a proxy that adds the key) is not idle: %q", got)
	}
}
