package config

import (
	"strings"
	"testing"
	"time"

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

func TestWebListenMustBeLoopback(t *testing.T) {
	for listen, ok := range map[string]bool{"127.0.0.1:9478": true, "[::1]:9478": true, "localhost:9478": true,
		"0.0.0.0:9478": false, "10.1.2.3:9478": false, "9478": false} {
		_, err := Parse([]byte(base + "web: {listen: \"" + listen + "\"}\n"))
		if (err == nil) != ok {
			t.Errorf("web.listen %q: err=%v, want ok=%v", listen, err, ok)
		}
	}
	c, err := Parse([]byte(base + "web: {listen: \"0.0.0.0:9478\", allow_remote: true}\n"))
	if err != nil {
		t.Fatalf("allow_remote should permit a public bind: %v", err)
	}
	if c.Web.TokenEnv != "WARDEN_WEB_TOKEN" {
		t.Fatalf("token_env default = %q", c.Web.TokenEnv)
	}
}

func TestTrustedProxies(t *testing.T) {
	if _, err := Parse([]byte(base + "trusted_proxies: [\"waf:cloudflare\", \"cdn:fastly\", \"10.0.0.0/8\", \"192.0.2.10\"]\n")); err != nil {
		t.Fatal(err)
	}
	_, err := Parse([]byte(base + "trusted_proxies: [\"cloudflare\", \"waf:Cloud Flare\"]\n"))
	if err == nil || !strings.Contains(err.Error(), "trusted_proxies[0]") || !strings.Contains(err.Error(), "trusted_proxies[1]") {
		t.Fatalf("want both entries rejected, got %v", err)
	}
}

func TestIntegrationsListen(t *testing.T) {
	if _, err := Parse([]byte(base + "integrations: {listen: 127.0.0.1:8085}\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]byte(base + "integrations: {listen: 0.0.0.0:8085}\n")); err == nil || !strings.Contains(err.Error(), "tls_cert") {
		t.Fatalf("remote without TLS: %v", err)
	}
	if _, err := Parse([]byte(base + "integrations: {listen: 0.0.0.0:8085, tls_cert: /c.pem, tls_key: /k.pem}\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]byte(base + "integrations: {listen: 0.0.0.0:8085, tls_cert: /c.pem}\n")); err == nil {
		t.Fatal("cert without key accepted")
	}
}

func TestHubConfig(t *testing.T) {
	c, err := Parse([]byte(base))
	if err != nil || c.Hub.URL != "" || c.Hub.TokenEnv != "WARDEN_HUB_KEY" || c.Hub.PullEvery != time.Minute {
		t.Fatalf("defaults: %v %+v", err, c.Hub)
	}
	for _, tc := range []struct{ yaml, err string }{
		{"hub: {url: https://hub.example:9480}", ""},
		{"hub: {url: http://127.0.0.1:9480}", ""},
		{"hub: {url: http://hub.example:9480}", "not loopback"},
		{"hub: {url: hub.example}", "want https"},
		{"hub: {url: http://127.0.0.1:9480, ca_file: /ca.pem}", "ca_file needs"},
		{"hub: {url: https://hub.example, pull_every: 1s}", "at least 10s"},
		{"hub: {pull_every: 1s}", ""}, // off: not checked
	} {
		_, err := Parse([]byte(base + tc.yaml + "\n"))
		if (tc.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: %v, want %q", tc.yaml, err, tc.err)
		}
	}
}

func TestSingleIntelBlocks(t *testing.T) {
	_, err := Parse([]byte(base + "enrichers: [{name: a, module: enricher.iplist}, {name: b, module: enricher.iplist}, {module: enricher.cdncheck}]\n"))
	if err == nil || !strings.Contains(err.Error(), "enrichers[1]: enricher.iplist is already configured in enrichers[0]") {
		t.Fatalf("want the second iplist block refused, got %v", err)
	}
	if strings.Contains(err.Error(), "enricher.cdncheck is already") {
		t.Fatalf("a single cdncheck block was refused: %v", err)
	}
}

func TestStoreRetention(t *testing.T) {
	for _, tc := range []struct {
		yaml    string
		inc     time.Duration
		act     time.Duration
		wantErr string
	}{
		{"", 0, 0, ""},
		{"store: {retention: {incidents: 2160h, chat: 720h}}\n", 2160 * time.Hour, 0, ""},
		{"pipeline: {incident_retention: 720h, action_retention: 240h}\n", 720 * time.Hour, 240 * time.Hour, ""},
		{"pipeline: {incident_retention: 720h}\nstore: {retention: {incidents: 720h}}\n", 720 * time.Hour, 0, ""},
		{"pipeline: {incident_retention: 720h}\nstore: {retention: {incidents: 2160h}}\n", 0, 0, "disagree"},
		{"store: {retention: {findings: 10m}}\n", 0, 0, "store.retention.findings"},
		{"store: {retention: {chat: -1h}}\n", 0, 0, "store.retention.chat"},
		{"store: {warn_bytes: -1}\n", 0, 0, "store.warn_bytes"},
		{"scan: {roots: [/var/www, /tmp]}\n", 0, 0, ""},
		{"scan: {roots: [var/www]}\n", 0, 0, "scan.roots[0]"},
		{"scan: {roots: [/]}\n", 0, 0, "scan.roots[0]"},
		{"scan: {roots: [/var/www/]}\n", 0, 0, "scan.roots[0]"},
		{"scan: {user: warden}\n", 0, 0, "scan.user"},
		{"scan: {roots: [/var/www], clean_roots: [/srv/clean/wordpress]}\n", 0, 0, ""},
		{"scan: {roots: [/var/www], clean_roots: [/var/www/clean]}\n", 0, 0, "overlaps scan.roots"},
		{"scan: {roots: [/var/www/site], clean_roots: [/var/www]}\n", 0, 0, "overlaps scan.roots"},
		{"scan: {yr: {path: /usr/local/lib/warden/yr, sha256: 66402b61f6a26d676b6b46bd86c2775b23f9ac47d0f1e64118575cdfd6c2c01a}}\n", 0, 0, ""},
		{"scan: {yr: {path: /usr/local/lib/warden/yr}}\n", 0, 0, "set both path and sha256"},
		{"scan: {yr: {path: yr, sha256: 66402b61f6a26d676b6b46bd86c2775b23f9ac47d0f1e64118575cdfd6c2c01a}}\n", 0, 0, "absolute, clean path"},
		{"scan: {yr: {path: /usr/bin/yr, sha256: abc}}\n", 0, 0, "64 hex digits"},
		{"scan: {clean_roots: [srv/clean]}\n", 0, 0, "scan.clean_roots[0]"},
		{"scan: {max_file_size: 1000000000}\n", 0, 0, "scan.max_file_size"},
	} {
		c, err := Parse([]byte(base + tc.yaml))
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%q: err %v, want %q", tc.yaml, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", tc.yaml, err)
			continue
		}
		if c.Store.Retention.Incidents != tc.inc || c.Store.Retention.Actions != tc.act {
			t.Errorf("%q: retention %+v", tc.yaml, c.Store.Retention)
		}
	}
}

func TestLLMDailyTokens(t *testing.T) {
	c, err := Parse([]byte(base))
	if err != nil || c.LLM.DailyTokens != 0 {
		t.Fatalf("default must be no shared cap: %v %v", c.LLM, err)
	}
	if c, err = Parse([]byte(base + "llm: {daily_tokens: 500000}\n")); err != nil || c.LLM.DailyTokens != 500000 {
		t.Fatalf("%v %v", c, err)
	}
	if _, err = Parse([]byte(base + "llm: {daily_tokens: -1}\n")); err == nil || !strings.Contains(err.Error(), "llm.daily_tokens") {
		t.Fatalf("negative accepted: %v", err)
	}
}

func TestAgentConfig(t *testing.T) {
	c, err := Parse([]byte(base))
	if err != nil || c.Agent.Level != AgentOff || c.Agent.Proactive() || c.Agent.Module != "chat.anthropic" || *c.Agent.Investigate.MinSeverity != c.Analyst.MinSeverity {
		t.Fatalf("defaults: %+v %v", c.Agent, err)
	}
	if c, err = Parse([]byte(base + "analyst: {min_severity: medium}\nagent: {level: proactive, module: test.nop}\n")); err != nil {
		t.Fatal(err)
	}
	if !c.Agent.Proactive() || *c.Agent.Investigate.MinSeverity != model.SevMedium {
		t.Fatalf("proactive: %+v", c.Agent)
	}
	for _, bad := range []string{"agent: {level: act}\n", "agent: {max_turns: 40}\n", "agent: {daily_token_budget: -1}\n", "agent: {level: proactive, module: chat.nope}\n"} {
		if _, err := Parse([]byte(base + bad)); err == nil || !strings.Contains(err.Error(), "agent") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestScorerDefaults(t *testing.T) {
	c, err := Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	s := c.Scorer
	if s.Enabled || s.MinSeverity != model.SevLow || s.DailyBudget != 5000 || s.Timeout.String() != "5s" || s.Shadow == nil || !*s.Shadow {
		t.Fatalf("scorer defaults: %+v", s)
	}
	if _, err := Parse([]byte(base + "scorer: {shadow: false}\n")); err == nil || !strings.Contains(err.Error(), "scorer.thresholds") {
		t.Fatalf("shadow: false without thresholds accepted: %v", err)
	}
	if _, err := Parse([]byte(base + "scorer: {shadow: false, thresholds: /var/lib/warden/eval-thresholds.yaml}\n")); err != nil {
		t.Fatalf("the cascade with a thresholds file: %v", err)
	}
	if _, err := Parse([]byte(base + "scorer: {enabled: true, module: scorer.nope}\n")); err == nil || !strings.Contains(err.Error(), "scorer") {
		t.Fatalf("unknown scorer module: %v", err)
	}
	c.Scorer.Shadow = nil // a config built without Parse
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate without defaults: %v", err)
	}
}
