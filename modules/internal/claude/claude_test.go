package claude

import (
	"strings"
	"testing"

	sdk "github.com/anthropics/anthropic-sdk-go/v2"
)

func TestClient(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "")
	t.Setenv("WARDEN_TEST_KEY", "")
	for _, tc := range []struct {
		name    string
		mod     func(*Config)
		env     string
		wantErr string
		idle    bool
	}{
		{"defaults, no key", nil, "", "", true},
		{"key set", func(c *Config) { c.APIKeyEnv = "WARDEN_TEST_KEY" }, "k", "", false},
		{"base url", func(c *Config) { c.BaseURL = "http://127.0.0.1:1" }, "", "", false},
		{"bad effort", func(c *Config) { c.Effort = "extreme" }, "", "invalid effort", false},
		{"no tokens", func(c *Config) { c.MaxTokens = 0 }, "", "max_tokens", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("WARDEN_TEST_KEY", tc.env)
			c := Defaults(1000)
			if tc.mod != nil {
				tc.mod(&c)
			}
			_, idle, err := c.Client("x.test")
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.HasPrefix(err.Error(), "x.test:") {
					t.Fatalf("err %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || (idle != "") != tc.idle {
				t.Fatalf("idle %q err %v", idle, err)
			}
		})
	}
}

func TestToolsAndApply(t *testing.T) {
	ts := Tools([]Tool{{Name: "a", Schema: map[string]any{"properties": map[string]any{}, "required": []string{"x"}}}, {Name: "b"}},
		func(n string) bool { return n == "b" }, true)
	if len(ts) != 2 || ts[0].OfTool.Strict.Valid() || !ts[1].OfTool.Strict.Value || ts[0].OfTool.InputSchema.Required[0] != "x" {
		t.Fatalf("tools %+v", ts)
	}
	off := false
	c := Defaults(1000)
	c.Fallbacks = &off
	var p sdk.BetaMessageNewParams
	c.Apply(&p)
	if string(p.Model) != DefaultModel || p.MaxTokens != 1000 || len(p.Betas) != 0 {
		t.Fatalf("apply %+v", p)
	}
	in, out := Usage(sdk.BetaUsage{InputTokens: 1, CacheCreationInputTokens: 2, CacheReadInputTokens: 3, OutputTokens: 4})
	if in != 6 || out != 4 {
		t.Fatalf("usage %d %d", in, out)
	}
}
