// Package claude is the Claude client setup shared by analyst.anthropic and
// chat.anthropic: config, effort, credentials, tool conversion and the
// server-side fallback. Prompts and tool loops stay in the modules.
package claude

import (
	"fmt"
	"os"

	sdk "github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

// DefaultModel is the model both modules ask for unless configured.
const DefaultModel = "claude-opus-5-5"

// Config is the part of both modules' config that sets up the client.
type Config struct {
	Model     string `yaml:"model"`
	Effort    string `yaml:"effort"`      // low | medium | high | xhigh | max
	APIKeyEnv string `yaml:"api_key_env"` // default ANTHROPIC_API_KEY
	MaxTokens int64  `yaml:"max_tokens"`
	BaseURL   string `yaml:"base_url"`
	// Fallbacks re-serves a request the model declines on a fallback model
	// chosen by the API (server-side, beta). On by default: security logs
	// are full of attack strings, which safety classifiers can misread.
	Fallbacks *bool `yaml:"fallbacks"`
}

// Defaults returns the config both modules start from.
func Defaults(maxTokens int64) Config {
	return Config{Model: DefaultModel, Effort: "medium", APIKeyEnv: "ANTHROPIC_API_KEY", MaxTokens: maxTokens}
}

// Client validates c and builds a client. idle is set when no credential is
// available at all (the engine then sends nothing; ADR 0011). module names
// the caller in errors.
func (c Config) Client(module string) (client sdk.Client, idle string, err error) {
	switch c.Effort {
	case "low", "medium", "high", "xhigh", "max":
	default:
		return sdk.Client{}, "", fmt.Errorf("%s: invalid effort %q", module, c.Effort)
	}
	if c.MaxTokens <= 0 {
		return sdk.Client{}, "", fmt.Errorf("%s: max_tokens must be positive", module)
	}
	var opts []option.RequestOption
	if key := os.Getenv(c.APIKeyEnv); key != "" {
		opts = append(opts, option.WithAPIKey(key))
	}
	if c.BaseURL != "" {
		opts = append(opts, option.WithBaseURL(c.BaseURL))
	}
	// The SDK falls back to ANTHROPIC_API_KEY and ANTHROPIC_AUTH_TOKEN, so
	// only all of them missing means there is nothing to call with.
	if len(opts) == 0 && os.Getenv("ANTHROPIC_API_KEY") == "" && os.Getenv("ANTHROPIC_AUTH_TOKEN") == "" {
		idle = "no API key (" + c.APIKeyEnv + " is not set)"
	}
	return sdk.NewClient(opts...), idle, nil
}

// Apply sets the model, token cap, effort and fallback on p.
func (c Config) Apply(p *sdk.BetaMessageNewParams) {
	p.Model = sdk.Model(c.Model)
	p.MaxTokens = c.MaxTokens
	p.OutputConfig = sdk.BetaOutputConfigParam{Effort: sdk.BetaOutputConfigEffort(c.Effort)}
	if c.Fallbacks == nil || *c.Fallbacks {
		p.Betas = []sdk.AnthropicBeta{sdk.AnthropicBetaServerSideFallback2026_07_01}
		p.Fallbacks = sdk.BetaFallbacksParamOfDefault()
	}
}

// Tool is a provider-neutral tool definition.
type Tool struct {
	Name        string
	Description string
	Schema      map[string]any // JSON Schema object with properties/required
}

// Tools converts tools to API tools. strict names the tools whose input is
// schema-validated by the API; cacheLast puts the prompt-cache breakpoint on
// the last tool (tools and system prompt are identical on every call).
func Tools(in []Tool, strict func(name string) bool, cacheLast bool) []sdk.BetaToolUnionParam {
	out := make([]sdk.BetaToolUnionParam, 0, len(in))
	for i, t := range in {
		props, _ := t.Schema["properties"].(map[string]any)
		req, _ := t.Schema["required"].([]string)
		tp := sdk.BetaToolParam{
			Name:        t.Name,
			Description: sdk.String(t.Description),
			InputSchema: sdk.BetaToolInputSchemaParam{
				Properties:  props,
				Required:    req,
				ExtraFields: map[string]any{"additionalProperties": false},
			},
		}
		if strict != nil && strict(t.Name) {
			tp.Strict = sdk.Bool(true)
		}
		if cacheLast && i == len(in)-1 {
			tp.CacheControl = sdk.NewBetaCacheControlEphemeralParam()
		}
		out = append(out, sdk.BetaToolUnionParam{OfTool: &tp})
	}
	return out
}

// Usage returns the input (cache writes and reads included) and output
// tokens of a response.
func Usage(u sdk.BetaUsage) (in, out int) {
	return int(u.InputTokens + u.CacheCreationInputTokens + u.CacheReadInputTokens), int(u.OutputTokens)
}
