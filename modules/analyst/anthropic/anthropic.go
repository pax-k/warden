// Package anthropic implements the analyst with Claude via the official Go SDK.
//
// It runs a bounded manual tool loop: read-only lookups against warden's store,
// ending with a submit_assessment tool call whose input is schema-validated
// (strict tool use) and then sanitized again by the engine.
package anthropic

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	sdk "github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/pax-k/warden/modules/analyst/internal/triage"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("analyst.anthropic", func() module.Module { return &Analyst{} })
	module.DeclareSends("analyst.anthropic", module.SendsAttacker, "the Anthropic API (incident evidence and the events the model asks for)")
}

type config struct {
	Model     string `yaml:"model"`
	Effort    string `yaml:"effort"`      // low | medium | high | xhigh | max
	APIKeyEnv string `yaml:"api_key_env"` // default ANTHROPIC_API_KEY
	MaxTokens int64  `yaml:"max_tokens"`
	BaseURL   string `yaml:"base_url"`
	// Fallbacks re-serves a request the model refuses on a fallback model
	// chosen by the API (server-side, beta). On by default.
	Fallbacks *bool `yaml:"fallbacks"`
}

type Analyst struct {
	cfg    config
	client sdk.Client
	tools  []sdk.BetaToolUnionParam
	idle   string
}

// Idle reports a missing API key: the engine then sends nothing and shows
// it in health as information (ADR 0011).
func (a *Analyst) Idle() string { return a.idle }

func (a *Analyst) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	cfg := config{Model: "claude-opus-5-5", Effort: "medium", APIKeyEnv: "ANTHROPIC_API_KEY", MaxTokens: 16000}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	switch cfg.Effort {
	case "low", "medium", "high", "xhigh", "max":
	default:
		return fmt.Errorf("analyst.anthropic: invalid effort %q", cfg.Effort)
	}
	var opts []option.RequestOption
	if key := os.Getenv(cfg.APIKeyEnv); key != "" {
		opts = append(opts, option.WithAPIKey(key))
	}
	if cfg.BaseURL != "" {
		opts = append(opts, option.WithBaseURL(cfg.BaseURL))
	}
	// The SDK falls back to ANTHROPIC_API_KEY and ANTHROPIC_AUTH_TOKEN, so
	// only all of them missing means there is nothing to call with.
	if len(opts) == 0 && os.Getenv("ANTHROPIC_API_KEY") == "" && os.Getenv("ANTHROPIC_AUTH_TOKEN") == "" {
		a.idle = "no API key (" + cfg.APIKeyEnv + " is not set)"
	}
	a.cfg = cfg
	a.client = sdk.NewClient(opts...) // falls back to the SDK's normal credential resolution
	for _, t := range triage.Tools {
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
		if t.Name == triage.SubmitTool {
			tp.Strict = sdk.Bool(true)
		}
		a.tools = append(a.tools, sdk.BetaToolUnionParam{OfTool: &tp})
	}
	return nil
}

func (a *Analyst) params(msgs []sdk.BetaMessageParam, withTools bool) sdk.BetaMessageNewParams {
	p := sdk.BetaMessageNewParams{
		Model:        sdk.Model(a.cfg.Model),
		MaxTokens:    a.cfg.MaxTokens,
		System:       []sdk.BetaTextBlockParam{{Text: triage.SystemPrompt}},
		Messages:     msgs,
		OutputConfig: sdk.BetaOutputConfigParam{Effort: sdk.BetaOutputConfigEffort(a.cfg.Effort)},
	}
	if withTools {
		p.Tools = a.tools
	}
	if a.cfg.Fallbacks == nil || *a.cfg.Fallbacks {
		p.Betas = []sdk.AnthropicBeta{sdk.AnthropicBetaServerSideFallback2026_07_01}
		p.Fallbacks = sdk.BetaFallbacksParamOfDefault()
	}
	return p
}

// ErrRefused is returned when the model declines the request.
var ErrRefused = errors.New("model refused the request")

func (a *Analyst) Assess(ctx context.Context, inc *model.Incident, tb module.Toolbox) (*model.Assessment, error) {
	msgs := []sdk.BetaMessageParam{sdk.NewBetaUserMessage(sdk.NewBetaTextBlock(triage.Prompt(ctx, tb, inc)))}
	for turn := 0; turn < triage.MaxTurns; turn++ {
		resp, err := a.client.Beta.Messages.New(ctx, a.params(msgs, true))
		if err != nil {
			return nil, err
		}
		if resp.StopReason == sdk.BetaStopReasonRefusal {
			return nil, ErrRefused
		}
		msgs = append(msgs, resp.ToParam())
		var results []sdk.BetaContentBlockParamUnion
		for _, block := range resp.Content {
			tu, ok := block.AsAny().(sdk.BetaToolUseBlock)
			if !ok {
				continue
			}
			raw := []byte(tu.JSON.Input.Raw())
			if tu.Name == triage.SubmitTool {
				as, err := triage.ParseAssessment(raw)
				if err != nil {
					results = append(results, sdk.NewBetaToolResultBlock(tu.ID, err.Error(), true))
					continue
				}
				as.Model, as.ModelVersion = a.cfg.Model, string(resp.Model)
				return as, nil
			}
			out, err := triage.RunTool(ctx, tb, tu.Name, raw)
			if err != nil {
				results = append(results, sdk.NewBetaToolResultBlock(tu.ID, "error: "+err.Error(), true))
				continue
			}
			results = append(results, sdk.NewBetaToolResultBlock(tu.ID, out, false))
		}
		if len(results) == 0 {
			// The model answered in text instead of calling submit_assessment; remind it once more.
			msgs = append(msgs, sdk.NewBetaUserMessage(sdk.NewBetaTextBlock("Call submit_assessment now with your final assessment.")))
			continue
		}
		msgs = append(msgs, sdk.NewBetaUserMessage(results...))
	}
	return nil, fmt.Errorf("no assessment after %d turns", triage.MaxTurns)
}

func (a *Analyst) Summarize(ctx context.Context, fs []model.Finding) (string, error) {
	msgs := []sdk.BetaMessageParam{sdk.NewBetaUserMessage(sdk.NewBetaTextBlock(triage.FindingsPrompt(fs)))}
	resp, err := a.client.Beta.Messages.New(ctx, a.params(msgs, false))
	if err != nil {
		return "", err
	}
	if resp.StopReason == sdk.BetaStopReasonRefusal {
		return "", ErrRefused
	}
	var b strings.Builder
	for _, block := range resp.Content {
		if t, ok := block.AsAny().(sdk.BetaTextBlock); ok {
			b.WriteString(t.Text)
		}
	}
	return strings.TrimSpace(b.String()), nil
}
