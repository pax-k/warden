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
	"strings"

	sdk "github.com/anthropics/anthropic-sdk-go/v2"

	"github.com/pax-k/warden/modules/analyst/internal/triage"
	"github.com/pax-k/warden/modules/internal/claude"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("analyst.anthropic", func() module.Module { return &Analyst{} })
	module.DeclareSends("analyst.anthropic", module.SendsAttacker, "the Anthropic API (incident evidence and the events the model asks for)")
}

type config struct {
	claude.Config `yaml:",inline"`
	MaxTurns      int `yaml:"max_turns"` // tool-loop bound (default 8, at most 32)
}

type Analyst struct {
	cfg    config
	turns  int
	client sdk.Client
	tools  []sdk.BetaToolUnionParam
	idle   string
}

// Idle reports a missing API key: the engine then sends nothing and shows
// it in health as information (ADR 0011).
func (a *Analyst) Idle() string { return a.idle }

func (a *Analyst) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	cfg := config{Config: claude.Defaults(16000)}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	turns, err := triage.Turns(cfg.MaxTurns)
	if err != nil {
		return fmt.Errorf("analyst.anthropic: %w", err)
	}
	client, idle, err := cfg.Client("analyst.anthropic")
	if err != nil {
		return err
	}
	a.cfg, a.turns, a.client, a.idle = cfg, turns, client, idle
	tools := make([]claude.Tool, len(triage.Tools))
	for i, t := range triage.Tools {
		tools[i] = claude.Tool{Name: t.Name, Description: t.Description, Schema: t.Schema}
	}
	a.tools = claude.Tools(tools, func(name string) bool { return name == triage.SubmitTool }, false)
	return nil
}

func (a *Analyst) params(msgs []sdk.BetaMessageParam, withTools bool) sdk.BetaMessageNewParams {
	p := sdk.BetaMessageNewParams{
		System:   []sdk.BetaTextBlockParam{{Text: triage.SystemPrompt}},
		Messages: msgs,
	}
	a.cfg.Apply(&p)
	if withTools {
		p.Tools = a.tools
	}
	return p
}

// ErrRefused is returned when the model declines the request.
var ErrRefused = errors.New("model refused the request")

func (a *Analyst) Assess(ctx context.Context, inc *model.Incident, tb module.Toolbox) (*model.Assessment, error) {
	msgs := []sdk.BetaMessageParam{sdk.NewBetaUserMessage(sdk.NewBetaTextBlock(triage.Prompt(ctx, tb, inc)))}
	var tokIn, tokOut int
	for turn := 0; turn < a.turns; turn++ {
		resp, err := a.client.Beta.Messages.New(ctx, a.params(msgs, true))
		if err != nil {
			return nil, err
		}
		in, out := claude.Usage(resp.Usage)
		tokIn, tokOut = tokIn+in, tokOut+out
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
				as.TokensIn, as.TokensOut = tokIn, tokOut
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
	return nil, fmt.Errorf("no assessment after %d turns", a.turns)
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
