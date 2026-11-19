package drafts_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/drafts"
	"github.com/pax-k/warden/internal/packs/section"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// A section registered here, not threshold: drafts go through any section
// that allows drafting (G6b).
type tripRule struct {
	ID   string `yaml:"id"`
	Kind string `yaml:"kind"`
	User string `yaml:"user,omitempty"`
}

type tripRules []tripRule

func (r tripRules) Len() int { return len(r) }
func (r tripRules) RuleIDs(string) []string {
	var ids []string
	for _, x := range r {
		ids = append(ids, x.ID)
	}
	return ids
}
func (r tripRules) Units(string) ([]section.Unit, error) {
	var out []section.Unit
	for _, x := range r {
		out = append(out, section.Unit{Name: x.ID, Def: x, Build: func() (module.Detector, error) { return &tripwire{x}, nil }})
	}
	return out, nil
}

// tripwire fires on every event of its kind.
type tripwire struct{ r tripRule }

func (d *tripwire) Provision(context.Context, module.Deps, module.Config) error { return nil }
func (d *tripwire) Observe(e *model.Event) []model.Signal {
	if e.Kind != d.r.Kind || (d.r.User != "" && e.User != d.r.User) {
		return nil
	}
	return []model.Signal{{ID: model.NewID(e.Time), Time: e.Time, RuleID: d.r.ID, Severity: model.SevLow,
		Key: "src_ip:" + e.Field("src_ip"), Summary: "tripwire", EventIDs: []string{e.ID}}}
}
func (d *tripwire) Rules() []module.RuleInfo {
	return []module.RuleInfo{{ID: d.r.ID, Summary: "tripwire on " + d.r.Kind, YAML: "id: " + d.r.ID}}
}

func registerTrip(t *testing.T) {
	section.Register(section.Section{Name: "tripwire", Decode: func(n *yaml.Node) (section.Rules, error) {
		var rs tripRules
		if err := section.Strict(n, &rs); err != nil {
			return nil, err
		}
		for _, r := range rs {
			if r.Kind == "" {
				return nil, fmt.Errorf("tripwire %s: kind is required", r.ID)
			}
		}
		return rs, nil
	}, Draft: &section.Draft{Validate: func(r section.Rules) error {
		if r.(tripRules)[0].Kind == model.KindHTTPRequest {
			return errors.New("a tripwire on every request is too noisy")
		}
		return nil
	}}})
	t.Cleanup(func() { section.Unregister("tripwire") })
}

func TestDraftForAnySection(t *testing.T) {
	registerTrip(t)
	// A section without a Draft spec can't be drafted.
	section.Register(section.Section{Name: "nodraft", Decode: func(*yaml.Node) (section.Rules, error) { return tripRules{{ID: "x", Kind: "y"}}, nil }})
	t.Cleanup(func() { section.Unregister("nodraft") })
	withEngine(t, func(e *core.Engine) {
		ctx := context.Background()
		s := drafts.New(e, t.TempDir(), nil)
		text := "tripwire:\n  - {id: root-fail-trip, kind: auth.fail, user: root}\n"
		res, err := s.Simulate(ctx, text, 0)
		if err != nil || res.Fires == 0 {
			t.Fatalf("simulate: %+v %v", res, err)
		}
		for name, bad := range map[string]string{
			"refused by the section":   "tripwire:\n  - {id: http-trip, kind: http.req}\n",
			"fails the section decode": "tripwire:\n  - {id: no-kind}\n",
			"unknown field":            "tripwire:\n  - {id: typo-trip, kind: auth.fail, usr: root}\n",
			"two entries":              "tripwire:\n  - {id: a-trip, kind: auth.fail}\n  - {id: b-trip, kind: auth.ok}\n",
			"no Draft spec":            "nodraft:\n  - {id: x}\n",
		} {
			if _, err := s.Create(ctx, bad, "why", "chat:test"); !errors.Is(err, drafts.ErrInput) {
				t.Errorf("%s: want ErrInput, got %v", name, err)
			}
		}
		d, err := s.Create(ctx, text, "root failures", "chat:test")
		if err != nil {
			t.Fatal(err)
		}
		var stored drafts.Result
		if d.RuleID != "root-fail-trip" || !strings.HasPrefix(d.YAML, "tripwire:") || json.Unmarshal(d.Result, &stored) != nil || stored.Fires != res.Fires {
			t.Fatalf("stored draft %+v", d)
		}
		if _, err := s.Approve(ctx, d.ID); err != nil {
			t.Fatal(err)
		}
		live := false
		for _, r := range e.RuleInfos() {
			live = live || (r.ID == "root-fail-trip" && r.Detector == "approved:root-fail-trip")
		}
		if mode, _ := e.RuleMode("root-fail-trip"); !live || mode != store.ModeMonitor {
			t.Fatalf("live %v, mode %q", live, mode)
		}
		if _, err := s.Retire(ctx, d.ID); err != nil {
			t.Fatal(err)
		}
	})
}
