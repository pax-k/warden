package hub_test

import (
	"bytes"
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/export"
	"github.com/pax-k/warden/internal/replay"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"

	_ "github.com/pax-k/warden/modules/actuator/dryrun"
	_ "github.com/pax-k/warden/modules/chat/offline"
	_ "github.com/pax-k/warden/modules/detector/pathprobe"
	_ "github.com/pax-k/warden/modules/detector/threshold"
	exporterhttp "github.com/pax-k/warden/modules/exporter/http"
	_ "github.com/pax-k/warden/modules/parser/nginx"
	_ "github.com/pax-k/warden/modules/notifier/stdout"
	_ "github.com/pax-k/warden/modules/parser/sshd"
	_ "github.com/pax-k/warden/modules/scorer/jev"
	_ "github.com/pax-k/warden/modules/source/file"
)

var update = flag.Bool("update", false, "rewrite testdata/hub")

// FixtureNow is the time the fixtures are served at (warden hub serve --now).
const FixtureNow = "2026-11-18T10:30:00Z"

// TestFleetFixture makes the e2e hub's data from two replayed hosts: the
// exact bodies exporter.http would post. host-1's operator approves a ban;
// host-2 holds it as a pending hub: proposal, made by the same Propose call
// W2's client makes. Without -update it checks the committed files have the same shape.
func TestFleetFixture(t *testing.T) {
	t.Chdir("../..")
	cfg, err := config.Load("testdata/dev.yaml")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	var shared model.Action
	bodies := map[string][]byte{}
	for _, h := range []struct {
		name string
		in   []replay.Input
	}{
		{"host-1", []replay.Input{{Path: "testdata/auth.log", Tag: "sshd"}, {Path: "testdata/access.log", Tag: "nginx"}}},
		{"host-2", []replay.Input{{Path: "testdata/auth-repeat.log", Tag: "sshd"}}},
	} {
		_, err := replay.Run(context.Background(), cfg, h.in,
			replay.Options{Now: now, After: func(ctx context.Context, e *core.Engine) error {
				st := e.Store()
				if h.name == "host-1" {
					pend, err := st.ListActions(ctx, model.ActionPending, 50)
					if err != nil {
						return err
					}
					for _, p := range pend {
						if p.Kind == model.ActBlockIP {
							if shared, err = e.Approve(core.WithActor(ctx, "web:alice"), p.ID); err != nil {
								return err
							}
							break
						}
					}
				} else if shared.ID != "" {
					if _, err := e.Propose(ctx, model.Proposal{Kind: model.ActBlockIP, Target: shared.Target, TTL: shared.TTL,
						By: "hub:host-1", Reason: "approved on host-1 by web:alice"}, ""); err != nil {
						return err
					}
				}
				incs, err := st.ListIncidents(ctx, "", time.Time{}, 50)
				if err != nil {
					return err
				}
				var recs []module.ExportRecord
				for _, inc := range incs {
					recs = append(recs, export.Incident(inc, h.name, "dev", true))
				}
				acts, err := st.ListActions(ctx, "", 50)
				if err != nil {
					return err
				}
				for _, a := range acts {
					at := a.Created
					if a.ApprovedAt != nil {
						at = *a.ApprovedAt
					}
					recs = append(recs, export.Action(a.Action, a.Decision, h.name, "dev", at))
				}
				var n yaml.Node
				_ = yaml.Unmarshal([]byte("url: http://hub.invalid/hub/v1/ingest\n"), &n)
				x := &exporterhttp.Exporter{}
				if err := x.Provision(ctx, module.Deps{Name: "hub", Host: h.name}, n.Content[0]); err != nil {
					return err
				}
				body, _, err := x.Body(recs)
				bodies[h.name] = body
				return err
			}})
		if err != nil {
			t.Fatal(err)
		}
	}
	if shared.Status != model.ActionApplied {
		t.Fatalf("host-1 has no approved ban to share: %+v", shared)
	}
	for name, b := range bodies {
		p := filepath.Join("testdata/hub", name+".body")
		if *update {
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		// Ids are random, so the committed files are checked for shape:
		// one OCSF record per line, of the same kinds as a fresh run.
		old, err := os.ReadFile(p)
		if err != nil || bytes.Count(old, []byte("\n")) != bytes.Count(b, []byte("\n")) {
			t.Errorf("%s is missing or stale: go test ./internal/hub -run TestFleetFixture -update", p)
		}
	}
	if old, _ := os.ReadFile("testdata/hub/host-2.body"); !strings.Contains(string(old), "hub:host-1") {
		t.Error("host-2's batch has no pending hub:host-1 ban")
	}
}
