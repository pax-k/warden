package integrations

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/enforcer"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/modules/actuator/dryrun"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"

	_ "github.com/pax-k/warden/modules/parser/sshd"
)

const cfgYAML = `
host: test
parsers: [{module: parser.sshd}]
policy:
  mode: enforce
  default: auto
  rules:
    - match: {kind: block_ip, by: "soar:trusted-soar"}
      decide: auto
enforcer:
  actuators: [{module: actuator.dryrun}]
`

func engine(t *testing.T) (*core.Engine, *store.Store) {
	t.Helper()
	cfg, err := config.Parse([]byte(cfgYAML))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"), store.Options{Lossless: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	act := dryrun.New()
	_ = act.Provision(context.Background(), module.Deps{Log: slog.Default(), Clock: clock.Real{}}, module.EmptyConfig{})
	enf, _ := enforcer.NewLocal([]module.Actuator{act}, cfg.NeverTouch(), 0, clock.Real{}, slog.Default())
	e, err := core.New(context.Background(), cfg, core.Options{Store: st, Enforcer: enf, Sources: []core.NamedSource{}})
	if err != nil {
		t.Fatal(err)
	}
	return e, st
}

func do(t *testing.T, h http.Handler, method, path, key string, body any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, bytes.NewReader(b))
	if key != "" {
		req.Header.Set("X-Api-Key", key)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestIntegrationAPI(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e, st := engine(t)
	go e.Run(ctx)
	time.Sleep(100 * time.Millisecond)
	h := New(e, slog.Default()).Handler()

	soar, _, err := e.CreateKey(ctx, "soar-x", []string{core.ScopeProposalsWrite})
	if err != nil {
		t.Fatal(err)
	}
	trusted, _, _ := e.CreateKey(ctx, "trusted-soar", []string{core.ScopeProposalsWrite})
	edr, _, _ := e.CreateKey(ctx, "edr", []string{core.ScopeFindingsWrite})
	if _, _, err := e.CreateKey(ctx, "edr", []string{core.ScopeFindingsWrite}); err == nil {
		t.Fatal("a key name must not be reused")
	}
	if _, _, err := e.CreateKey(ctx, "x", []string{"admin"}); err == nil {
		t.Fatal("unknown scope accepted")
	}
	p := func(ip string) map[string]any {
		return map[string]any{"kind": "block_ip", "target": ip, "ttl": "2h", "reason": "SOAR playbook 12"}
	}

	if code, _ := do(t, h, "POST", "/v1/proposals", "", p("198.51.100.1")); code != 401 {
		t.Fatalf("no key: %d", code)
	}
	if code, _ := do(t, h, "POST", "/v1/proposals", "wk_nope", p("198.51.100.1")); code != 401 {
		t.Fatalf("unknown key: %d", code)
	}
	if code, _ := do(t, h, "POST", "/v1/proposals", edr, p("198.51.100.1")); code != 403 {
		t.Fatalf("wrong scope: %d", code)
	}
	// default: auto, but a soar: proposal without a rule naming it waits.
	code, out := do(t, h, "POST", "/v1/proposals", soar, p("198.51.100.2"))
	if code != 202 || out["status"] != "pending" {
		t.Fatalf("soar proposal: %d %v", code, out)
	}
	// A rule with by: soar:trusted-soar lets that key's proposals run.
	if code, out := do(t, h, "POST", "/v1/proposals", trusted, p("198.51.100.3")); code != 202 || out["status"] != "applied" {
		t.Fatalf("named soar proposal: %d %v", code, out)
	}
	if code, _ := do(t, h, "POST", "/v1/proposals", soar, map[string]any{"kind": "block_set", "target": "x", "ttl": "1h"}); code != 400 {
		t.Fatalf("block_set from a key: %d", code)
	}
	if code, _ := do(t, h, "POST", "/v1/proposals", soar, map[string]any{"kind": "block_ip", "target": "198.51.100.9", "ttl": "1h", "approve": true}); code != 400 {
		t.Fatalf("unknown fields must be refused: %d", code)
	}
	if code, _ := do(t, h, "POST", "/v1/proposals", soar, p("127.0.0.1")); code == 202 {
		// loopback goes through policy and is denied, never applied
		rows, _ := st.ActionsFor(ctx, model.ActBlockIP, "127.0.0.1", model.ActionApplied)
		if len(rows) != 0 {
			t.Fatal("loopback applied")
		}
	}

	// A finding becomes an event the pipeline stores.
	if code, out := do(t, h, "POST", "/v1/findings", edr, map[string]any{"title": "Suspicious shell from nginx worker", "severity": "high", "src_ip": "198.51.100.77", "host": "web1", "ref": "EDR-123"}); code != 202 {
		t.Fatalf("finding: %d %v", code, out)
	}
	if code, _ := do(t, h, "POST", "/v1/findings", edr, map[string]any{"title": "x", "severity": "urgent"}); code != 400 {
		t.Fatalf("bad severity: %d", code)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		st.Flush()
		evs, _ := st.QueryEvents(ctx, module.EventQuery{SrcIP: "198.51.100.77", Limit: 5})
		if len(evs) == 1 && evs[0].Kind == core.KindIntegrationFinding && evs[0].Source == "integration:edr" && evs[0].Fields["title"] == "Suspicious shell from nginx worker" && evs[0].Fields["ref"] == "EDR-123" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("finding not stored as an event: %+v", evs)
		}
		time.Sleep(50 * time.Millisecond)
	}

	keys, _ := e.ListKeys(ctx)
	uses := map[string]int{}
	for _, k := range keys {
		uses[k.Name] = k.Uses
	}
	if uses["soar-x"] < 3 || uses["edr"] < 2 {
		t.Fatalf("key uses not recorded: %v", uses)
	}
	// Revoked: refused at once.
	if err := e.RevokeKey(ctx, "soar-x"); err != nil {
		t.Fatal(err)
	}
	if code, _ := do(t, h, "POST", "/v1/proposals", soar, p("198.51.100.4")); code != 401 {
		t.Fatalf("revoked key: %d", code)
	}
}

func TestRateLimit(t *testing.T) {
	e, _ := engine(t)
	s := New(e, slog.Default())
	now := time.Now()
	s.now = func() time.Time { return now }
	n := 0
	for s.allow("k") {
		n++
	}
	if n != burst {
		t.Fatalf("burst %d", n)
	}
	now = now.Add(time.Second)
	if !s.allow("k") {
		t.Fatal("tokens did not refill")
	}
}
