package core

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/pkg/model"
)

const dryrunYAML = `
host: test
parsers: [{module: parser.sshd}]
detectors:
  - module: detector.threshold
    config:
      rules:
        - id: ssh-bruteforce
          match: {kind: auth.fail}
          group_by: src_ip
          count: 3
          window: 10m
          severity: high
          propose: {kind: block_ip}
policy:
  mode: dryrun
  rules:
    - match: {kind: block_ip, by: "rule:*", max_ttl: 24h}
      decide: auto
enforcer:
  actuators: [{module: actuator.dryrun}]
`

// Regression: after a dry-run period, switching to enforce must block an
// attacker that was already seen (and dry-run "handled") before the switch.
func TestDryRunToEnforceReload(t *testing.T) {
	ctx := context.Background()
	e, st, act := newTestEngine(t, dryrunYAML)
	attack := func(minute int) {
		for i := range 3 {
			e.process(ctx, model.RawRecord{Tag: "sshd", Line: fmt.Sprintf(
				"Nov 18 10:%02d:0%d h sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2", minute, i)})
		}
	}

	attack(0)
	// Seed a second, older dry-run decision: without the fix this history
	// would escalate the first enforced ban to 7 days and require approval.
	prev := model.Action{ID: model.NewID(time.Now().Add(-2 * time.Hour)), Kind: model.ActBlockIP, Target: "198.51.100.9",
		TTL: time.Hour, Status: model.ActionDryRun, Created: time.Now().Add(-2 * time.Hour)}
	if err := st.SaveAction(ctx, prev, "seeded", nil); err != nil {
		t.Fatal(err)
	}
	if rows, _ := st.ListActions(ctx, model.ActionDryRun, 10); len(rows) != 2 {
		t.Fatalf("want 2 dryrun actions, got %d", len(rows))
	}

	enforce, err := config.Parse([]byte(dryrunYAML))
	if err != nil {
		t.Fatal(err)
	}
	enforce.Policy.Mode = "enforce"
	e.ReloadPolicy(enforce.Policy)

	attack(30) // past the rule window, so the detector fires again
	if _, ok := act.Active()["198.51.100.9"]; !ok {
		rows, _ := st.ListActions(ctx, "", 10)
		t.Fatalf("attacker not blocked after switching to enforce; actions: %+v", rows)
	}
	// Dry-run history must not escalate the first real ban.
	if rows, _ := st.ListActions(ctx, model.ActionApplied, 1); rows[0].TTL != time.Hour {
		t.Fatalf("first enforced ban should be 1h, got %s", rows[0].TTL)
	}
}
