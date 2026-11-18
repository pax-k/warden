package core

import (
	"context"
	"fmt"
	"testing"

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
	if rows, _ := st.ListActions(ctx, model.ActionDryRun, 10); len(rows) != 1 {
		t.Fatalf("want 1 dryrun action, got %d", len(rows))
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
}
