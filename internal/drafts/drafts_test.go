package drafts_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/drafts"
	"github.com/pax-k/warden/internal/replay"
	"github.com/pax-k/warden/internal/store"

	_ "github.com/pax-k/warden/modules/actuator/dryrun"
	_ "github.com/pax-k/warden/modules/detector/pathprobe"
	_ "github.com/pax-k/warden/modules/detector/threshold"
	_ "github.com/pax-k/warden/modules/parser/nginx"
	_ "github.com/pax-k/warden/modules/parser/sshd"
)

func withEngine(t *testing.T, fn func(e *core.Engine)) {
	t.Helper()
	if _, err := os.Stat("testdata/replay.yaml"); err != nil {
		t.Chdir("../..") // rule_files globs are relative to the repository root
	}
	cfg, err := config.Load("testdata/replay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ran := false
	_, err = replay.Run(context.Background(), cfg,
		[]replay.Input{{Path: "testdata/auth.log"}, {Path: "testdata/access.log", Tag: "nginx"}},
		replay.Options{Now: time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC), After: func(_ context.Context, e *core.Engine) error {
			ran = true
			fn(e)
			return nil
		}})
	if err != nil || !ran {
		t.Fatalf("replay: ran=%v err=%v", ran, err)
	}
}

const fastSSH = `
id: ssh-fail-fast
description: Three failed logins in ten minutes
match: {kind: auth.fail}
group_by: src_ip
count: 3
window: 10m
severity: high
propose: {kind: block_ip, ttl: 1h}
`

func TestSimulateAgainstStoredEvents(t *testing.T) {
	withEngine(t, func(e *core.Engine) {
		s := drafts.New(e, "", nil)
		res, err := s.Simulate(context.Background(), fastSSH, 0)
		if err != nil {
			t.Fatal(err)
		}
		if res.Events == 0 || res.Fires == 0 || res.Keys < 2 || res.FirstFire == nil {
			t.Fatalf("simulation saw nothing: %+v", res)
		}
		targets := map[string]string{}
		for _, o := range res.Outcomes {
			targets[o.Target] = string(o.Verdict)
		}
		// replay.yaml: rule proposals up to 24h are automatic; 10.0.0.0/8 is never_touch.
		if targets["198.51.100.23"] != "auto" {
			t.Errorf("the brute-forcing address should be blocked automatically: %v", targets)
		}
		if targets["10.0.0.5"] != "deny" {
			t.Errorf("a never_touch address must be reported as refused: %v", targets)
		}
		if res.WouldBlock == 0 || res.WouldDeny == 0 || res.WouldBlock+res.WouldAsk+res.WouldDeny < len(res.Outcomes) {
			t.Errorf("verdict totals: %+v", res)
		}
		// Simulating changes nothing.
		if n, _ := e.Store().CountDrafts(context.Background(), store.DraftPending); n != 0 {
			t.Errorf("simulate stored a draft")
		}
		for _, r := range e.RuleInfos() {
			if r.ID == "ssh-fail-fast" {
				t.Errorf("simulate loaded the rule")
			}
		}

		// A rule nothing matches fires zero times rather than failing.
		quiet, err := s.Simulate(context.Background(), strings.ReplaceAll(fastSSH, "auth.fail", "auth.nothing"), time.Hour)
		if err != nil || quiet.Fires != 0 {
			t.Fatalf("quiet rule: %+v %v", quiet, err)
		}
	})
}

func TestDraftValidation(t *testing.T) {
	withEngine(t, func(e *core.Engine) {
		s := drafts.New(e, "", nil)
		ctx := context.Background()
		bad := map[string]string{
			"not yaml":            "{{{",
			"two rules":           "- " + strings.ReplaceAll(strings.TrimSpace(fastSSH), "\n", "\n  ") + "\n- {id: second-rule, match: {kind: x}, group_by: src_ip, count: 1, window: 1m}",
			"unsafe id":           strings.Replace(fastSSH, "ssh-fail-fast", "../../etc/passwd", 1),
			"uppercase id":        strings.Replace(fastSSH, "ssh-fail-fast", "SSH", 1),
			"id of a loaded rule": strings.Replace(fastSSH, "ssh-fail-fast", "ssh-bruteforce", 1),
			"matches everything":  strings.Replace(fastSSH, "match: {kind: auth.fail}\n", "", 1),
			"zero count":          strings.Replace(fastSSH, "count: 3", "count: 0", 1),
			"non-block proposal":  strings.Replace(fastSSH, "kind: block_ip", "kind: exec", 1),
			"oversized":           fastSSH + "# " + strings.Repeat("x", 9000),
			"self-labelled":       fastSSH + "labels: {confidence: 3, spoofable: 0}\n",
			"bans a user field":   strings.Replace(fastSSH, "propose: {kind: block_ip, ttl: 1h}", "propose: {kind: block_ip, target: user, ttl: 1h}", 1),
			"groups by user":      strings.Replace(fastSSH, "group_by: src_ip", "group_by: [user, src_ip]", 1),
		}
		for name, y := range bad {
			if _, err := s.Create(ctx, y, "why", "operator"); !errors.Is(err, drafts.ErrInput) {
				t.Errorf("%s: want ErrInput, got %v", name, err)
			}
		}
		if n, _ := e.Store().CountDrafts(ctx, store.DraftPending); n != 0 {
			t.Fatalf("invalid drafts were stored: %d", n)
		}
	})
}

func TestApproveLoadsRuleAndSurvivesRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rules.d")
	var draftID string
	withEngine(t, func(e *core.Engine) {
		ctx := context.Background()
		s := drafts.New(e, dir, nil)
		d, err := s.Create(ctx, fastSSH, "catch faster brute force", "chat:test")
		if err != nil {
			t.Fatal(err)
		}
		draftID = d.ID
		var res drafts.Result
		if d.Status != store.DraftPending || json.Unmarshal(d.Result, &res) != nil || res.Fires == 0 {
			t.Fatalf("stored draft: %+v", d)
		}
		// Stored in canonical form: only fields warden understands survive.
		if strings.Contains(d.YAML, "#") || !strings.Contains(d.YAML, "id: ssh-fail-fast") {
			t.Errorf("draft YAML is not canonical: %q", d.YAML)
		}
		if _, err := s.Create(ctx, fastSSH, "again", "operator"); !errors.Is(err, drafts.ErrInput) {
			t.Errorf("duplicate pending draft: %v", err)
		}
		has := func() bool {
			for _, r := range e.RuleInfos() {
				if r.ID == "ssh-fail-fast" {
					return r.Detector == "approved:ssh-fail-fast" && r.YAML != ""
				}
			}
			return false
		}
		if has() {
			t.Fatal("rule is live before approval")
		}
		got, err := s.Approve(ctx, d.ID)
		if err != nil || got.Status != store.DraftApproved || got.Decided == nil {
			t.Fatalf("approve: %+v %v", got, err)
		}
		if !has() {
			t.Fatal("approved rule is not in the running rule set")
		}
		// Approved drafts start in monitor; only Promote enforces them.
		if mode, _ := e.RuleMode("ssh-fail-fast"); mode != store.ModeMonitor || got.Mode != store.ModeMonitor {
			t.Fatalf("approved draft mode: engine %q, store %q", mode, got.Mode)
		}
		if p, err := s.Promote(ctx, d.ID, store.ModeEnforce); err != nil || p.Mode != store.ModeEnforce {
			t.Fatalf("promote: %+v %v", p, err)
		}
		if mode, _ := e.RuleMode("ssh-fail-fast"); mode != store.ModeEnforce {
			t.Fatalf("after promote: %q", mode)
		}
		if _, err := s.Promote(ctx, d.ID, "yolo"); !errors.Is(err, drafts.ErrInput) {
			t.Errorf("bad mode: %v", err)
		}
		b, err := os.ReadFile(filepath.Join(dir, "ssh-fail-fast.yaml"))
		if err != nil || !strings.Contains(string(b), "id: ssh-fail-fast") {
			t.Fatalf("rule file: %q %v", b, err)
		}
		if _, err := s.Approve(ctx, d.ID); !errors.Is(err, core.ErrConflict) {
			t.Errorf("second approve: %v", err)
		}
		if _, err := s.Reject(ctx, d.ID); !errors.Is(err, core.ErrConflict) {
			t.Errorf("reject after approve: %v", err)
		}
		if _, err := s.Approve(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("approve missing: %v", err)
		}
	})

	// A new process: the approved rule is re-attached from disk; a broken
	// file next to it is skipped, not fatal.
	_ = os.WriteFile(filepath.Join(dir, "broken.yaml"), []byte("{{{"), 0o640)
	_ = os.WriteFile(filepath.Join(dir, "renamed.yaml"), []byte(strings.Replace(fastSSH, "ssh-fail-fast", "other-id", 1)), 0o640)
	withEngine(t, func(e *core.Engine) {
		s := drafts.New(e, dir, nil)
		s.Load(context.Background())
		ids := map[string]bool{}
		for _, r := range e.RuleInfos() {
			ids[r.ID] = true
		}
		if !ids["ssh-fail-fast"] || ids["other-id"] {
			t.Fatalf("after restart: %v", ids)
		}
		// This store has no approved draft for the file (a fresh database,
		// like a file someone placed by hand): it runs in monitor.
		if mode, _ := e.RuleMode("ssh-fail-fast"); mode != store.ModeMonitor {
			t.Fatalf("rule file without a draft: %q", mode)
		}
		_ = draftID
	})
}

func TestRejectAndRetire(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rules.d")
	withEngine(t, func(e *core.Engine) {
		ctx := context.Background()
		s := drafts.New(e, dir, nil)
		d, _ := s.Create(ctx, fastSSH, "x", "operator")
		if got, err := s.Reject(ctx, d.ID); err != nil || got.Status != store.DraftRejected {
			t.Fatalf("reject: %+v %v", got, err)
		}
		if _, err := s.Approve(ctx, d.ID); !errors.Is(err, core.ErrConflict) {
			t.Errorf("approve after reject: %v", err)
		}
		// The id is free again after a rejection.
		d2, err := s.Create(ctx, fastSSH, "second try", "operator")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Approve(ctx, d2.ID); err != nil {
			t.Fatal(err)
		}
		got, err := s.Retire(ctx, d2.ID)
		if err != nil || got.Status != store.DraftRetired {
			t.Fatalf("retire: %+v %v", got, err)
		}
		for _, r := range e.RuleInfos() {
			if r.ID == "ssh-fail-fast" {
				t.Fatal("retired rule is still loaded")
			}
		}
		if _, err := os.Stat(filepath.Join(dir, "ssh-fail-fast.yaml")); !os.IsNotExist(err) {
			t.Fatalf("retired rule file still exists: %v", err)
		}
	})
}
