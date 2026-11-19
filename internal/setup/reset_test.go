package setup

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestResetForImage(t *testing.T) {
	h := newHost(t, "Debian")
	// No warden group: writeAtomic chowns to it as root, which a test can't.
	h.file("/etc/group", 0o644, "root:x:0:\n")
	h.file("/etc/warden/warden.yaml", 0o640, "policy: {mode: dryrun, never_touch: [198.51.100.9]}\nenforcer: {actuators: [{module: actuator.dryrun}]}\n")
	h.file("/etc/warden/warden.yaml.bak-20261119T000000Z", 0o600, "old\n")
	h.file("/etc/warden/warden.env", 0o600, "ANTHROPIC_API_KEY=k\nWARDEN_WEB_TOKEN=secret\nWARDEN_WEBHOOK_URL=https://example.test/h\n")
	h.file("/etc/warden/init.env", 0o644, "WARDEN_NEVER_TOUCH=203.0.113.0/24\n")
	h.file("/etc/warden/conf.d/10-office.yaml", 0o644, "policy: {never_touch: [203.0.113.0/24]}\n")
	h.file("/etc/warden/rules.d/mine.yaml", 0o644, "pack: {id: mine}\n")
	for _, f := range []string{"warden.db", "warden.db-wal", "host-id", "rules.d/draft-1.yaml", "intel/kev.json", "dbip-city-lite.mmdb"} {
		h.file(filepath.Join("/var/lib/warden", f), 0o640, "x")
	}

	h.cmds["systemctl is-active warden.service warden-enforcer.service"] = "active\ninactive\n"
	if _, err := ResetForImage(h.sys(), "/etc/warden/warden.yaml"); err == nil || !strings.Contains(err.Error(), "warden.service running") {
		t.Fatalf("running daemon: err %v", err)
	}
	if !h.sys().exists("/etc/warden/warden.yaml") {
		t.Fatal("a refused reset removed something")
	}
	user := h.sys()
	user.UID = 1000
	if _, err := ResetForImage(user, "/etc/warden/warden.yaml"); err == nil {
		t.Fatal("reset ran without root")
	}

	h.cmds["systemctl is-active warden.service warden-enforcer.service"] = "inactive\ninactive\n"
	h.file("/usr/bin/systemctl", 0o755, "")
	h.cmds["systemctl enable warden-firstboot.service"] = ""
	removed, err := ResetForImage(h.sys(), "/etc/warden/warden.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"/etc/warden/warden.yaml", "/etc/warden/warden.yaml.bak-20261119T000000Z",
		"/var/lib/warden/warden.db", "/var/lib/warden/warden.db-wal", "/var/lib/warden/host-id"} {
		if h.sys().exists(gone) {
			t.Errorf("%s survived", gone)
		}
		if !slices.Contains(removed, gone) {
			t.Errorf("%s not reported as removed: %v", gone, removed)
		}
	}
	for _, kept := range []string{"/etc/warden/init.env", "/etc/warden/conf.d/10-office.yaml", "/etc/warden/rules.d/mine.yaml",
		"/var/lib/warden/intel/kev.json", "/var/lib/warden/dbip-city-lite.mmdb", "/var/lib/warden/rules.d/draft-1.yaml"} {
		if !h.sys().exists(kept) {
			t.Errorf("%s was removed", kept)
		}
	}
	env, _ := os.ReadFile(filepath.Join(h.root, "/etc/warden/warden.env"))
	if string(env) != "ANTHROPIC_API_KEY=k\nWARDEN_WEBHOOK_URL=https://example.test/h\n" {
		t.Errorf("warden.env after reset: %q", env)
	}
	// Again: nothing left to remove, no error.
	if again, err := ResetForImage(h.sys(), "/etc/warden/warden.yaml"); err != nil || len(again) != 0 {
		t.Errorf("second reset: %v %v", again, err)
	}
}
