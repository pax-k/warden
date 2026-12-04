package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const tailEnd = "WARDEN_KIT_BOOTSTRAP_END"

// renderTail runs scripts/render-vpsapps-tail.sh with args.
func renderTail(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("needs /bin/sh")
	}
	script, err := filepath.Abs(filepath.Join(repoRoot, "scripts/render-vpsapps-tail.sh"))
	if err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	cmd := exec.Command("/bin/sh", append([]string{script}, args...)...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return out.String(), errb.String(), code
}

// TestVPSAppsTailRendered checks the committed tail against a fresh render,
// its syntax, and that the heredoc end marker and Virtualizor's {{ }} occur
// only where they must.
func TestVPSAppsTailRendered(t *testing.T) {
	t.Parallel()
	got, stderr, code := renderTail(t)
	if code != 0 {
		t.Fatalf("render exit %d: %s", code, stderr)
	}
	if committed := readRepoFile(t, "deploy/rarecloud/warden-vpsapps-tail.sh"); committed != got {
		t.Fatal("deploy/rarecloud/warden-vpsapps-tail.sh differs from a fresh render: run make vpsapps-tail")
	}
	tail := filepath.Join(repoRoot, "deploy/rarecloud/warden-vpsapps-tail.sh")
	for _, sh := range []string{"/bin/sh", "dash"} {
		path, err := exec.LookPath(sh)
		if err != nil {
			continue // dash is checked where it is installed
		}
		if out, err := exec.Command(path, "-n", tail).CombinedOutput(); err != nil {
			t.Errorf("%s -n: %v\n%s", sh, err, out)
		}
	}
	boot := readRepoFile(t, "deploy/rarecloud/warden-bootstrap.sh")
	if strings.Contains(boot, tailEnd) {
		t.Errorf("warden-bootstrap.sh holds the heredoc end marker %s", tailEnd)
	}
	if n := strings.Count(got, tailEnd); n != 2 {
		t.Errorf("the tail names %s %d times, want 2 (the heredoc and its end)", tailEnd, n)
	}
	for name, s := range map[string]string{"warden-bootstrap.sh": boot, "the tail": got} {
		if strings.Contains(s, "{{") || strings.Contains(s, "}}") {
			t.Errorf("%s holds {{ or }}, which Virtualizor fills", name)
		}
	}
	if !strings.HasPrefix(got, "\n") || !strings.HasSuffix(got, "} || true\n") {
		t.Errorf("the tail must start with an empty line and end with the || true group:\n%s", got)
	}
}

// TestVPSAppsTailRefuses checks the values and keys the render refuses.
func TestVPSAppsTailRefuses(t *testing.T) {
	t.Parallel()
	for _, arg := range []string{
		"WARDEN_WEBHOOK_URL=https://x/'a",
		"WARDEN_WEBHOOK_URL=a\nb",
		"WARDEN_ANTHROPIC_API_KEY=a{{b",
		"WARDEN_ANTHROPIC_API_KEY=a}}b",
		"WARDEN_NOPE=1",
		"PATH=/tmp",
		"WARDEN_WEB",
	} {
		t.Run(arg, func(t *testing.T) {
			t.Parallel()
			out, stderr, code := renderTail(t, arg)
			if code != 2 || out != "" {
				t.Errorf("exit %d with %d bytes out, want 2 and none; stderr %q", code, len(out), stderr)
			}
			if stderr == "" {
				t.Error("no reason given")
			}
		})
	}
}

// runRecipe runs a stand-in vps-apps recipe, which runs under set -eu and
// umask 077, with tail as its last part, on h. It returns the output.
func runRecipe(t *testing.T, h *kitHost, tail string) string {
	t.Helper()
	recipe := filepath.Join(h.dir, "recipe.sh")
	writeFile(t, recipe, "set -eu\numask 077\necho recipe start\nfinish() { :; }\nfinish"+tail+"echo recipe end\n", 0o644)
	cmd := exec.Command("/bin/sh", recipe)
	cmd.Dir = h.dir
	cmd.Env = h.env()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the recipe failed: %v\n%s", err, out)
	}
	if !strings.HasSuffix(string(out), "recipe end\n") {
		t.Fatalf("the recipe stopped early:\n%s", out)
	}
	return string(out)
}

// TestVPSAppsTailRuns runs the rendered tail at the end of a set -eu,
// umask 077 recipe: settings reach the installer byte for byte, a failing
// bootstrap leaves the recipe's exit status 0, and before vps-apps reports
// the kit waits.
func TestVPSAppsTailRuns(t *testing.T) {
	t.Parallel()
	webhook := `https://hooks.example/x?a=1&b=2#frag|$(touch x)\n` + "`touch x`"
	key := `sk-ant-$(touch x)&\\#|; touch x`
	tail, stderr, code := renderTail(t, "WARDEN_WEBHOOK_URL="+webhook, "WARDEN_ANTHROPIC_API_KEY="+key)
	if code != 0 {
		t.Fatalf("render exit %d: %s", code, stderr)
	}

	t.Run("settings stay text", func(t *testing.T) {
		t.Parallel()
		h := newKitHost(t, true)
		h.write(kitStatus, "ready\n")
		runRecipe(t, h, tail)
		if got := h.stubLog("installer"); got != "ran\n" {
			t.Fatalf("installer log %q, want one run\n%s", got, h.read(kitLog))
		}
		if got := h.stubLog("env.WARDEN_WEBHOOK_URL"); got != webhook {
			t.Errorf("webhook URL reached the installer as %q, want %q", got, webhook)
		}
		if got := h.stubLog("env.WARDEN_ANTHROPIC_API_KEY"); got != key {
			t.Errorf("key reached the installer as %q, want %q", got, key)
		}
		if _, err := os.Stat(filepath.Join(h.dir, "x")); err == nil {
			t.Error("a setting ran as a command: x exists")
		}
		if h.exists("usr/local/lib/warden-kit") {
			t.Error("the kit is still there after a good install")
		}
	})

	t.Run("failing bootstrap keeps the recipe green", func(t *testing.T) {
		t.Parallel()
		h := newKitHost(t, true)
		h.write(kitStatus, "ready\n")
		h.downloadFails = true
		runRecipe(t, h, tail)
		if !strings.Contains(h.stubLog("urls"), "/install.sh") {
			t.Fatalf("the bootstrap never tried the download; log:\n%s", h.read(kitLog))
		}
		if !strings.Contains(h.read(kitLog), "warden was NOT installed") {
			t.Errorf("log:\n%s", h.read(kitLog))
		}
		// vps-apps was done at the first run, so no wait wrote the units:
		// the failure sets them up, so warden-kit.service runs it again.
		wantUnits(t, h)
		for rel, want := range map[string]os.FileMode{
			"usr/local/lib/warden-kit":    0o700,
			kitBootstrap:                  0o700,
			"var/lib/warden-kit":          0o755, // the bootstrap's own umask 022
			"etc/warden/init.env":         0o644,
			"var/lib/warden-kit/failures": 0o644,
		} {
			fi, err := os.Stat(h.path(rel))
			if err != nil {
				t.Errorf("%s: %v", rel, err)
				continue
			}
			if got := fi.Mode().Perm(); got != want {
				t.Errorf("%s mode %o, want %o", rel, got, want)
			}
		}
	})

	t.Run("before vps-apps reports, the kit waits", func(t *testing.T) {
		t.Parallel()
		h := newKitHost(t, true)
		runRecipe(t, h, tail)
		wantWait(t, h, 0)
		for _, u := range kitUnits {
			fi, err := os.Stat(h.path("etc/systemd/system/" + u))
			if err != nil || fi.Mode().Perm() != 0o644 {
				t.Errorf("%s: %v, want mode 644", u, err)
			}
		}
	})
}
