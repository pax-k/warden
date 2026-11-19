package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// repoRoot is the repository root, two levels above this package.
const repoRoot = "../.."

// releaseFacts reads release-facts.env: plain KEY=value or KEY="a b" lines.
func releaseFacts(t *testing.T) map[string]string {
	t.Helper()
	f, err := os.Open(filepath.Join(repoRoot, "release-facts.env"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	facts := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("release-facts.env: not KEY=value: %q", line)
		}
		facts[k] = strings.Trim(v, `"`)
	}
	for _, k := range []string{"WARDEN_REPO", "WARDEN_ARCHES", "WARDEN_LAB_DISTROS"} {
		if facts[k] == "" {
			t.Fatalf("release-facts.env: %s is missing", k)
		}
	}
	return facts
}

func readRepoFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// shellValue returns the value of the first `NAME=value` line in a script.
func shellValue(t *testing.T, script, file, name string) string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^\s*(?:export\s+)?` + name + `=("[^"]*"|\S*)`)
	m := re.FindStringSubmatch(script)
	if m == nil {
		t.Fatalf("%s: no %s= line", file, name)
	}
	return strings.Trim(m[1], `"`)
}

// TestReleaseFacts checks that the files which can't read release-facts.env
// repeat its values exactly.
func TestReleaseFacts(t *testing.T) {
	facts := releaseFacts(t)
	arches := strings.Fields(facts["WARDEN_ARCHES"])

	var gr struct {
		Builds []struct {
			Goarch []string `yaml:"goarch"`
		} `yaml:"builds"`
		Nfpms []struct {
			Homepage string `yaml:"homepage"`
		} `yaml:"nfpms"`
	}
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".goreleaser.yaml")), &gr); err != nil {
		t.Fatal(err)
	}
	if len(gr.Builds) == 0 {
		t.Fatal(".goreleaser.yaml: no builds")
	}
	for i, b := range gr.Builds {
		if !slices.Equal(b.Goarch, arches) {
			t.Errorf(".goreleaser.yaml builds[%d].goarch = %v, release-facts.env says %v", i, b.Goarch, arches)
		}
	}
	for i, n := range gr.Nfpms {
		if want := "https://github.com/" + facts["WARDEN_REPO"]; n.Homepage != want {
			t.Errorf(".goreleaser.yaml nfpms[%d].homepage = %q, want %q", i, n.Homepage, want)
		}
	}

	install := readRepoFile(t, "scripts/install.sh")
	if got := strings.Fields(shellValue(t, install, "install.sh", "ARCHES")); !slices.Equal(got, arches) {
		t.Errorf("install.sh ARCHES = %v, release-facts.env says %v", got, arches)
	}
	if got := shellValue(t, install, "install.sh", "DEFAULT_REPO"); got != facts["WARDEN_REPO"] {
		t.Errorf("install.sh DEFAULT_REPO = %q, release-facts.env says %q", got, facts["WARDEN_REPO"])
	}

	for _, f := range []string{"deploy/rarecloud/warden-bootstrap.sh", "deploy/rarecloud/cloud-init.yaml"} {
		s := readRepoFile(t, f)
		if got := shellValue(t, s, f, "WARDEN_REPO"); got != facts["WARDEN_REPO"] {
			t.Errorf("%s WARDEN_REPO = %q, release-facts.env says %q", f, got, facts["WARDEN_REPO"])
		}
		if strings.Contains(s, "github.com/"+facts["WARDEN_REPO"]) {
			t.Errorf("%s spells out the repository in a URL; use ${WARDEN_REPO}", f)
		}
	}

	for _, d := range strings.Fields(facts["WARDEN_LAB_DISTROS"]) {
		if _, err := os.Stat(filepath.Join(repoRoot, "deploy/vm/images", d+".yaml")); err != nil {
			t.Errorf("lab distro %s has no image file: %v", d, err)
		}
	}
}

// TestActionsPinnedBySHA fails on any workflow step that uses an action by
// tag or branch instead of a full commit SHA.
func TestActionsPinnedBySHA(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(repoRoot, ".github/workflows/*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows: %v", err)
	}
	uses := regexp.MustCompile(`(?m)^\s*-?\s*uses:\s*(\S+)`)
	pinned := regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range uses.FindAllStringSubmatch(string(b), -1) {
			if strings.HasPrefix(m[1], "./") {
				continue // a local action is part of this repository
			}
			if !pinned.MatchString(m[1]) {
				t.Errorf("%s: %s is not pinned by a commit SHA", filepath.Base(f), m[1])
			}
		}
	}
}

// TestInstallScriptRepo runs scripts/install.sh with stub system tools and
// checks the cosign identity it expects, for the default repository and for a
// fork set with WARDEN_REPO, and that it refuses a malformed repository and an
// architecture outside the release list.
func TestInstallScriptRepo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX sh")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	script, err := filepath.Abs(filepath.Join(repoRoot, "scripts/install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	facts := releaseFacts(t)

	cases := []struct {
		name       string
		repo       string // WARDEN_REPO, empty for the default
		args       []string
		machine    string // uname -m
		wantSigner string // the --certificate-identity-regexp passed to cosign
		wantErr    string
	}{
		{name: "default", machine: "x86_64",
			wantSigner: `^https://github\.com/` + regexp.QuoteMeta(facts["WARDEN_REPO"]) + `/\.github/workflows/release\.yml@refs/tags/v`},
		{name: "fork", repo: "example-org/warden.fork", machine: "aarch64",
			wantSigner: `^https://github\.com/example-org/warden\.fork/\.github/workflows/release\.yml@refs/tags/v`},
		{name: "not owner/name", repo: "evil", machine: "x86_64", wantErr: "WARDEN_REPO must be owner/name"},
		{name: "extra path", repo: "a/b/c", machine: "x86_64", wantErr: "WARDEN_REPO must be owner/name"},
		{name: "regexp chars", repo: "a/b.*", machine: "x86_64", wantErr: "WARDEN_REPO must be owner/name"},
		{name: "unknown arch", machine: "riscv64", wantErr: "releases exist for " + facts["WARDEN_ARCHES"]},
		// --uninstall never uses the repository, so a bad one must not block it.
		{name: "uninstall ignores repo", repo: "evil", machine: "x86_64", args: []string{"--uninstall"}, wantErr: "warden is not installed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			assets := filepath.Join(dir, "assets")
			for _, d := range []string{bin, assets} {
				if err := os.Mkdir(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			arch := map[string]string{"x86_64": "amd64", "aarch64": "arm64"}[tc.machine]
			pkg := "warden_9.9.9_linux_" + arch + ".deb"
			body := []byte("not really a package")
			sum := sha256.Sum256(body)
			writeFile(t, filepath.Join(assets, pkg), string(body), 0o644)
			writeFile(t, filepath.Join(assets, "checksums.txt"), hex.EncodeToString(sum[:])+"  "+pkg+"\n", 0o644)
			writeFile(t, filepath.Join(assets, "checksums.txt.sigstore.json"), "{}", 0o644)

			stubs := map[string]string{
				"uname":   `case "$1" in -s) echo Linux ;; -m) echo ` + tc.machine + ` ;; esac`,
				"id":      `echo 0`,
				"dpkg":    `exit 0`,
				"apt-get": `echo "$@" >> "$STUB_LOG.apt"`,
				// curl -fsSL --retry 3 -o DEST URL: serve the file named like the URL's last element.
				"curl":   `while [ $# -gt 0 ]; do case "$1" in -o) dest=$2; shift ;; http*) url=$1 ;; esac; shift; done; echo "$url" >> "$STUB_LOG.urls"; cp "$STUB_ASSETS/${url##*/}" "$dest"`,
				"cosign": `echo "$@" >> "$STUB_LOG.cosign"`,
			}
			for name, body := range stubs {
				writeFile(t, filepath.Join(bin, name), "#!/bin/sh\n"+body+"\n", 0o755)
			}

			cmd := exec.Command(sh, append([]string{script}, tc.args...)...)
			cmd.Env = []string{
				"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
				"STUB_ASSETS=" + assets,
				"STUB_LOG=" + filepath.Join(dir, "log"),
				"WARDEN_VERSION=9.9.9",
				"WARDEN_FORMAT=deb",
				"TMPDIR=" + dir,
			}
			if tc.repo != "" {
				cmd.Env = append(cmd.Env, "WARDEN_REPO="+tc.repo)
			}
			out, err := cmd.CombinedOutput()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(string(out), tc.wantErr) {
					t.Fatalf("want failure with %q, got err=%v\n%s", tc.wantErr, err, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("install.sh: %v\n%s", err, out)
			}
			cosign := readLog(t, filepath.Join(dir, "log.cosign"))
			if !strings.Contains(cosign, "--certificate-identity-regexp "+tc.wantSigner+" ") {
				t.Errorf("cosign args:\n%s\nwant identity %s", cosign, tc.wantSigner)
			}
			repo := tc.repo
			if repo == "" {
				repo = facts["WARDEN_REPO"]
			}
			urls := readLog(t, filepath.Join(dir, "log.urls"))
			if want := "https://github.com/" + repo + "/releases/download/v9.9.9/" + pkg; !strings.Contains(urls, want) {
				t.Errorf("downloads:\n%s\nwant %s", urls, want)
			}
			if apt := readLog(t, filepath.Join(dir, "log.apt")); !strings.Contains(apt, pkg) {
				t.Errorf("apt-get was not asked to install %s: %q", pkg, apt)
			}
		})
	}
}

func writeFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("stub log %s: %v", filepath.Base(path), err)
	}
	return string(b)
}
