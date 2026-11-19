package journald

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Entries as the Docker journald driver writes them (dockerd as root), one
// dockerd line of its own, and a forgery by another process.
const dockerEntries = `{"MESSAGE":"198.51.100.7 - - [19/Nov/2026:10:00:00 +0000] \"GET /.env HTTP/1.1\" 404 153 \"-\" \"curl/8\"","__REALTIME_TIMESTAMP":"1795000000000000","__CURSOR":"c1","_COMM":"dockerd","_UID":"0","SYSLOG_IDENTIFIER":"a1b2c3d4e5f6","CONTAINER_NAME":"shop-web","CONTAINER_ID":"a1b2c3d4e5f6","CONTAINER_ID_FULL":"a1b2c3d4e5f6aaaa","IMAGE_NAME":"nginx:1.27"}
{"MESSAGE":"{\"level\":\"info\"}","__REALTIME_TIMESTAMP":"1795000000000001","__CURSOR":"c2","_COMM":"dockerd","_UID":"0","CONTAINER_NAME":"blog","CONTAINER_ID":"bbbbbbbbbbbb","IMAGE_NAME":"caddy:2"}
{"MESSAGE":"worker 3 up","__REALTIME_TIMESTAMP":"1795000000000002","__CURSOR":"c3","_COMM":"dockerd","_UID":"0","CONTAINER_NAME":"queue","CONTAINER_ID":"cccccccccccc","IMAGE_NAME":"redis:7"}
{"MESSAGE":"API listen on /run/docker.sock","__REALTIME_TIMESTAMP":"1795000000000003","__CURSOR":"c4","_COMM":"dockerd","_UID":"0"}
{"MESSAGE":"198.51.100.9 - - [19/Nov/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"x\"","__REALTIME_TIMESTAMP":"1795000000000004","__CURSOR":"c5","_COMM":"python3","_UID":"1000","CONTAINER_NAME":"shop-web","IMAGE_NAME":"nginx:1.27"}
`

func provision(t *testing.T, cfg string, count func(string, uint64)) (*Source, error) {
	t.Helper()
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(cfg), &n); err != nil {
		t.Fatal(err)
	}
	s := &Source{}
	return s, s.Provision(context.Background(), module.Deps{Name: "containers", Log: slog.Default(), Count: count}, n.Content[0])
}

func TestContainers(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "entries"), []byte(dockerEntries), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "journalctl")
	script := "#!/bin/sh\necho \"$@\" > " + filepath.Join(dir, "args") + "\ncat " + filepath.Join(dir, "entries") + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	counts := map[string]uint64{}
	s, err := provision(t, "journalctl: "+bin+"\ncontainers:\n  - {name: \"shop-*\", tag: nginx}\n  - {image: \"caddy*\", tag: caddy}\n", func(n string, v uint64) { counts[n] += v })
	if err != nil {
		t.Fatal(err)
	}
	var got []model.RawRecord
	_ = s.follow(context.Background(), "", func(r model.RawRecord) bool { got = append(got, r); return true })

	args, _ := os.ReadFile(filepath.Join(dir, "args"))
	if !strings.Contains(string(args), "_COMM=dockerd") {
		t.Fatalf("journalctl args %q", args)
	}
	if len(got) != 2 {
		t.Fatalf("records %+v", got)
	}
	if r := got[0]; r.Tag != "nginx" || r.Meta[model.FieldContainer] != "shop-web" || r.Meta[model.FieldImage] != "nginx:1.27" || r.Meta["container_id"] != "a1b2c3d4e5f6" {
		t.Fatalf("shop-web: %+v", r)
	}
	if r := got[1]; r.Tag != "caddy" || r.Meta[model.FieldContainer] != "blog" {
		t.Fatalf("blog: %+v", r)
	}
	for reason, want := range map[string]uint64{"container_unmatched": 1, "container_untrusted": 1} {
		if n := counts[`warden_source_lines_skipped_total{source="containers",reason="`+reason+`"}`]; n != want {
			t.Errorf("%s = %d, want %d (%v)", reason, n, want, counts)
		}
	}
}

func TestContainersConfig(t *testing.T) {
	for _, tc := range []struct{ cfg, err string }{
		{"containers: [{name: web, tag: nginx}]", ""},
		{"containers: [{image: \"nginx:*\", name: \"shop-*\", tag: nginx}]", ""},
		{"containers: [{tag: nginx}]", "set name or image"},
		{"containers: [{name: web}]", "tag"},
		{"containers: [{name: web, tag: \"Bad Tag\"}]", "tag"},
		{"containers: [{name: \"[\", tag: nginx}]", "bad glob"},
		{"identifiers: [sshd]\ncontainers: [{name: web, tag: nginx}]", "a source of their own"},
		{"kernel: true\ncontainers: [{name: web, tag: nginx}]", "a source of their own"},
	} {
		_, err := provision(t, tc.cfg, nil)
		if (tc.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: %v, want %q", tc.cfg, err, tc.err)
		}
	}
}

// The daemon never reads container logs from the runtime (R7): its unit
// makes the Docker and containerd paths inaccessible, and no daemon code
// names them.
func TestDaemonNeverReadsDocker(t *testing.T) {
	unit, err := os.ReadFile("../../../deploy/systemd/warden.service")
	if err != nil {
		t.Fatal(err)
	}
	var inaccessible string
	for _, l := range strings.Split(string(unit), "\n") {
		if v, ok := strings.CutPrefix(l, "InaccessiblePaths="); ok {
			inaccessible = v
		}
	}
	for _, p := range []string{"-/var/lib/docker", "-/run/docker.sock", "-/run/containerd"} {
		if !strings.Contains(" "+inaccessible+" ", " "+p+" ") {
			t.Errorf("warden.service InaccessiblePaths lacks %s: %q", p, inaccessible)
		}
	}
	// The daemon's code: cmd, internal, modules and pkg.
	for _, dir := range []string{"cmd", "internal", "modules", "pkg"} {
		err = filepath.WalkDir(filepath.Join("../../..", dir), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == "testdata" || d.Name() == "dist") {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, p := range []string{"docker.sock", "/var/lib/docker", "containerd.sock"} {
				if strings.Contains(string(b), p) {
					t.Errorf("%s names %s", path, p)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
