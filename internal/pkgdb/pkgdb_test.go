package pkgdb

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, root, name, body string, mtime time.Time) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if !mtime.IsZero() {
		os.Chtimes(p, mtime, mtime)
	}
}

func TestDpkg(t *testing.T) {
	root := t.TempDir()
	up := time.Date(2026, 11, 18, 10, 2, 3, 0, time.UTC)
	write(t, root, "/var/lib/dpkg/info/nginx.list", "/.\n/usr\n/usr/sbin\n/usr/sbin/nginx\n", up)
	write(t, root, "/var/lib/dpkg/info/libc-bin:amd64.list", "/usr/bin/ldd\n/sbin/ldconfig\n", up.Add(-48*time.Hour))
	write(t, root, "/var/lib/dpkg/status", `Package: nginx
Status: install ok installed
Version: 1.22.1-9+deb12u2

Package: libc-bin
Status: install ok installed
Architecture: amd64
Version: 2.36-9+deb12u10

Package: gone
Status: deinstall ok config-files
Version: 1.0
`, time.Time{})
	write(t, root, "/var/log/dpkg.log.1", "2026-11-01 09:00:00 upgrade nginx:amd64 1.22.1-9 1.22.1-9+deb12u1\n", time.Time{})
	write(t, root, "/var/log/dpkg.log", "2026-11-18 10:02:03 status installed nginx:amd64 1.22.1-9+deb12u2\n"+
		"2026-11-18 10:02:03 upgrade nginx:amd64 1.22.1-9+deb12u1 1.22.1-9+deb12u2\n"+
		"2026-11-18 10:02:05 upgrade libc-bin:amd64 2.36-9+deb12u9 2.36-9+deb12u10\ngarbage line\n", time.Time{})
	d := &DB{Root: root, Loc: time.UTC}
	got, err := d.Owners(context.Background(), []string{"/usr/sbin/nginx", "/usr/sbin/ldconfig", "/opt/app/bin/java"})
	if err != nil {
		t.Fatal(err)
	}
	if n := got["/usr/sbin/nginx"]; n.Package != "nginx" || n.Version != "1.22.1-9+deb12u2" || !n.Installed.Equal(up) {
		t.Fatalf("nginx: %+v", n)
	}
	if l := got["/usr/sbin/ldconfig"]; l.Package != "libc-bin" || l.Version != "2.36-9+deb12u10" {
		t.Fatalf("merged /usr alias: %+v", l)
	}
	if _, ok := got["/opt/app/bin/java"]; ok {
		t.Fatal("an unowned file has an owner")
	}
	for _, tt := range []struct {
		at   time.Time
		want string
		ok   bool
	}{
		{time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), "1.22.1-9", true},          // before both upgrades
		{time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC), "1.22.1-9+deb12u1", true}, // between
		{time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC), "", false},                // after
	} {
		if v, ok := d.VersionAt("nginx", tt.at); v != tt.want || ok != tt.ok {
			t.Errorf("VersionAt(%s) = %q %v, want %q %v", tt.at, v, ok, tt.want, tt.ok)
		}
	}
}

func TestRPM(t *testing.T) {
	d := &DB{Root: t.TempDir(), RPM: func(_ context.Context, args ...string) ([]byte, error) {
		switch args[len(args)-1] {
		case "/usr/sbin/nginx":
			return []byte("nginx\t1.20.1-14.el9\t1763460000\n"), nil
		case "/usr/bin/broken":
			return nil, errors.New("timeout")
		}
		return []byte("file /opt/x is not owned by any package\n"), nil
	}}
	got, err := d.Owners(context.Background(), []string{"/usr/sbin/nginx", "/opt/x"})
	if err != nil || got["/usr/sbin/nginx"].Version != "1.20.1-14.el9" || got["/usr/sbin/nginx"].Installed.Unix() != 1763460000 || len(got) != 1 {
		t.Fatalf("rpm: %+v %v", got, err)
	}
	if _, err := d.Owners(context.Background(), []string{"/usr/bin/broken"}); err == nil || !strings.Contains(err.Error(), "rpm -qf") {
		t.Fatalf("rpm failure: %v", err)
	}
}

func TestLimitWriter(t *testing.T) {
	var b strings.Builder
	w := &limitWriter{w: &b, n: 5}
	w.Write([]byte("abc"))
	if n, err := w.Write([]byte("defgh")); n != 5 || err != nil || b.String() != "abcde" {
		t.Fatalf("%d %v %q", n, err, b.String())
	}
}
