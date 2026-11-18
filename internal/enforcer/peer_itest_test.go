//go:build linux && itest

package enforcer

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pax-k/warden/modules/actuator/dryrun"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/module"
)

// TestPeerHelper is re-executed as another uid by TestAllowedUIDs; it pings
// the socket named in the environment and exits non-zero on failure.
func TestPeerHelper(t *testing.T) {
	sock := os.Getenv("WARDEN_PEER_SOCKET")
	if sock == "" {
		t.Skip("helper process only")
	}
	if err := (&Client{Path: sock}).Ping(context.Background()); err != nil {
		t.Fatalf("ping refused: %v", err)
	}
}

func TestAllowedUIDs(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root to switch uids")
	}
	dir, err := os.MkdirTemp("/tmp", "wpeer")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o755)
	sock := filepath.Join(dir, "e.sock")

	// The go test binary lives in a root-only directory; copy it somewhere others can run it.
	self := filepath.Join(dir, "helper")
	src, _ := os.Open(os.Args[0])
	dst, _ := os.OpenFile(self, os.O_CREATE|os.O_WRONLY, 0o755)
	_, _ = io.Copy(dst, src)
	src.Close()
	dst.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	act := dryrun.New()
	_ = act.Provision(context.Background(), module.Deps{Log: log, Clock: clock.Real{}}, module.EmptyConfig{})
	local, _ := NewLocal([]module.Actuator{act}, nil, 0, clock.Real{}, log)
	ln, err := Listen(sock, "")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(sock, 0o666) // let any uid reach the socket so only SO_PEERCRED decides
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&Server{Local: local, Log: log, AllowedUIDs: []uint32{4242}}).Serve(ctx, ln)

	var lastOut string
	runAs := func(uid uint32) error {
		cmd := exec.Command(self, "-test.run=^TestPeerHelper$", "-test.count=1")
		cmd.Env = append(os.Environ(), "WARDEN_PEER_SOCKET="+sock)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		out, err := cmd.CombinedOutput()
		lastOut = string(out)
		if err != nil {
			t.Logf("uid %d: %s", uid, out)
		}
		return err
	}
	if err := (&Client{Path: sock}).Ping(ctx); err != nil {
		t.Fatalf("root must always be allowed: %v", err)
	}
	if err := runAs(4242); err != nil {
		t.Fatalf("allowed uid 4242 was refused: %v", err)
	}
	if err := runAs(65534); err == nil {
		t.Fatal("uid 65534 is not in allowed_uids but got through")
	}
	if !strings.Contains(lastOut, "permission denied: uid 65534 not allowed") {
		t.Fatalf("refused client should get a clear error, got: %s", lastOut)
	}
}
