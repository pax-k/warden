package enforcer

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pax-k/warden/modules/actuator/dryrun"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func testServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "wen")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	act := dryrun.New()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	_ = act.Provision(context.Background(), module.Deps{Clock: clk, Log: slog.Default()}, module.EmptyConfig{})
	local, err := NewLocal([]module.Actuator{act}, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, 0, clk, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	return &Server{Local: local, Log: slog.Default()}, filepath.Join(dir, "e.sock")
}

func serve(t *testing.T, s *Server, sock string) {
	t.Helper()
	ln, err := Listen(sock, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.Serve(ctx, ln)
}

// A refused peer gets its refusal without the request being decoded, so it
// cannot make the root process allocate.
func TestRefusedPeerNotDecoded(t *testing.T) {
	s, sock := testServer(t)
	var checked atomic.Int32
	s.checkPeer = func(net.Conn, []uint32) error { checked.Add(1); return errors.New("uid 1000 not allowed") }
	serve(t, s, sock)

	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// A request that would decode into millions of receipts.
	big := `{"method":"reconcile","active":[` + strings.Repeat("{},", 20000) + `{}]}`
	go func() { _, _ = c.Write([]byte(big)) }()
	var resp response
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp.Error, "permission denied") || checked.Load() != 1 {
		t.Fatalf("got %+v, checked %d", resp, checked.Load())
	}
}

func TestReconcileCapped(t *testing.T) {
	s, _ := testServer(t)
	resp := s.dispatch(context.Background(), request{Method: "reconcile", Active: make([]model.Receipt, maxReconcile+1)})
	if resp.OK || !strings.Contains(resp.Error, "max") {
		t.Fatalf("oversized reconcile accepted: %+v", resp)
	}
}

func TestDefaultAllowedUIDs(t *testing.T) {
	found := func(string) (*user.User, error) { return &user.User{Uid: "998"}, nil }
	missing := func(string) (*user.User, error) { return nil, user.UnknownUserError("warden") }
	if uids, ok := DefaultAllowedUIDs([]uint32{42}, found); !ok || len(uids) != 1 || uids[0] != 42 {
		t.Fatalf("explicit list must win: %v %v", uids, ok)
	}
	if uids, ok := DefaultAllowedUIDs(nil, found); !ok || len(uids) != 1 || uids[0] != 998 {
		t.Fatalf("daemon user: %v %v", uids, ok)
	}
	if uids, ok := DefaultAllowedUIDs(nil, missing); ok || uids != nil {
		t.Fatalf("no user: %v %v", uids, ok)
	}
}

func TestListenRefusesNonSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "wen")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "e.sock")
	if err := os.WriteFile(path, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path, ""); err == nil {
		t.Fatal("Listen replaced a regular file")
	}
	if b, _ := os.ReadFile(path); string(b) != "keep me" {
		t.Fatal("file was changed")
	}
}

func TestListenPrivilegedRefusesWritableDir(t *testing.T) {
	dir, err := os.MkdirTemp("", "wen")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if ln, err := ListenPrivileged(filepath.Join(dir, "e.sock"), ""); err == nil {
		ln.Close()
		t.Fatal("ListenPrivileged accepted a world-writable directory")
	}
}

// failingListener fails a few Accepts, then reports closed.
type failingListener struct {
	net.Listener
	n atomic.Int32
}

func (f *failingListener) Accept() (net.Conn, error) {
	if f.n.Add(1) <= 3 {
		return nil, errors.New("accept: too many open files")
	}
	return nil, net.ErrClosed
}

func (f *failingListener) Close() error { return nil }

func TestServeRetriesAccept(t *testing.T) {
	s, _ := testServer(t)
	fl := &failingListener{}
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background(), fl) }()
	select {
	case err := <-done:
		if err != nil || fl.n.Load() != 4 {
			t.Fatalf("Serve returned %v after %d accepts", err, fl.n.Load())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
}
