package enforcer

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// One JSON request and one JSON response per connection.
type request struct {
	Method  string          `json:"method"` // apply | revert | reconcile | ping
	Action  *model.Action   `json:"action,omitempty"`
	Receipt *model.Receipt  `json:"receipt,omitempty"`
	Active  []model.Receipt `json:"active,omitempty"`
}

type response struct {
	OK      bool           `json:"ok"`
	Error   string         `json:"error,omitempty"`
	Receipt *model.Receipt `json:"receipt,omitempty"`
	// Epoch identifies this enforcer process (ping only). A new value tells
	// the daemon the enforcer restarted and needs a reconcile.
	Epoch string `json:"epoch,omitempty"`
}

// maxRequest fits the largest feed sets the default caps allow (block_set
// and reconcile carry prefixes).
const maxRequest = 32 << 20

// maxConcurrent requests are decoded and served at once. Decoding a request
// can cost far more memory than its size, so a burst must not multiply it.
const maxConcurrent = 2

// maxReconcile caps the receipts in one reconcile: every active ban plus
// every feed set fits well below it.
const maxReconcile = 1_000_000

// refusedDrain is how much of a refused peer's request is read before the
// refusal is sent, so a normal-sized client sees the refusal rather than a
// broken pipe. Nothing from a refused peer is decoded.
const refusedDrain = 64 << 10

// DefaultDaemonUser is the account whose uid the enforcer accepts (besides
// root) when allowed_uids is empty.
const DefaultDaemonUser = "warden"

// Server exposes a Local enforcer on a unix socket.
type Server struct {
	Local       *Local
	Log         *slog.Logger
	AllowedUIDs []uint32 // in addition to root; empty = rely on socket permissions

	checkPeer func(net.Conn, []uint32) error // tests replace it
	epoch     string
}

// processEpoch is fixed for the life of this process.
var processEpoch = strconv.FormatInt(time.Now().UnixNano(), 36)

// DefaultAllowedUIDs returns the uids the enforcer accepts besides root. An
// explicit list wins. Otherwise it is the daemon user's uid, so being in the
// socket's group alone is not enough. ok is false when neither is available
// and the enforcer falls back to the socket's permissions.
func DefaultAllowedUIDs(explicit []uint32, lookup func(string) (*user.User, error)) (uids []uint32, ok bool) {
	if len(explicit) > 0 {
		return explicit, true
	}
	u, err := lookup(DefaultDaemonUser)
	if err != nil {
		return nil, false
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, false
	}
	return []uint32{uint32(uid)}, true
}

// Listen creates the socket with mode 0660 and the given group (optional).
// The daemon uses it for its ctl socket, in a directory it owns.
func Listen(path, group string) (net.Listener, error) {
	return listen(path, group, false)
}

// ListenPrivileged is Listen for the root enforcer. The socket's directory
// must be owned by root and not writable by group or others: chmod and chown
// on the path would otherwise follow a symlink someone swapped in.
func ListenPrivileged(path, group string) (net.Listener, error) {
	return listen(path, group, true)
}

func listen(path, group string, rootDir bool) (net.Listener, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if rootDir {
		if err := checkRootDir(dir); err != nil {
			return nil, err
		}
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket; refusing to replace it", path)
		}
		_ = os.Remove(path)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Listener, error) { ln.Close(); return nil, err }
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSocket == 0 {
		return fail(fmt.Errorf("%s was replaced after bind", path))
	}
	if err := os.Chmod(path, 0o660); err != nil {
		return fail(err)
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			return fail(fmt.Errorf("socket group %q: %w", group, err))
		}
		gid, _ := strconv.Atoi(g.Gid)
		if err := os.Lchown(path, -1, gid); err != nil {
			return fail(err)
		}
	}
	return ln, nil
}

// Serve accepts connections until ctx is done. A failing Accept (too many
// open files, for example) is retried with backoff rather than stopping the
// enforcer.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() { <-ctx.Done(); ln.Close() }()
	sem := make(chan struct{}, maxConcurrent)
	var backoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			s.Log.Warn("accept failed; retrying", "err", err, "backoff", backoff)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(backoff):
			}
			continue
		}
		backoff = 0
		go s.handle(ctx, c, sem)
	}
}

func (s *Server) handle(ctx context.Context, c net.Conn, sem chan struct{}) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	check := s.checkPeer
	if check == nil {
		check = checkPeer
	}
	// The peer is checked before anything is decoded: a refused peer must not
	// be able to make the root process allocate.
	if err := check(c, s.AllowedUIDs); err != nil {
		s.Log.Warn("rejected peer", "err", err)
		// A client writes its whole request at once; a short wait is enough.
		_ = c.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		_, _ = io.CopyN(io.Discard, c, refusedDrain)
		_ = json.NewEncoder(c).Encode(response{Error: "permission denied: " + err.Error()})
		return
	}
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return
	}
	var req request
	dec := json.NewDecoder(bufio.NewReader(&limitedReader{c, maxRequest}))
	decErr := dec.Decode(&req)
	resp := response{}
	if err := decErr; err != nil {
		resp.Error = "bad request: " + err.Error()
	} else {
		resp = s.dispatch(ctx, req)
	}
	_ = json.NewEncoder(c).Encode(resp)
}

func (s *Server) dispatch(ctx context.Context, req request) response {
	switch req.Method {
	case "ping":
		epoch := s.epoch
		if epoch == "" {
			epoch = processEpoch
		}
		return response{OK: true, Epoch: epoch}
	case "apply":
		if req.Action == nil {
			return response{Error: "missing action"}
		}
		r, err := s.Local.Apply(ctx, *req.Action)
		if err != nil {
			return response{Error: err.Error()}
		}
		return response{OK: true, Receipt: &r}
	case "revert":
		if req.Receipt == nil {
			return response{Error: "missing receipt"}
		}
		if err := s.Local.Revert(ctx, *req.Receipt); err != nil {
			return response{Error: err.Error()}
		}
		return response{OK: true}
	case "reconcile":
		if len(req.Active) > maxReconcile {
			return response{Error: fmt.Sprintf("%v: reconcile with %d receipts (max %d)", ErrRefused, len(req.Active), maxReconcile)}
		}
		if err := s.Local.Reconcile(ctx, req.Active); err != nil {
			return response{Error: err.Error()}
		}
		return response{OK: true}
	}
	return response{Error: "unknown method"}
}

type limitedReader struct {
	c net.Conn
	n int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errors.New("request too large")
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.c.Read(p)
	l.n -= int64(n)
	return n, err
}

// ErrUnreachable means the enforcer could not be reached (not running, socket
// missing, connection broken). The action was not judged; retrying may work.
var ErrUnreachable = errors.New("enforcer unreachable")

// Client talks to a Server.
type Client struct {
	Path    string
	Timeout time.Duration
}

func (c *Client) call(ctx context.Context, req request) (response, error) {
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.Path)
	if err != nil {
		return response{}, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return response{}, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	var resp response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return response{}, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	if !resp.OK {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

func (c *Client) Ping(ctx context.Context) error {
	_, err := c.Epoch(ctx)
	return err
}

// Epoch pings the enforcer and returns its process epoch ("" from an older
// enforcer).
func (c *Client) Epoch(ctx context.Context) (string, error) {
	resp, err := c.call(ctx, request{Method: "ping"})
	return resp.Epoch, err
}

func (c *Client) Apply(ctx context.Context, a model.Action) (model.Receipt, error) {
	resp, err := c.call(ctx, request{Method: "apply", Action: &a})
	if err != nil {
		return model.Receipt{}, err
	}
	return *resp.Receipt, nil
}

func (c *Client) Revert(ctx context.Context, r model.Receipt) error {
	_, err := c.call(ctx, request{Method: "revert", Receipt: &r})
	return err
}

func (c *Client) Reconcile(ctx context.Context, active []model.Receipt) error {
	_, err := c.call(ctx, request{Method: "reconcile", Active: active})
	return err
}
