package enforcer

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
}

// maxRequest fits the largest feed sets the default caps allow (block_set
// and reconcile carry prefixes).
const maxRequest = 32 << 20

// Server exposes a Local enforcer on a unix socket.
type Server struct {
	Local       *Local
	Log         *slog.Logger
	AllowedUIDs []uint32 // in addition to root; empty = rely on socket permissions
}

// Listen creates the socket with mode 0660 and the given group (optional).
func Listen(path, group string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		ln.Close()
		return nil, err
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			ln.Close()
			return nil, fmt.Errorf("socket group %q: %w", group, err)
		}
		gid, _ := strconv.Atoi(g.Gid)
		if err := os.Chown(path, -1, gid); err != nil {
			ln.Close()
			return nil, err
		}
	}
	return ln, nil
}

// Serve accepts connections until ctx is done.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.handle(ctx, c)
	}
}

func (s *Server) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	// Read the (bounded) request before answering, even for refused peers:
	// closing while the client is still writing would make it see a broken
	// pipe instead of the refusal.
	var req request
	dec := json.NewDecoder(bufio.NewReader(&limitedReader{c, maxRequest}))
	decErr := dec.Decode(&req)
	if err := checkPeer(c, s.AllowedUIDs); err != nil {
		s.Log.Warn("rejected peer", "err", err)
		_ = json.NewEncoder(c).Encode(response{Error: "permission denied: " + err.Error()})
		return
	}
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
		return response{OK: true}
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
	_, err := c.call(ctx, request{Method: "ping"})
	return err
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
