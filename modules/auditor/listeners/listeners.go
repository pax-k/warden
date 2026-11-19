// Package listeners reports TCP sockets listening on non-loopback addresses
// that are not in the expected list (reads /proc/net/tcp{,6}).
package listeners

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("auditor.listeners", func() module.Module { return &Auditor{} })
	module.DeclareSends("auditor.listeners", module.SendsNothing, "")
}

type config struct {
	Expected []int  `yaml:"expected"` // e.g. [22, 80, 443]
	ProcRoot string `yaml:"proc_root"`
}

type Auditor struct{ cfg config }

func (a *Auditor) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	a.cfg = config{ProcRoot: "/proc"}
	return c.Decode(&a.cfg)
}

// Listener is a listening TCP socket.
type Listener struct {
	Addr netip.Addr
	Port int
}

// Read parses a /proc/net/tcp-style file and returns LISTEN sockets.
func Read(path string, v6 bool) ([]Listener, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Listener
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 || fields[3] != "0A" { // 0A = TCP_LISTEN
			continue
		}
		hostHex, portHex, ok := strings.Cut(fields[1], ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil {
			continue
		}
		raw, err := hex.DecodeString(hostHex)
		if err != nil {
			continue
		}
		// /proc stores addresses as host-endian 32-bit words.
		for i := 0; i+4 <= len(raw); i += 4 {
			raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
		}
		addr, ok := netip.AddrFromSlice(raw)
		if !ok || (v6 != addr.Is6()) {
			continue
		}
		out = append(out, Listener{Addr: addr.Unmap(), Port: int(port)})
	}
	return out, sc.Err()
}

func (a *Auditor) Audit(context.Context) ([]model.Finding, error) {
	var all []Listener
	for _, f := range []struct {
		name string
		v6   bool
	}{{"tcp", false}, {"tcp6", true}} {
		ls, err := Read(filepath.Join(a.cfg.ProcRoot, "net", f.name), f.v6)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		all = append(all, ls...)
	}
	seen := map[int][]string{}
	for _, l := range all {
		if l.Addr.IsLoopback() || slices.Contains(a.cfg.Expected, l.Port) {
			continue
		}
		s := l.Addr.String()
		if !slices.Contains(seen[l.Port], s) {
			seen[l.Port] = append(seen[l.Port], s)
		}
	}
	ports := make([]int, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	var fs []model.Finding
	for _, p := range ports {
		sev := model.SevMedium
		if len(a.cfg.Expected) == 0 {
			sev = model.SevInfo // no baseline configured: inventory only
		}
		fs = append(fs, model.Finding{
			CheckID: fmt.Sprintf("port-%d", p), Severity: sev,
			Title:       fmt.Sprintf("TCP port %d is listening on %s", p, strings.Join(seen[p], ", ")),
			Remediation: "Bind to 127.0.0.1, firewall it, or add it to auditor.listeners expected",
		})
	}
	return fs, nil
}
