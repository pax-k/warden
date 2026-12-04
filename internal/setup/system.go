// Package setup turns a host into a working warden install: Detect
// fingerprints the host, Render writes a safe config from what it found,
// and Doctor checks an install end to end. It backs `warden init` and
// `warden doctor` and is used the same way by packages, install.sh and
// cloud-init.
package setup

import (
	"bufio"
	"bytes"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// System is the host as setup sees it. Every file path is read below Root,
// and commands and addresses come from the function fields, so tests can
// describe a whole host in a temp directory.
type System struct {
	Root   string                                            // "/" on a real host
	Getenv func(string) string                               // environment
	Run    func(name string, args ...string) ([]byte, error) // command output
	Addrs  func() ([]Addr, error)                            // interface addresses
	// NFTProbe checks the kernel can hold warden's bans in the named inet
	// table and says what it checked (nil: not available on this platform). It needs
	// CAP_NET_ADMIN.
	NFTProbe func(table string) (string, error)
	// Datapath lists XDP and tc hooks on interfaces (nil: not available).
	Datapath func() ([]Hook, error)
	// NFTChains lists every nftables chain, in every family (nil: not
	// available on this platform). It needs CAP_NET_ADMIN.
	NFTChains func() ([]NFTChain, error)
	UID       int // effective uid of the caller
}

// Addr is one interface address.
type Addr struct {
	Iface string
	IP    netip.Addr
}

// Host returns the real system.
func Host() System {
	return System{
		Root:   "/",
		Getenv: os.Getenv,
		Run: func(name string, args ...string) ([]byte, error) {
			return exec.Command(name, args...).Output()
		},
		Addrs:     hostAddrs,
		NFTProbe:  nftablesProbe,
		Datapath:  datapathProbe,
		NFTChains: nftChains,
		UID:       os.Geteuid(),
	}
}

func hostAddrs() ([]Addr, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Addr
	for _, ifc := range ifs {
		as, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					out = append(out, Addr{Iface: ifc.Name, IP: ip.Unmap()})
				}
			}
		}
	}
	return out, nil
}

// P maps an absolute host path below Root.
func (s System) P(path string) string { return filepath.Join(s.Root, path) }

func (s System) exists(path string) bool {
	_, err := os.Stat(s.P(path))
	return err == nil
}

func (s System) readFile(path string) ([]byte, error) { return os.ReadFile(s.P(path)) }

func (s System) env(k string) string {
	if s.Getenv == nil {
		return ""
	}
	return s.Getenv(k)
}

func (s System) run(name string, args ...string) ([]byte, error) {
	if s.Run == nil {
		return nil, exec.ErrNotFound
	}
	return s.Run(name, args...)
}

// hasCommand reports whether a command exists in the usual system paths.
func (s System) hasCommand(name string) bool {
	for _, d := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		if s.exists(filepath.Join(d, name)) {
			return true
		}
	}
	return false
}

// Account is a user from /etc/passwd with the groups the warden units
// give it (primary plus supplementary).
type Account struct {
	Name string
	UID  int
	GIDs []int
}

// lookupUser reads /etc/passwd below Root.
func (s System) lookupUser(name string) (Account, bool) {
	b, err := s.readFile("/etc/passwd")
	if err != nil {
		return Account{}, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 4 && f[0] == name {
			uid, err1 := strconv.Atoi(f[2])
			gid, err2 := strconv.Atoi(f[3])
			if err1 == nil && err2 == nil {
				return Account{Name: name, UID: uid, GIDs: []int{gid}}, true
			}
		}
	}
	return Account{}, false
}

// lookupGroup reads /etc/group below Root.
func (s System) lookupGroup(name string) (int, bool) {
	b, err := s.readFile("/etc/group")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 3 && f[0] == name {
			if gid, err := strconv.Atoi(f[2]); err == nil {
				return gid, true
			}
		}
	}
	return 0, false
}

// DaemonGroups are the supplementary groups warden.service grants the daemon
// (SupplementaryGroups= in deploy/systemd/warden.service).
var DaemonGroups = []string{"adm", "systemd-journal"}

// daemonAccount is the warden user as the daemon unit runs it. ok is false
// when the user does not exist yet (before the package creates it).
func (s System) daemonAccount() (Account, bool) {
	a, ok := s.lookupUser("warden")
	if !ok {
		return Account{Name: "warden", UID: -1}, false
	}
	for _, g := range DaemonGroups {
		if gid, ok := s.lookupGroup(g); ok {
			a.GIDs = append(a.GIDs, gid)
		}
	}
	return a, true
}

// readableBy reports whether the account can read path, from its mode bits
// and those of each parent directory (search permission). With ok false
// the path does not exist.
func (s System) readableBy(path string, a Account) (readable, ok bool) {
	st, err := os.Stat(s.P(path))
	if err != nil {
		return false, false
	}
	if !permits(st, a, 4) {
		return false, true
	}
	for dir := filepath.Dir(path); dir != "/" && dir != "."; dir = filepath.Dir(dir) {
		dst, err := os.Stat(s.P(dir))
		if err != nil || !permits(dst, a, 1) {
			return false, true
		}
	}
	return true, true
}

// permits checks one rwx bit (4 read, 1 search) for owner, group or other.
func permits(st fs.FileInfo, a Account, bit fs.FileMode) bool {
	mode := st.Mode().Perm()
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return mode&bit != 0
	}
	if a.UID == 0 {
		return true
	}
	if int(sys.Uid) == a.UID {
		return mode&(bit<<6) != 0
	}
	for _, g := range a.GIDs {
		if int(sys.Gid) == g {
			return mode&(bit<<3) != 0
		}
	}
	return mode&bit != 0
}

// osRelease parses /etc/os-release.
func (s System) osRelease() map[string]string {
	out := map[string]string{}
	b, err := s.readFile("/etc/os-release")
	if err != nil {
		b, err = s.readFile("/usr/lib/os-release")
		if err != nil {
			return out
		}
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok {
			out[k] = strings.Trim(v, `"'`)
		}
	}
	return out
}
