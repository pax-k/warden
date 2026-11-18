package setup

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/modules/auditor/listeners"
)

// Facts is what Detect found on the host: enough to write a config.
type Facts struct {
	OS         string   // PRETTY_NAME from os-release
	AuthLog    string   // file to tail for sshd; "" with Journald
	Journald   bool     // read sshd from the journal instead
	WebLogs    []string // access logs in combined format (nginx, Apache)
	NeverTouch []Seed   // addresses that must never be banned
	Listening  []int    // TCP ports listening on non-loopback addresses
	RulesDir   string   // where the shipped rules are
	Notes      []string // things the operator should know
}

// Seed is one never-touch entry and why it is there.
type Seed struct {
	Prefix netip.Prefix
	Why    string
}

// Options change what Detect seeds and what Render writes.
type Options struct {
	NeverTouch []string // extra addresses or CIDRs (WARDEN_NEVER_TOUCH, --never-touch)
	Web        bool     // enable the dashboard on 127.0.0.1:9478
	Webhook    string   // webhook format (slack, discord, json); "" disables
}

// Private ranges are never touched on any host, as in the example config.
var privateRanges = []Seed{
	{netip.MustParsePrefix("10.0.0.0/8"), "private network (RFC 1918)"},
	{netip.MustParsePrefix("172.16.0.0/12"), "private network (RFC 1918)"},
	{netip.MustParsePrefix("192.168.0.0/16"), "private network (RFC 1918)"},
	{netip.MustParsePrefix("100.64.0.0/10"), "shared address space (CGNAT, Tailscale)"},
	{netip.MustParsePrefix("fc00::/7"), "private network (IPv6 ULA, includes the v6 metadata service)"},
	{netip.MustParsePrefix("169.254.169.254/32"), "cloud metadata service"},
}

// authLogs are tried in order: Debian/Ubuntu, then RHEL-family.
var authLogs = []string{"/var/log/auth.log", "/var/log/secure"}

// webLogs are the stock access-log locations of nginx and Apache.
var webLogs = []string{"/var/log/nginx/access.log", "/var/log/apache2/access.log", "/var/log/httpd/access_log"}

// Detect fingerprints the host.
func Detect(s System, o Options) (Facts, error) {
	f := Facts{OS: s.osRelease()["PRETTY_NAME"]}
	acct, haveUser := s.daemonAccount()
	if !haveUser {
		// Before the package creates the user, judge readability by the
		// groups the unit will grant.
		acct = Account{Name: "warden", UID: -1}
		for _, g := range DaemonGroups {
			if gid, ok := s.lookupGroup(g); ok {
				acct.GIDs = append(acct.GIDs, gid)
			}
		}
	}

	// sshd: a readable auth log, else the journal.
	var unreadable []string
	for _, p := range authLogs {
		r, ok := s.readableBy(p, acct)
		if !ok {
			continue
		}
		if r {
			f.AuthLog = p
			break
		}
		unreadable = append(unreadable, p)
	}
	if f.AuthLog == "" {
		if s.hasCommand("journalctl") {
			f.Journald = true
			if len(unreadable) > 0 {
				f.Notes = append(f.Notes, fmt.Sprintf("%s is not readable by the warden user; reading sshd from the journal instead", strings.Join(unreadable, ", ")))
			}
		} else if len(unreadable) > 0 {
			f.AuthLog = unreadable[0]
			f.Notes = append(f.Notes, fmt.Sprintf("%s is not readable by the warden user and there is no journal: grant read access (group adm) or warden sees no SSH logins", f.AuthLog))
		} else {
			f.Notes = append(f.Notes, "no SSH log found (no auth.log, secure or journal): add a source by hand")
		}
	}

	for _, p := range webLogs {
		r, ok := s.readableBy(p, acct)
		switch {
		case !ok:
		case r:
			f.WebLogs = append(f.WebLogs, p)
		default:
			f.Notes = append(f.Notes, fmt.Sprintf("%s exists but is not readable by the warden user; left out", p))
		}
	}

	seeds, notes, err := neverTouch(s, o.NeverTouch)
	if err != nil {
		return f, err
	}
	f.NeverTouch = seeds
	f.Notes = append(f.Notes, notes...)
	f.Listening = listening(s)

	f.RulesDir = "/etc/warden/rules"
	for _, d := range []string{"/usr/share/warden/rules", "/usr/local/share/warden/rules"} {
		if s.exists(d) {
			f.RulesDir = d
			break
		}
	}
	return f, nil
}

// neverTouch builds the seeded list: private ranges, this host, its
// gateways, the people logged in now, and the operator's extras.
func neverTouch(s System, extra []string) ([]Seed, []string, error) {
	out := slices.Clone(privateRanges)
	var notes []string
	add := func(p netip.Prefix, why string) {
		p = p.Masked()
		for _, e := range out {
			if e.Prefix.Bits() <= p.Bits() && e.Prefix.Contains(p.Addr()) {
				return // already covered
			}
		}
		out = append(out, Seed{p, why})
	}
	host := func(a netip.Addr, why string) {
		if a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() && !a.IsLinkLocalUnicast() {
			add(netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), why)
		}
	}

	for _, e := range extra {
		for _, item := range strings.FieldsFunc(e, func(r rune) bool { return r == ',' || r == ' ' }) {
			p, err := parsePrefix(item)
			if err != nil {
				return nil, nil, fmt.Errorf("never-touch %q: %w", item, err)
			}
			if p.Bits() == 0 {
				return nil, nil, fmt.Errorf("never-touch %q would protect every address, so warden could never ban anything", item)
			}
			if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
				notes = append(notes, fmt.Sprintf("never-touch %s is very broad", p))
			}
			add(p, "added by the operator (--never-touch / WARDEN_NEVER_TOUCH)")
		}
	}
	for _, a := range SessionAddrs(s) {
		host(a.IP, a.Iface)
	}
	if s.Addrs != nil {
		if addrs, err := s.Addrs(); err == nil {
			for _, a := range addrs {
				host(a.IP, "this host's own address ("+a.Iface+")")
			}
		}
	}
	for _, g := range gateways(s) {
		host(g, "default gateway: NAT and some load balancers make traffic appear to come from it")
	}
	return out, notes, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return p, err
		}
		return policy.UnmapPrefix(p), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
}

// SessionAddrs are the remote addresses of whoever is logged in now: the
// SSH session running the command (SSH_CONNECTION / SSH_CLIENT, often
// stripped by sudo) and every remote login `who` reports. Iface carries
// the reason.
func SessionAddrs(s System) []Addr {
	var out []Addr
	seen := map[netip.Addr]bool{}
	add := func(raw, why string) {
		a, err := netip.ParseAddr(strings.Trim(raw, "()[]"))
		if err != nil || seen[a.Unmap()] {
			return
		}
		seen[a.Unmap()] = true
		out = append(out, Addr{Iface: why, IP: a.Unmap()})
	}
	for _, k := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		if f := strings.Fields(s.env(k)); len(f) > 0 {
			add(f[0], "the SSH session that ran this command")
		}
	}
	b, err := s.run("who", "--ips")
	if err != nil {
		b, _ = s.run("who")
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 {
			add(f[len(f)-1], "logged in as "+f[0])
		}
	}
	return out
}

// gateways reads the default routes from /proc/net/route and ipv6_route.
func gateways(s System) []netip.Addr {
	var out []netip.Addr
	if b, err := s.readFile("/proc/net/route"); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Scan() // header
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 3 || f[1] != "00000000" {
				continue
			}
			raw, err := hex.DecodeString(f[2])
			if err != nil || len(raw) != 4 {
				continue
			}
			var ip [4]byte
			binary.LittleEndian.PutUint32(ip[:], binary.BigEndian.Uint32(raw))
			if a := netip.AddrFrom4(ip); !a.IsUnspecified() {
				out = append(out, a)
			}
		}
	}
	if b, err := s.readFile("/proc/net/ipv6_route"); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			// dest, dest_len, src, src_len, next_hop, ...
			if len(f) < 5 || f[0] != strings.Repeat("0", 32) || f[1] != "00" {
				continue
			}
			raw, err := hex.DecodeString(f[4])
			if err != nil || len(raw) != 16 {
				continue
			}
			if a := netip.AddrFrom16([16]byte(raw)); !a.IsUnspecified() {
				out = append(out, a)
			}
		}
	}
	return out
}

// listening returns the non-loopback TCP ports listening now.
func listening(s System) []int {
	var ports []int
	for _, f := range []struct {
		name string
		v6   bool
	}{{"tcp", false}, {"tcp6", true}} {
		ls, err := listeners.Read(s.P(filepath.Join("/proc/net", f.name)), f.v6)
		if err != nil {
			continue
		}
		for _, l := range ls {
			if !l.Addr.IsLoopback() && !slices.Contains(ports, l.Port) {
				ports = append(ports, l.Port)
			}
		}
	}
	slices.Sort(ports)
	return ports
}
