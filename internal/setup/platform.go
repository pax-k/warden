package setup

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mdlayher/netlink"

	"github.com/pax-k/warden/catalogue"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/inventory"
)

// Probe states.
const (
	ProbeOK      = "ok"
	ProbeBad     = "bad"
	ProbeUnknown = "unknown" // the probe could not run; Detail says why
)

// Probe is the result of one capability probe.
type Probe struct {
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// Hook is a packet program attached to an interface before nftables sees
// the traffic: XDP, or a tc qdisc that runs BPF classifiers.
type Hook struct {
	Iface string
	Kind  string // "xdp" or "tc <qdisc>"
}

// reader adapts System to inventory.Reader.
type reader struct{ s System }

func (r reader) ReadFile(p string) ([]byte, error) { return r.s.readFile(p) }
func (r reader) Exists(p string) bool              { return r.s.exists(p) }
func (r reader) Getenv(k string) string            { return r.s.env(k) }

// Platform detects what kind of host this is.
func (s System) Platform() inventory.Platform { return inventory.Detect(reader{s}) }

func (s System) readlink(path string) (string, error) { return os.Readlink(s.P(path)) }

// appContainer reports kinds where one application runs in a container
// that may have its own network namespace. LXC system containers own their
// namespace by design: traffic is routed into it, so bans there work.
func appContainer(kind string) bool { return kind == inventory.Container || kind == inventory.K8sPod }

// NetNS checks that this process sees the network namespace attack traffic
// arrives in. It needs no root, so the daemon runs it at startup too.
//
// First it compares this process's namespace with PID 1's, when both are
// readable (root, or no PID namespace). Inside an application container,
// where PID 1 is the container's own init, it looks at the interfaces:
// when every addressed non-loopback interface is one end of a veth pair
// (iflink differs from ifindex), the container has its own namespace.
// A container with host networking sees the host's NICs and bridges.
func NetNS(s System, p inventory.Platform) Probe {
	self, err1 := s.readlink("/proc/self/ns/net")
	init, err2 := s.readlink("/proc/1/ns/net")
	if err1 == nil && err2 == nil && self != init {
		return Probe{ProbeBad, fmt.Sprintf("this process is in network namespace %s, PID 1 in %s", self, init)}
	}
	if !appContainer(p.Kind) {
		if err1 == nil && err2 == nil {
			return Probe{ProbeOK, "same network namespace as PID 1"}
		}
		return Probe{ProbeOK, "not an application container"}
	}
	if s.Addrs == nil {
		return Probe{ProbeUnknown, "cannot list interfaces"}
	}
	addrs, err := s.Addrs()
	if err != nil {
		return Probe{ProbeUnknown, "cannot list interfaces: " + err.Error()}
	}
	var veth, other []string
	for _, a := range addrs {
		if a.IP.IsLoopback() || a.Iface == "lo" || slices.Contains(veth, a.Iface) || slices.Contains(other, a.Iface) {
			continue
		}
		idx, err1 := s.readFile(filepath.Join("/sys/class/net", a.Iface, "ifindex"))
		link, err2 := s.readFile(filepath.Join("/sys/class/net", a.Iface, "iflink"))
		if err1 != nil || err2 != nil {
			return Probe{ProbeUnknown, "cannot read /sys/class/net/" + a.Iface}
		}
		if strings.TrimSpace(string(idx)) != strings.TrimSpace(string(link)) {
			veth = append(veth, a.Iface)
		} else {
			other = append(other, a.Iface)
		}
	}
	switch {
	case len(other) > 0:
		return Probe{ProbeOK, "host networking: " + strings.Join(other, ", ") + " is not a veth"}
	case len(veth) > 0:
		return Probe{ProbeBad, "own network namespace: " + strings.Join(veth, ", ") + " is a veth to the host"}
	}
	return Probe{ProbeUnknown, "no addressed interfaces besides loopback"}
}

// NFTables probes the kernel's nftables (root only); table is the inet
// table actuator.nftables uses.
func NFTables(s System, table string) Probe {
	switch {
	case s.NFTProbe == nil:
		return Probe{ProbeBad, "nftables needs Linux"}
	case s.UID != 0:
		return Probe{ProbeUnknown, "run doctor as root to probe nftables"}
	}
	detail, err := s.NFTProbe(table)
	if err != nil {
		return Probe{ProbeBad, "kernel nftables unusable: " + err.Error()}
	}
	return Probe{ProbeOK, detail}
}

// Datapath warns about XDP and tc programs: they see packets before
// nftables does and can pass traffic warden has banned.
func Datapath(s System) Probe {
	if s.Datapath == nil {
		return Probe{ProbeUnknown, "rtnetlink needs Linux"}
	}
	hooks, err := s.Datapath()
	if err != nil {
		return Probe{ProbeUnknown, err.Error()}
	}
	if len(hooks) == 0 {
		return Probe{ProbeOK, "no XDP or tc programs on any interface"}
	}
	var b []string
	for _, h := range hooks {
		b = append(b, h.Kind+" on "+h.Iface)
	}
	return Probe{ProbeBad, strings.Join(b, ", ") + ": packets may be handled before nftables, so bans can be bypassed: check that a banned test address really loses its connection"}
}

// Visible says which host facilities this process can see.
func Visible(s System) Probe {
	var yes, no []string
	mark := func(ok bool, what string) {
		if ok {
			yes = append(yes, what)
		} else {
			no = append(no, what)
		}
	}
	mark(systemdRunning(s), "systemd")
	mark(s.hasCommand("journalctl") && (s.exists("/run/log/journal") || s.exists("/var/log/journal")), "the journal")
	mark(s.exists("/var/log"), "/var/log")
	d := "sees " + orNone(yes)
	if len(no) > 0 {
		d += "; not " + strings.Join(no, ", ")
		return Probe{ProbeBad, d}
	}
	return Probe{ProbeOK, d}
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none of systemd, the journal, /var/log"
	}
	return strings.Join(s, ", ")
}

// Verdicts: where bans work.
const (
	VerdictEnforce = "enforce" // bans work here
	VerdictDryRun  = "dryrun"  // dry-run only here
	VerdictHost    = "host"    // run warden on the host instead
)

// Verdict says whether bans work here, from the platform and probes, with
// the reason. cause names the catalogue reason ("netns", "nftables", or a
// platform kind) when bans don't work.
func Verdict(p inventory.Platform, netns, nft Probe) (verdict, cause, reason string) {
	switch {
	case netns.State == ProbeBad:
		return VerdictHost, "netns", netns.Detail
	case p.Kind == inventory.GVisor || p.Kind == inventory.OpenVZ:
		return VerdictDryRun, p.Kind, p.Detail
	case nft.State == ProbeBad:
		return VerdictDryRun, "nftables", nft.Detail
	}
	return VerdictEnforce, "", ""
}

// VerdictLine is the doctor's enforce line.
func VerdictLine(verdict, reason string) string {
	switch verdict {
	case VerdictHost:
		return "run warden on the host instead: " + reason
	case VerdictDryRun:
		return "dry-run only here: " + reason
	}
	return "bans work here"
}

// loadTargets reads the installed catalogue, else the embedded one.
func (s System) loadTargets() (catalogue.Targets, string) {
	for _, d := range []string{catalogue.Dir, "/usr/local/share/warden/catalogue"} {
		if !s.exists(d) {
			continue
		}
		t, fromFile, err := catalogue.LoadTargets(s.P(filepath.Join(d, "targets.yaml")))
		if err != nil {
			return t, err.Error() + "; using the built-in targets"
		}
		if fromFile {
			if err := checkProviders(t); err != nil {
				return catalogue.Embedded(), filepath.Join(d, "targets.yaml") + ": " + err.Error() + "; using the built-in targets"
			}
			return t, ""
		}
	}
	return catalogue.Embedded(), ""
}

// checkProviders refuses a never-touch provider name init doesn't know: a
// typo would otherwise drop that provider's seeds without a word.
func checkProviders(t catalogue.Targets) error {
	known := SeedProviders()
	for _, x := range t.Targets {
		for _, p := range x.NeverTouch {
			if !slices.Contains(known, p) {
				return fmt.Errorf("target %s: never_touch provider %q is unknown (use %s)", x.Name, p, strings.Join(known, ", "))
			}
		}
	}
	return nil
}

// rtnetlink message types and header sizes (linux/rtnetlink.h).
const (
	rtmNewLink   = 16
	rtmGetLink   = 18
	rtmNewQdisc  = 36
	rtmGetQdisc  = 38
	ifinfomsgLen = 16
	tcmsgLen     = 20
	iflaIfname   = 3
	iflaXDP      = 43
	xdpAttached  = 2
	tcaKind      = 1
)

// parseDatapath reads RTM_NEWLINK and RTM_NEWQDISC dumps: links with an
// attached XDP program, and clsact or ingress qdiscs (where tc BPF
// classifiers run).
func parseDatapath(links, qdiscs []netlink.Message) ([]Hook, error) {
	names := map[int32]string{}
	var out []Hook
	for _, m := range links {
		if m.Header.Type != rtmNewLink || len(m.Data) < ifinfomsgLen {
			continue
		}
		idx := int32(binary.NativeEndian.Uint32(m.Data[4:8]))
		ad, err := netlink.NewAttributeDecoder(m.Data[ifinfomsgLen:])
		if err != nil {
			return nil, err
		}
		xdp := false
		for ad.Next() {
			switch ad.Type() {
			case iflaIfname:
				names[idx] = ad.String()
			case iflaXDP:
				ad.Nested(func(nd *netlink.AttributeDecoder) error {
					for nd.Next() {
						if nd.Type() == xdpAttached && nd.Uint8() != 0 {
							xdp = true
						}
					}
					return nil
				})
			}
		}
		if err := ad.Err(); err != nil {
			return nil, err
		}
		if xdp {
			out = append(out, Hook{Iface: names[idx], Kind: "xdp"})
		}
	}
	for _, m := range qdiscs {
		if m.Header.Type != rtmNewQdisc || len(m.Data) < tcmsgLen {
			continue
		}
		idx := int32(binary.NativeEndian.Uint32(m.Data[4:8]))
		ad, err := netlink.NewAttributeDecoder(m.Data[tcmsgLen:])
		if err != nil {
			return nil, err
		}
		for ad.Next() {
			if ad.Type() == tcaKind {
				if k := ad.String(); k == "clsact" || k == "ingress" {
					name := names[idx]
					if name == "" {
						name = fmt.Sprintf("ifindex %d", idx)
					}
					out = append(out, Hook{Iface: name, Kind: "tc " + k})
				}
			}
		}
		if err := ad.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// PlatformHealth is the daemon's platform health item, computed once at
// startup from checks that need no root: the platform kind and the
// network namespace. It warns when bans configured here would not take
// effect; a probe that cannot run is reported, never fatal.
func PlatformHealth(s System, usesNFT bool) core.HealthItem {
	p := s.Platform()
	netns := NetNS(s, p)
	verdict, _, reason := Verdict(p, netns, Probe{State: ProbeUnknown})
	it := core.HealthItem{Component: "platform", Status: core.HealthOK, Reason: p.Kind}
	switch {
	case verdict == VerdictHost:
		it.Status, it.Reason = core.HealthWarn, p.Kind+": "+VerdictLine(verdict, reason)
	case verdict == VerdictDryRun && usesNFT:
		it.Status, it.Reason = core.HealthWarn, p.Kind+": "+VerdictLine(verdict, reason)
	case netns.State == ProbeUnknown:
		it.Reason = p.Kind + ": network namespace unknown (" + netns.Detail + ")"
	}
	return it
}
