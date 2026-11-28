package setup

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mdlayher/netlink"

	"github.com/pax-k/warden/catalogue"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/inventory"
)

func (h *fakeHost) link(path, target string) {
	h.t.Helper()
	p := filepath.Join(h.root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		h.t.Fatal(err)
	}
}

// iface describes /sys/class/net/<name>: a veth has iflink != ifindex.
func (h *fakeHost) iface(name string, index, iflink string) {
	h.file("/sys/class/net/"+name+"/ifindex", 0o644, index+"\n")
	h.file("/sys/class/net/"+name+"/iflink", 0o644, iflink+"\n")
}

func TestNetNS(t *testing.T) {
	container := inventory.Platform{Kind: inventory.Container}
	for _, tc := range []struct {
		name  string
		plat  inventory.Platform
		setup func(h *fakeHost)
		want  string
	}{
		{"vm, same namespace as PID 1", inventory.Platform{Kind: inventory.VM}, func(h *fakeHost) {
			h.link("/proc/self/ns/net", "net:[4026531840]")
			h.link("/proc/1/ns/net", "net:[4026531840]")
		}, ProbeOK},
		{"namespace differs from PID 1", inventory.Platform{Kind: inventory.VM}, func(h *fakeHost) {
			h.link("/proc/self/ns/net", "net:[4026532999]")
			h.link("/proc/1/ns/net", "net:[4026531840]")
		}, ProbeBad},
		{"vm, PID 1 unreadable", inventory.Platform{Kind: inventory.VM}, func(*fakeHost) {}, ProbeOK},
		{"lxc in its own namespace is fine", inventory.Platform{Kind: inventory.LXC}, func(h *fakeHost) { h.iface("eth0", "12", "13") }, ProbeOK},
		{"bridge-network container", container, func(h *fakeHost) { h.iface("eth0", "12", "13") }, ProbeBad},
		{"host-network container", container, func(h *fakeHost) { h.iface("eth0", "2", "2") }, ProbeOK},
		{"container, sysfs hidden", container, func(*fakeHost) {}, ProbeUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, "x")
			tc.setup(h)
			if got := NetNS(h.sys(), tc.plat); got.State != tc.want {
				t.Errorf("state %s (%s), want %s", got.State, got.Detail, tc.want)
			}
		})
	}
}

func TestNetNSAddrsError(t *testing.T) {
	s := newHost(t, "x").sys()
	s.Addrs = func() ([]Addr, error) { return nil, errors.New("boom") }
	if p := NetNS(s, inventory.Platform{Kind: inventory.Container}); p.State != ProbeUnknown || !strings.Contains(p.Detail, "boom") {
		t.Errorf("%+v", p)
	}
}

// fake rtnetlink answers
func linkMsg(idx int32, name string, xdp bool) netlink.Message {
	ae := netlink.NewAttributeEncoder()
	ae.String(iflaIfname, name)
	if xdp {
		ae.Nested(iflaXDP, func(nae *netlink.AttributeEncoder) error {
			nae.Uint8(xdpAttached, 1)
			return nil
		})
	}
	attrs, _ := ae.Encode()
	hdr := make([]byte, ifinfomsgLen)
	binary.NativeEndian.PutUint32(hdr[4:8], uint32(idx))
	return netlink.Message{Header: netlink.Header{Type: rtmNewLink}, Data: append(hdr, attrs...)}
}

func qdiscMsg(idx int32, kind string) netlink.Message {
	ae := netlink.NewAttributeEncoder()
	ae.String(tcaKind, kind)
	attrs, _ := ae.Encode()
	hdr := make([]byte, tcmsgLen)
	binary.NativeEndian.PutUint32(hdr[4:8], uint32(idx))
	return netlink.Message{Header: netlink.Header{Type: rtmNewQdisc}, Data: append(hdr, attrs...)}
}

func TestParseDatapath(t *testing.T) {
	links := []netlink.Message{linkMsg(1, "lo", false), linkMsg(2, "eth0", true), linkMsg(3, "eth1", false)}
	qdiscs := []netlink.Message{qdiscMsg(2, "fq_codel"), qdiscMsg(3, "clsact"), qdiscMsg(9, "ingress")}
	hooks, err := parseDatapath(links, qdiscs)
	if err != nil {
		t.Fatal(err)
	}
	want := []Hook{{"eth0", "xdp"}, {"eth1", "tc clsact"}, {"ifindex 9", "tc ingress"}}
	if !slices.Equal(hooks, want) {
		t.Errorf("hooks %v, want %v", hooks, want)
	}
	if hooks, _ := parseDatapath([]netlink.Message{linkMsg(1, "eth0", false)}, []netlink.Message{qdiscMsg(1, "pfifo_fast")}); len(hooks) != 0 {
		t.Errorf("plain host: %v", hooks)
	}
}

func TestVerdict(t *testing.T) {
	ok := Probe{State: ProbeOK}
	for _, tc := range []struct {
		name       string
		kind       string
		netns, nft Probe
		want       string
	}{
		{"vm", inventory.VM, ok, ok, VerdictEnforce},
		{"vm not probed", inventory.VM, ok, Probe{State: ProbeUnknown}, VerdictEnforce},
		{"own netns", inventory.Container, Probe{State: ProbeBad}, ok, VerdictHost},
		{"openvz", inventory.OpenVZ, ok, Probe{State: ProbeBad}, VerdictDryRun},
		{"gvisor", inventory.GVisor, ok, ok, VerdictDryRun},
		{"no nf_tables", inventory.LXC, ok, Probe{State: ProbeBad}, VerdictDryRun},
	} {
		if v, _, _ := Verdict(inventory.Platform{Kind: tc.kind}, tc.netns, tc.nft); v != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, v, tc.want)
		}
	}
}

func detail(rs []Result, check string) string {
	for _, r := range rs {
		if r.Check == check {
			return r.Detail
		}
	}
	return ""
}

// The doctor's platform lines on fake hosts, one per platform kind.
func TestDoctorPlatform(t *testing.T) {
	for _, tc := range []struct {
		name     string
		setup    func(h *fakeHost)
		nft      func(string) (string, error)
		platform string
		enforce  string
		verdict  string
	}{
		{"kvm vm", func(h *fakeHost) {
			h.file("/sys/class/dmi/id/sys_vendor", 0o644, "QEMU\n")
			h.file("/proc/cpuinfo", 0o644, "flags : hypervisor\n")
		}, func(string) (string, error) { return "created and removed inet warden_probe", nil }, "vm (KVM/QEMU)", OK, "bans work here"},
		{"bridge docker container", func(h *fakeHost) {
			h.file("/.dockerenv", 0o644, "")
			h.iface("eth0", "40", "41")
		}, func(string) (string, error) { return "ok", nil }, "container (docker)", Fail, "run warden on the host instead"},
		{"host-network privileged container", func(h *fakeHost) {
			h.file("/.dockerenv", 0o644, "")
			h.iface("eth0", "2", "2")
		}, func(string) (string, error) { return "ok", nil }, "container (docker)", OK, "bans work here"},
		{"lxc", func(h *fakeHost) {
			h.file("/proc/1/environ", 0o644, "container=lxc\x00")
			h.iface("eth0", "7", "8")
		}, func(string) (string, error) { return "", errors.New("operation not supported") }, "lxc (lxc)", Warn, "dry-run only here: kernel nftables unusable"},
		{"openvz", func(h *fakeHost) {
			h.file("/proc/vz/veinfo", 0o644, "")
		}, func(string) (string, error) { return "", errors.New("protocol not supported") }, "openvz", Warn, "dry-run only here"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, "Debian")
			tc.setup(h)
			s := h.sys()
			s.NFTProbe = tc.nft
			s.Datapath = func() ([]Hook, error) { return nil, nil }
			rs := platformChecks(s, true, "warden") // the config has actuator.nftables
			if d := detail(rs, "platform"); !strings.HasPrefix(d, tc.platform) {
				t.Errorf("platform %q, want prefix %q", d, tc.platform)
			}
			if st := status(rs, "enforce"); st != tc.enforce {
				t.Errorf("enforce status %s, want %s (%v)", st, tc.enforce, rs)
			}
			if d := detail(rs, "enforce"); !strings.HasPrefix(d, tc.verdict) {
				t.Errorf("enforce %q, want prefix %q", d, tc.verdict)
			}
		})
	}
}

func TestDoctorDatapathWarns(t *testing.T) {
	h := newHost(t, "Debian")
	h.file("/etc/warden/warden.yaml", 0o640, "policy: { mode: dryrun }\nenforcer: { embedded: true, actuators: [ { module: actuator.dryrun } ] }\n")
	s := h.sys()
	s.Datapath = func() ([]Hook, error) { return []Hook{{"eth0", "xdp"}}, nil }
	rs := Doctor(context.Background(), s, "/etc/warden/warden.yaml", nil)
	if status(rs, "datapath") != Warn || !strings.Contains(detail(rs, "datapath"), "xdp on eth0") {
		t.Errorf("datapath: %v", rs)
	}
	s.Datapath = func() ([]Hook, error) { return nil, errors.New("netlink: permission denied") }
	if rs := Doctor(context.Background(), s, "/etc/warden/warden.yaml", nil); status(rs, "datapath") != Info {
		t.Errorf("probe error should inform, not warn or fail: %v", rs)
	}
}

func TestInitTargets(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, target string
		setup        func(h *fakeHost)
		wantTarget   string
		enforce      bool
		wantErr      bool
	}{
		{"vm auto", "auto", func(h *fakeHost) { h.file("/sys/hypervisor/type", 0o644, "xen\n") }, "host", true, false},
		{"openvz auto", "", func(h *fakeHost) { h.file("/proc/vz/veinfo", 0o644, "") }, "detect-only", false, false},
		{"bridge container auto", "auto", func(h *fakeHost) { h.file("/.dockerenv", 0o644, ""); h.iface("eth0", "5", "6") }, "detect-only", false, false},
		{"host-network container auto", "auto", func(h *fakeHost) { h.file("/.dockerenv", 0o644, ""); h.iface("eth0", "2", "2") }, "docker", true, false},
		{"explicit ingress", "kubernetes-ingress", func(*fakeHost) {}, "kubernetes-ingress", false, false},
		{"explicit docker on a bridge still writes nftables", "docker", func(h *fakeHost) { h.file("/.dockerenv", 0o644, ""); h.iface("eth0", "5", "6") }, "docker", true, false},
		{"unknown target", "swarm", func(*fakeHost) {}, "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, "Debian")
			tc.setup(h)
			o := Options{Target: tc.target}
			f, err := Detect(h.sys(), o)
			if tc.wantErr {
				if err == nil {
					t.Fatal("accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if f.Target.Name != tc.wantTarget {
				t.Errorf("target %s, want %s", f.Target.Name, tc.wantTarget)
			}
			out, err := Render(f, o, now)
			if err != nil {
				t.Fatal(err)
			}
			s := string(out)
			if got := strings.Contains(s, "module: actuator.nftables"); got != tc.enforce {
				t.Errorf("actuator.nftables written = %v, want %v:\n%s", got, tc.enforce, s)
			}
			if !strings.Contains(s, "mode: dryrun") {
				t.Error("not dry-run")
			}
			if !tc.enforce && !strings.Contains(s, "# detection only: ") {
				t.Errorf("no reason in the config:\n%s", s)
			}
		})
	}
}

func TestNeverTouchProviders(t *testing.T) {
	h := newHost(t, "x")
	h.env["SSH_CONNECTION"] = "198.51.100.9 50000 203.0.113.10 22"
	all, _, err := neverTouch(h.sys(), []string{"192.0.2.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	some, _, _ := neverTouch(h.sys(), []string{"192.0.2.0/24"}, []string{"private", "host"})
	has := func(ss []Seed, p string) bool {
		return slices.ContainsFunc(ss, func(s Seed) bool { return s.Prefix == netip.MustParsePrefix(p) })
	}
	for _, p := range []string{"10.0.0.0/8", "192.0.2.0/24", "198.51.100.9/32", "203.0.113.10/32"} {
		if !has(all, p) {
			t.Errorf("all providers: missing %s", p)
		}
	}
	if has(some, "198.51.100.9/32") || !has(some, "192.0.2.0/24") || !has(some, "203.0.113.10/32") {
		t.Errorf("private+host: %v (operator extras are always kept, sessions left out)", some)
	}
	// Every provider a shipped target names exists.
	for _, tg := range catalogue.Embedded().Targets {
		for _, p := range tg.NeverTouch {
			if !slices.Contains(SeedProviders(), p) {
				t.Errorf("target %s names unknown never-touch provider %q", tg.Name, p)
			}
		}
	}
}

// The installed catalogue wins over the embedded one; a broken one falls
// back with a note.
func TestLoadTargetsInstalled(t *testing.T) {
	h := newHost(t, "x")
	h.file(catalogue.Dir+"/targets.yaml", 0o644, "targets: [{name: host, enforce: true}, {name: detect-only, reason: x}, {name: extra, enforce: true}]\n")
	ts, note := h.sys().loadTargets()
	if _, ok := ts.Get("extra"); !ok || note != "" {
		t.Errorf("installed catalogue not used: %v %q", ts.Names(), note)
	}
	h2 := newHost(t, "x")
	h2.file(catalogue.Dir+"/targets.yaml", 0o644, "targets: [")
	ts, note = h2.sys().loadTargets()
	if _, ok := ts.Get("docker"); !ok || note == "" {
		t.Errorf("broken catalogue: %v %q", ts.Names(), note)
	}
}

func TestPlatformHealth(t *testing.T) {
	h := newHost(t, "x")
	h.file("/.dockerenv", 0o644, "")
	h.iface("eth0", "5", "6")
	if it := PlatformHealth(h.sys(), true); it.Status != core.HealthWarn || !strings.Contains(it.Reason, "run warden on the host") {
		t.Errorf("bridge container: %+v", it)
	}
	h2 := newHost(t, "x")
	h2.file("/proc/vz/veinfo", 0o644, "")
	if it := PlatformHealth(h2.sys(), false); it.Status != core.HealthOK {
		t.Errorf("openvz without nftables actuator: %+v", it)
	}
	if it := PlatformHealth(h2.sys(), true); it.Status != core.HealthWarn {
		t.Errorf("openvz with nftables actuator: %+v", it)
	}
	h3 := newHost(t, "x")
	h3.file("/.dockerenv", 0o644, "") // no sysfs: unknown, still ok
	if it := PlatformHealth(h3.sys(), true); it.Status != core.HealthOK || !strings.Contains(it.Reason, "unknown") {
		t.Errorf("unknown namespace: %+v", it)
	}
}

func TestLoadTargetsUnknownProvider(t *testing.T) {
	h := newHost(t, "x")
	h.file(catalogue.Dir+"/targets.yaml", 0o644, "targets: [{name: host, enforce: true, never_touch: [privat, host]}, {name: detect-only, reason: x}]\n")
	ts, note := h.sys().loadTargets()
	if _, ok := ts.Get("docker"); !ok || !strings.Contains(note, `"privat"`) {
		t.Errorf("typo accepted: %v %q", ts.Names(), note)
	}
}

func TestNFTablesProbeGetsTable(t *testing.T) {
	s := newHost(t, "x").sys()
	var got string
	s.NFTProbe = func(table string) (string, error) { got = table; return "ok", nil }
	rs := platformChecks(s, true, "warden_edge")
	if got != "warden_edge" || !strings.Contains(detail(rs, "nftables"), "inet warden_edge") {
		t.Errorf("probe table %q: %v", got, rs)
	}
}

func TestCommentStripsControlChars(t *testing.T) {
	f := Facts{Platform: inventory.Platform{Kind: inventory.Container, Detail: "x\rweb: {listen: 0.0.0.0:9478}"}}
	f.Target, _ = catalogue.Embedded().Get("host")
	out, err := Render(f, Options{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "\r") {
		t.Errorf("carriage return written into the config")
	}
}
