// Package inventory holds facts about the host warden runs on. Platform
// says what kind of machine or container this is and the evidence for it.
// Facts are read through a Reader so a test describes a platform as a
// directory tree. Later phases (E1a, H1) add more facts here.
package inventory

import (
	"bytes"
	"strings"
)

// Platform kinds.
const (
	Metal     = "metal"
	VM        = "vm"
	LXC       = "lxc"
	OpenVZ    = "openvz"
	Container = "container"
	K8sPod    = "k8s-pod"
	GVisor    = "gvisor"
	WSL       = "wsl"
	Unknown   = "unknown"
)

// Platform is what kind of host this is.
type Platform struct {
	Kind     string   `json:"kind"`
	Detail   string   `json:"detail,omitempty"`   // hypervisor, container runtime, ...
	Evidence []string `json:"evidence,omitempty"` // the lines the kind came from
}

// Reader reads the host. Paths are absolute host paths; setup.System maps
// them below its root.
type Reader interface {
	ReadFile(path string) ([]byte, error)
	Exists(path string) bool
	Getenv(key string) string
}

// gvisorVersion is the fixed /proc/version gVisor reports. It only changes
// the label: nftables probes fail under gVisor anyway.
const gvisorVersion = "#1 SMP Sun Jan 10 15:06:54 PST 2016"

// Detect works out the platform. It never fails: with no markers the kind
// is metal (bare metal shows none of them), or unknown when /proc/cpuinfo
// cannot be read.
func Detect(r Reader) Platform {
	read := func(p string) string {
		b, err := r.ReadFile(p)
		if err != nil {
			return ""
		}
		return string(b)
	}

	if v := read("/proc/version"); strings.Contains(v, gvisorVersion) {
		return Platform{Kind: GVisor, Detail: "gVisor", Evidence: []string{"/proc/version is gVisor's fixed string"}}
	}
	if r.Exists("/proc/vz") && !r.Exists("/proc/bc") {
		return Platform{Kind: OpenVZ, Detail: "OpenVZ/Virtuozzo container", Evidence: []string{"/proc/vz present and /proc/bc absent"}}
	}

	// Containers.
	var ev []string
	runtime := ""
	if env := read("/proc/1/environ"); env != "" {
		for _, kv := range bytes.Split([]byte(env), []byte{0}) {
			if v, ok := strings.CutPrefix(string(kv), "container="); ok && v != "" {
				runtime = v
				ev = append(ev, "container="+v+" in /proc/1/environ")
			}
		}
	}
	if r.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		ev = append(ev, "KUBERNETES_SERVICE_HOST is set")
		return Platform{Kind: K8sPod, Detail: orDefault(runtime, "Kubernetes pod"), Evidence: ev}
	}
	switch runtime {
	case "lxc", "lxc-libvirt", "incus":
		return Platform{Kind: LXC, Detail: runtime, Evidence: ev}
	}
	if r.Exists("/.dockerenv") {
		ev = append(ev, "/.dockerenv present")
		runtime = orDefault(runtime, "docker")
	}
	if r.Exists("/run/.containerenv") {
		ev = append(ev, "/run/.containerenv present")
		runtime = orDefault(runtime, "podman")
	}
	if len(ev) > 0 {
		return Platform{Kind: Container, Detail: runtime, Evidence: ev}
	}

	if rel := read("/proc/sys/kernel/osrelease"); strings.Contains(strings.ToLower(rel), "microsoft") {
		return Platform{Kind: WSL, Detail: "WSL2", Evidence: []string{"kernel release " + strings.TrimSpace(rel)}}
	}

	// Virtual machines.
	hv := ""
	if t := strings.TrimSpace(read("/sys/hypervisor/type")); t != "" {
		hv = t
		ev = append(ev, "/sys/hypervisor/type is "+t)
	}
	vendor := strings.TrimSpace(read("/sys/class/dmi/id/sys_vendor"))
	product := strings.TrimSpace(read("/sys/class/dmi/id/product_name"))
	if name := dmiHypervisor(vendor, product); name != "" {
		hv = orDefault(hv, name)
		ev = append(ev, "DMI "+strings.TrimSpace(vendor+" "+product))
	}
	if hasCPUFlag(read("/proc/cpuinfo"), "hypervisor") {
		ev = append(ev, "hypervisor CPU flag")
	}
	if len(ev) > 0 {
		return Platform{Kind: VM, Detail: orDefault(hv, "unknown hypervisor"), Evidence: ev}
	}
	if read("/proc/cpuinfo") == "" {
		return Platform{Kind: Unknown, Evidence: []string{"/proc/cpuinfo unreadable: cannot tell"}}
	}
	return Platform{Kind: Metal, Evidence: []string{"no container, hypervisor or WSL markers"}}
}

// dmiHypervisor names the hypervisor from DMI vendor and product strings.
func dmiHypervisor(vendor, product string) string {
	s := strings.ToLower(vendor + " " + product)
	for _, h := range []struct{ match, name string }{
		{"qemu", "KVM/QEMU"},
		{"kvm", "KVM/QEMU"},
		{"vmware", "VMware"},
		{"virtualbox", "VirtualBox"},
		{"innotek", "VirtualBox"},
		{"xen", "Xen"},
		{"microsoft corporation virtual", "Hyper-V"},
		{"amazon ec2", "AWS Nitro"},
		{"google compute engine", "Google Compute Engine"},
		{"digitalocean", "KVM (DigitalOcean)"},
		{"hetzner", "KVM (Hetzner)"},
		{"openstack", "OpenStack"},
		{"apple virtualization", "Apple Virtualization"},
		{"parallels", "Parallels"},
		{"bhyve", "bhyve"},
	} {
		if strings.Contains(s, h.match) {
			return h.name
		}
	}
	return ""
}

func hasCPUFlag(cpuinfo, flag string) bool {
	for _, line := range strings.Split(cpuinfo, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if k = strings.TrimSpace(k); k != "flags" && k != "Features" {
			continue
		}
		for _, f := range strings.Fields(v) {
			if f == flag {
				return true
			}
		}
	}
	return false
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
