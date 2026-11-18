package inventory

import (
	"io/fs"
	"testing"
)

type tree struct {
	files map[string]string
	env   map[string]string
}

func (t tree) ReadFile(p string) ([]byte, error) {
	if s, ok := t.files[p]; ok {
		return []byte(s), nil
	}
	return nil, fs.ErrNotExist
}
func (t tree) Exists(p string) bool   { _, ok := t.files[p]; return ok }
func (t tree) Getenv(k string) string { return t.env[k] }

func TestDetect(t *testing.T) {
	for _, tc := range []struct {
		name, kind, detail string
		files              map[string]string
		env                map[string]string
	}{
		{name: "bare metal", kind: Metal, files: map[string]string{"/proc/cpuinfo": "flags\t: fpu vme sse2\n", "/sys/class/dmi/id/sys_vendor": "Dell Inc.\n"}},
		{name: "kvm by dmi and flag", kind: VM, detail: "KVM/QEMU", files: map[string]string{
			"/proc/cpuinfo": "flags\t: fpu hypervisor sse2\n", "/sys/class/dmi/id/sys_vendor": "QEMU\n", "/sys/class/dmi/id/product_name": "Standard PC (Q35 + ICH9, 2009)\n"}},
		{name: "xen", kind: VM, detail: "xen", files: map[string]string{"/sys/hypervisor/type": "xen\n"}},
		{name: "microvm without dmi", kind: VM, detail: "unknown hypervisor", files: map[string]string{"/proc/cpuinfo": "flags\t: hypervisor\n"}},
		{name: "wsl", kind: WSL, files: map[string]string{"/proc/sys/kernel/osrelease": "5.15.153.1-microsoft-standard-WSL2\n", "/proc/cpuinfo": "flags: hypervisor\n"}},
		{name: "docker", kind: Container, detail: "docker", files: map[string]string{"/.dockerenv": "", "/proc/cpuinfo": "flags: hypervisor\n"}},
		{name: "podman", kind: Container, detail: "podman", files: map[string]string{"/run/.containerenv": "", "/proc/1/environ": "container=podman\x00HOME=/\x00"}},
		{name: "nspawn", kind: Container, detail: "systemd-nspawn", files: map[string]string{"/proc/1/environ": "container=systemd-nspawn\x00"}},
		{name: "lxc", kind: LXC, detail: "lxc", files: map[string]string{"/proc/1/environ": "PATH=/bin\x00container=lxc\x00", "/proc/cpuinfo": "flags: hypervisor\n"}},
		{name: "k8s pod", kind: K8sPod, files: map[string]string{"/.dockerenv": ""}, env: map[string]string{"KUBERNETES_SERVICE_HOST": "10.96.0.1"}},
		{name: "openvz", kind: OpenVZ, files: map[string]string{"/proc/vz": "", "/proc/1/environ": "container=lxc\x00"}},
		{name: "openvz host node is not a container", kind: Metal, files: map[string]string{"/proc/vz": "", "/proc/bc": "", "/proc/cpuinfo": "flags: fpu\n"}},
		{name: "no /proc", kind: Unknown, files: map[string]string{}},
		{name: "gvisor", kind: GVisor, files: map[string]string{"/proc/version": "Linux version 4.4.0 #1 SMP Sun Jan 10 15:06:54 PST 2016\n", "/.dockerenv": ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Detect(tree{tc.files, tc.env})
			if p.Kind != tc.kind {
				t.Fatalf("kind %q, want %q (%+v)", p.Kind, tc.kind, p)
			}
			if tc.detail != "" && p.Detail != tc.detail {
				t.Errorf("detail %q, want %q", p.Detail, tc.detail)
			}
			if len(p.Evidence) == 0 {
				t.Error("no evidence")
			}
		})
	}
}
