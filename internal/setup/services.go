package setup

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pax-k/warden/catalogue"
)

// Pick is one profile init chose, and why.
type Pick struct {
	Profile string
	Reasons []string // one per service that picked it
}

// LogSource is a log file init writes a source for.
type LogSource struct {
	Name, Path, Tag string
}

// loadServices reads the installed service list, else the embedded one.
func (s System) loadServices() (catalogue.Services, string) {
	for _, d := range []string{catalogue.Dir, "/usr/local/share/warden/catalogue"} {
		p := filepath.Join(d, "services.yaml")
		if !s.exists(p) {
			continue
		}
		sv, err := catalogue.LoadServices(s.P(p))
		if err != nil {
			return sv, err.Error() + "; using the built-in service list"
		}
		return sv, ""
	}
	return catalogue.EmbeddedServices(), ""
}

// hostEvidence is what init looks at besides log files: active systemd
// units, installed packages and listening ports. Each is empty when the
// tool is missing (a container, a minimal image).
type hostEvidence struct {
	units    map[string]bool
	packages map[string]bool
	ports    []int
}

func gatherEvidence(s System, ports []int) hostEvidence {
	ev := hostEvidence{units: map[string]bool{}, packages: map[string]bool{}, ports: ports}
	if b, err := s.run("systemctl", "list-units", "--type=service", "--state=active", "--no-legend", "--plain"); err == nil {
		for _, l := range lines(b) {
			if f := strings.Fields(l); len(f) > 0 {
				ev.units[f[0]] = true
			}
		}
	}
	if b, err := s.run("dpkg-query", "-W", "-f=${Package} ${Status}\n"); err == nil {
		for _, l := range lines(b) {
			if f := strings.Fields(l); len(f) >= 4 && f[len(f)-1] == "installed" {
				ev.packages[f[0]] = true
			}
		}
	} else if b, err := s.run("rpm", "-qa", "--qf", "%{NAME}\n"); err == nil {
		for _, l := range lines(b) {
			ev.packages[strings.TrimSpace(l)] = true
		}
	}
	return ev
}

func lines(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// seen lists what shows a service runs here, besides its log. A port is
// added only when claimed names no other service with evidence of its own:
// a listener does not say which server holds it.
func (ev hostEvidence) seen(sv catalogue.Service, claimed map[int]int) []string {
	out := ev.installed(sv)
	var ps []string
	for _, p := range sv.Ports {
		if slices.Contains(ev.ports, p) && claimed[p] == 1 {
			ps = append(ps, fmt.Sprint(p))
		}
	}
	if len(ps) > 0 && len(out) > 0 { // a port alone could be any server
		out = append(out, "listening on "+strings.Join(ps, ", "))
	}
	return out
}

// installed lists the active unit and the installed package of a service.
func (ev hostEvidence) installed(sv catalogue.Service) []string {
	var out []string
	for _, u := range sv.Units {
		if ev.units[u] {
			out = append(out, "unit "+u+" is active")
			break
		}
	}
	for _, p := range sv.Packages {
		if ev.packages[p] {
			out = append(out, "package "+p+" is installed")
			break
		}
	}
	return out
}

// claimedPorts counts, per port, the services that have a unit or package
// here and usually listen on it.
func (ev hostEvidence) claimedPorts(svcs []catalogue.Service) map[int]int {
	n := map[int]int{}
	for _, sv := range svcs {
		if len(ev.installed(sv)) == 0 {
			continue
		}
		for _, p := range sv.Ports {
			n[p]++
		}
	}
	return n
}

// sourceName keeps the names init wrote before profiles (auth, web, web1)
// for combined-format logs, so a re-init keeps source.file's saved
// position, and names the others after their service.
func sourceName(sv catalogue.Service, logs []LogSource) string {
	base := sv.Name
	if sv.Tag == "nginx" {
		base = "web"
	}
	name := base
	for i := 1; slices.ContainsFunc(logs, func(l LogSource) bool { return l.Name == name }); i++ {
		name = fmt.Sprint(base, i)
	}
	return name
}

// detectServices picks profiles from the service list. sshd's source is
// chosen by Detect (file or journal); here it only gets its reason.
func detectServices(s System, acct Account, f *Facts) {
	svcs, note := s.loadServices()
	if note != "" {
		f.Notes = append(f.Notes, note)
	}
	ev := gatherEvidence(s, f.Listening)
	claimed := ev.claimedPorts(svcs.Services)
	pick := func(profile, reason string) {
		for i := range f.Profiles {
			if f.Profiles[i].Profile == profile {
				f.Profiles[i].Reasons = append(f.Profiles[i].Reasons, reason)
				return
			}
		}
		f.Profiles = append(f.Profiles, Pick{Profile: profile, Reasons: []string{reason}})
	}
	for _, sv := range svcs.Services {
		seen := ev.seen(sv, claimed)
		if sv.Name == "sshd" {
			switch {
			case f.AuthLog != "":
				pick(sv.Profile, join(sv.Name, append([]string{"reads " + f.AuthLog}, seen...)))
			case f.Journald:
				pick(sv.Profile, join(sv.Name, append([]string{"reads the journal (sshd, sshd-session)"}, seen...)))
			}
			continue
		}
		var path string
		var unreadable []string
		for _, p := range sv.Logs {
			r, ok := s.readableBy(p, acct)
			switch {
			case !ok:
			case r && path == "":
				path = p
			case !r:
				unreadable = append(unreadable, p)
			}
		}
		if path != "" && sv.JSON && !firstLineIsJSON(s, path) {
			f.Notes = append(f.Notes, fmt.Sprintf("%s: %s is not JSON lines, so the %s profile is left out: %s", sv.Name, path, sv.Profile, sv.Hint))
			continue
		}
		switch {
		case path != "":
			pick(sv.Profile, join(sv.Name, append([]string{"reads " + path}, seen...)))
			f.Logs = append(f.Logs, LogSource{Name: sourceName(sv, f.Logs), Path: path, Tag: sv.Tag})
		case len(unreadable) > 0:
			f.Notes = append(f.Notes, fmt.Sprintf("%s: %s exists but is not readable by the warden user; left out (%s)", sv.Name, strings.Join(unreadable, ", "), sv.Hint))
		case len(seen) > 0:
			f.Notes = append(f.Notes, fmt.Sprintf("%s runs here (%s) but no access log was found; %s", sv.Name, strings.Join(seen, "; "), sv.Hint))
		}
	}
}

func join(name string, why []string) string { return name + ": " + strings.Join(why, "; ") }

// firstLineIsJSON reports whether the log's first line is a JSON object.
// An empty log passes: the service has not written yet.
func firstLineIsJSON(s System, path string) bool {
	fh, err := os.Open(s.P(path))
	if err != nil {
		return true // readableBy said yes; leave it to the parser
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			return strings.HasPrefix(l, "{")
		}
	}
	return true
}
