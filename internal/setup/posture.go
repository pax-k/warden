package setup

import (
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/modules/auditor/sshd"
	"github.com/pax-k/warden/pkg/model"
)

// WardenSSHDDropIn is the sshd drop-in warden harden apply writes (ADR
// 0012). harden.SSHDDropIn is this path.
const WardenSSHDDropIn = "/etc/ssh/sshd_config.d/10-warden.conf"

// NFTChain is one nftables chain. Hook is the name of the hook a base
// chain sits on, read for its family ("input", "prerouting", "ingress", …);
// it is empty for a regular chain.
type NFTChain struct {
	Family string // ip, ip6, inet, arp, bridge or netdev
	Table  string
	Chain  string
	Hook   string
}

// hookName names hook number n in an nftables family. The numbers are
// per family: 0 is prerouting in ip, ip6, inet and bridge, input in arp
// and ingress in netdev.
func hookName(family string, n uint32) string {
	var names []string
	switch family {
	case "ip", "ip6", "inet", "bridge":
		names = []string{"prerouting", "input", "forward", "output", "postrouting", "ingress"}
	case "arp":
		names = []string{"input", "output", "forward"}
	case "netdev":
		names = []string{"ingress", "egress"}
	}
	if int(n) < len(names) {
		return names[n]
	}
	return "hook " + strconv.FormatUint(uint64(n), 10)
}

// checkPosture names what else on the host bans, filters or configures
// sshd beside warden: fail2ban, other nftables tables, and sshd drop-ins
// read before warden's. It also checks that the daemon's mount namespace
// still hides the paths its unit makes inaccessible. It reports Info and
// Warn, never Fail.
func checkPosture(s System, cfg *config.Config) []Result {
	var rs []Result
	rs = append(rs, checkFail2ban(s, cfg)...)
	table, _ := NFTablesActuator(cfg)
	rs = append(rs, checkOtherTables(s, table)...)
	rs = append(rs, checkSSHDDropIns(s)...)
	rs = append(rs, checkDockerMask(s)...)
	return rs
}

// checkFail2ban puts fail2ban's sshd ban time next to warden's first
// block_ip ban.
func checkFail2ban(s System, cfg *config.Config) []Result {
	if !systemdRunning(s) {
		return nil
	}
	if out, _ := s.run("systemctl", "is-active", "fail2ban"); strings.TrimSpace(string(out)) != "active" {
		return nil
	}
	// policy.Decide bans for at least the first step, capped by max_ttl,
	// and longer when a rule's ttl is longer.
	ours := "warden's first block_ip ban lasts at least "
	if steps := cfg.Policy.Escalation[model.ActBlockIP]; len(steps) > 0 {
		first := steps[0]
		if m := cfg.Policy.MaxTTL; m > 0 && m < first {
			first = m
		}
		ours += shortDuration(first)
	} else {
		ours = "warden's block_ip escalation is off, so each ban lasts its rule's ttl"
	}
	const both = "both ban; the two ban lists overlap but differ, so unban an address in each"
	if s.UID != 0 {
		return []Result{{Info, "fail2ban", "active; " + ours + "; run as root to check its sshd jail's ban time; " + both}}
	}
	out, err := s.run("fail2ban-client", "get", "sshd", "bantime")
	if err != nil {
		// fail2ban-client exits 255 on every failure. It prints the server's
		// error on stdout (an unknown jail "does not exist") and logs socket
		// errors (server not up yet) only on stderr.
		if strings.Contains(string(out), "does not exist") {
			return []Result{{Info, "fail2ban", "active with no sshd jail; " + ours}}
		}
		return []Result{{Info, "fail2ban", "active, but fail2ban-client cannot read its sshd jail (" + failReason(out, err) + "); " + ours + "; " + both}}
	}
	theirs := strings.TrimSpace(string(out))
	if n, err := strconv.Atoi(theirs); err == nil {
		if n < 0 {
			theirs = "forever"
		} else {
			theirs = shortDuration(time.Duration(n) * time.Second)
		}
	}
	return []Result{{Info, "fail2ban", "active; its sshd jail bans for " + theirs + ", " + ours + "; " + both}}
}

// failReason is what a failed command said: its last stdout line, else its
// last stderr line without the log prefix up to ERROR (fail2ban logs
// "<time> fail2ban [pid]: ERROR <message>"), else err. Unlike harden's
// cmdErr it keeps one line, for a doctor detail.
func failReason(out []byte, err error) string {
	last := func(b []byte) string {
		l := strings.TrimSpace(string(b))
		return l[strings.LastIndexByte(l, '\n')+1:]
	}
	if l := last(out); l != "" {
		return l
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if l := last(ee.Stderr); l != "" {
			if i := strings.Index(l, "ERROR"); i >= 0 {
				l = strings.TrimSpace(l[i+len("ERROR"):])
			}
			return l
		}
	}
	return err.Error()
}

// shortDuration drops the zero units time.Duration prints: 1h, 10m, 1h30m.
func shortDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// checkOtherTables names the other nftables tables with a base chain on
// the input or prerouting hook. Only ip, ip6 and inet are read: hook
// numbers mean other things in other families (netdev's 0 is ingress).
// firewalld's table is skipped: checkFirewalls names firewalld. ufw has no
// table of its own (it writes iptables rules), so a host with ufw on
// iptables-nft shows its ip filter table here.
func checkOtherTables(s System, table string) []Result {
	const check = "nftables tables"
	switch {
	case s.NFTChains == nil:
		return []Result{{Info, check, "listing other nftables tables needs Linux"}}
	case s.UID != 0:
		return []Result{{Info, check, "run as root to check for other nftables tables"}}
	}
	chains, err := s.NFTChains()
	if err != nil {
		return []Result{{Info, check, "cannot list nftables chains: " + err.Error()}}
	}
	var tables []string
	for _, c := range chains {
		if c.Family != "ip" && c.Family != "ip6" && c.Family != "inet" {
			continue
		}
		if c.Hook != "input" && c.Hook != "prerouting" {
			continue
		}
		if c.Family == "inet" && (c.Table == table || c.Table == "firewalld") {
			continue
		}
		if t := c.Family + " " + c.Table; !slices.Contains(tables, t) {
			tables = append(tables, t)
		}
	}
	if len(tables) == 0 {
		return nil
	}
	slices.Sort(tables)
	return []Result{{Info, check, fmt.Sprintf("%s also have chains on the input or prerouting hook: a drop in warden's table (inet %s) is final whichever runs first, and so is a drop in theirs",
		strings.Join(tables, ", "), table)}}
}

// checkSSHDDropIns warns when a file sshd reads before warden's drop-in
// sets one of the keywords warden harden fixes to a value it would fix:
// sshd keeps the first value, so warden's line would not take effect. A
// secure value set first (PermitRootLogin prohibit-password) gets no line.
func checkSSHDDropIns(s System) []Result {
	var unreadable []string
	read := func(name string) ([]byte, error) {
		b, err := s.readFile(name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) && name != WardenSSHDDropIn {
			unreadable = append(unreadable, name)
		}
		return b, err
	}
	// The drop-in as if it set every keyword: the first setting of each is
	// then either warden's or one read before it.
	lines := make([]string, 0, len(sshd.Keys))
	for _, k := range sshd.Keys {
		lines = append(lines, k+" warden")
	}
	order, reached, err := SSHDOrder(s.Root, read, nil, WardenSSHDDropIn, lines)
	if err != nil && !errors.Is(err, fs.ErrNotExist) && s.UID != 0 {
		return []Result{{Info, "sshd drop-in", "cannot read /etc/ssh/sshd_config: run as root to check"}}
	}
	if err != nil || !reached {
		return nil // no sshd, or no Include of the drop-in: harden plan says so
	}
	// The keys harden would plan a fix for: the auditor's checks on the
	// effective config, as sshd reads it today.
	current, _, err := SSHDOrder(s.Root, s.readFile, nil, WardenSSHDDropIn, nil)
	if err != nil {
		return nil
	}
	effective := map[string]string{}
	for _, st := range current {
		if _, set := effective[st.Key]; !set && !st.InMatch {
			effective[st.Key] = strings.ToLower(strings.Trim(st.Value, `"`))
		}
	}
	fixed := map[string]bool{}
	for _, f := range sshd.Check(effective) {
		if f.Fix != nil {
			fixed[strings.ToLower(f.Fix.Key)] = true
		}
	}
	var rs []Result
	seen := map[string]bool{}
	for _, st := range order {
		if st.InMatch || seen[st.Key] {
			continue
		}
		seen[st.Key] = true
		if st.File == WardenSSHDDropIn || !fixed[st.Key] {
			continue
		}
		i := slices.IndexFunc(sshd.Keys, func(k string) bool { return strings.EqualFold(k, st.Key) })
		if i < 0 {
			continue
		}
		rs = append(rs, Result{Warn, "sshd drop-in", fmt.Sprintf("%s:%d sets %s %s and is read before %s: sshd keeps the first value, so warden harden apply marks %s overridden",
			st.File, st.Line, sshd.Keys[i], st.Value, WardenSSHDDropIn, sshd.Keys[i])})
	}
	if len(rs) == 0 && len(unreadable) > 0 && s.UID != 0 {
		rs = append(rs, Result{Info, "sshd drop-in", "cannot read " + strings.Join(unreadable, ", ") + ": run as root to check"})
	}
	return rs
}

// checkDockerMask checks that the paths warden.service makes inaccessible
// are masked in the running daemon. A path that appeared after warden
// started (Docker installed later) is not masked until warden restarts.
// The paths come from the unit, so no Docker path is named here.
func checkDockerMask(s System) []Result {
	const check = "docker mask"
	if !systemdRunning(s) {
		return nil
	}
	if out, _ := s.run("systemctl", "is-active", "docker"); strings.TrimSpace(string(out)) != "active" {
		return nil
	}
	out, err := s.run("systemctl", "show", "-p", "MainPID", "-p", "InaccessiblePaths", "warden")
	if err != nil {
		return nil
	}
	var pid string
	var paths []string
	for _, l := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch k {
		case "MainPID":
			pid = v
		case "InaccessiblePaths":
			for _, p := range strings.Fields(v) {
				paths = append(paths, strings.TrimPrefix(p, "-"))
			}
		}
	}
	if len(paths) == 0 {
		return nil
	}
	if pid == "" || pid == "0" {
		return []Result{{Info, check, "Docker is active and warden is not running: the masks are checked once it runs"}}
	}
	if s.UID != 0 {
		return []Result{{Info, check, "Docker is active; run as root to check warden's mounts hide its paths"}}
	}
	mi, err := s.readFile("/proc/" + pid + "/mountinfo")
	if err != nil {
		return []Result{{Info, check, "cannot read warden's mountinfo: " + err.Error()}}
	}
	mounted := map[string]bool{}
	for _, l := range strings.Split(string(mi), "\n") {
		if f := strings.Fields(l); len(f) > 4 {
			mounted[unescapeMount(f[4])] = true
		}
	}
	var open []string
	for _, p := range paths {
		// systemd masks the target of a symlink (a data directory linked
		// to a data volume), so mountinfo lists the target.
		if t, ok := s.resolve(p); ok && !mounted[t] {
			open = append(open, p)
		}
	}
	if len(open) == 0 {
		return nil
	}
	return []Result{{Warn, check, strings.Join(open, ", ") + " is not masked in the running daemon (it appeared or was recreated after warden started), so warden can read it: restart warden (systemctl restart warden)"}}
}

// resolve follows the symlinks in a host path and returns the host path
// it ends at; ok is false when it does not exist.
func (s System) resolve(p string) (string, bool) {
	root := s.Root
	if root == "" {
		root = "/"
	}
	r, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", false
	}
	t, err := filepath.EvalSymlinks(s.P(p))
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(r, t)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return path.Clean("/" + filepath.ToSlash(rel)), true
}

// unescapeMount decodes mountinfo's octal escapes (\040 for a space).
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
