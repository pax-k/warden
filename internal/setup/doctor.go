package setup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/hostid"
	"github.com/pax-k/warden/internal/intel"
	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/internal/thresholds"
	"github.com/pax-k/warden/modules/enricher/iplist"
	"github.com/pax-k/warden/pkg/module"
)

// Result statuses. Only Fail makes doctor exit non-zero.
const (
	OK   = "ok"
	Info = "info"
	Warn = "warn"
	Fail = "fail"
)

// Result is one doctor check.
type Result struct {
	Status string `json:"status"`
	Check  string `json:"check"`
	Detail string `json:"detail"`
}

// HealthFunc asks a running daemon for its health over the ctl socket.
type HealthFunc func(ctx context.Context, socket string) (core.Health, error)

// Doctor checks an install: config, the warden user, log sources,
// never-touch, services, the enforcer socket, daemon health, the platform
// and its probes (nftables, network namespace, datapath), other firewalls,
// what else bans or sets sshd beside warden, the clock, and data files nothing uses.
func Doctor(ctx context.Context, s System, configPath string, health HealthFunc) []Result {
	var rs []Result
	add := func(status, check, format string, a ...any) {
		rs = append(rs, Result{status, check, fmt.Sprintf(format, a...)})
	}

	cfg, err := config.Load(s.P(configPath))
	if err != nil {
		add(Fail, "config", "%s: %v (write one with: warden init)", configPath, err)
		return rs
	}
	add(OK, "config", "%s: %d sources, %d auditors", configPath, len(cfg.Sources), len(cfg.Auditors))
	if cfg.Policy.Mode == policy.ModeDryRun {
		add(Info, "policy", "dry-run: warden records what it would block and blocks nothing")
	} else {
		add(Info, "policy", "mode %s: bans are applied", cfg.Policy.Mode)
	}

	switch id, err := hostid.Read(s.P(cfg.DataDir)); {
	case err != nil:
		add(Warn, "host id", "%v", err)
	case id == "":
		add(Info, "host id", "none yet: the daemon makes one in %s on its first start", hostid.Path(cfg.DataDir))
	default:
		add(Info, "host id", "%s", id)
	}

	acct, haveUser := s.daemonAccount()
	if haveUser {
		add(OK, "user", "warden (uid %d)", acct.UID)
	} else {
		add(Fail, "user", "no warden user: create it with useradd --system --no-create-home --shell /usr/sbin/nologin warden")
	}

	rs = append(rs, checkSources(s, cfg, acct, haveUser)...)
	rs = append(rs, checkNeverTouch(s, cfg)...)
	rs = append(rs, checkServices(s)...)
	rs = append(rs, checkEnforcerSocket(s, cfg)...)
	rs = append(rs, checkHealth(ctx, s, cfg, health)...)
	rs = append(rs, checkPlatform(s, cfg)...)
	rs = append(rs, checkFirewalls(s)...)
	rs = append(rs, checkPosture(s, cfg)...)
	rs = append(rs, checkClock(s)...)
	rs = append(rs, checkFeedURLs(cfg)...)
	rs = append(rs, checkSenders(s, cfg, configPath)...)
	rs = append(rs, checkCascade(s, cfg)...)
	rs = append(rs, checkExecAudit(s, cfg)...)
	rs = append(rs, checkDataFiles(s, cfg)...)
	return rs
}

// checkSenders lists every enabled module that sends data off the host,
// with its sends label and destination (ADR 0011).
func checkSenders(s System, cfg *config.Config, configPath string) []Result {
	var specs []config.ModuleSpec
	for _, l := range [][]config.ModuleSpec{cfg.Sources, cfg.Parsers, cfg.Enrichers, cfg.Detectors, cfg.Auditors, cfg.Notifiers, cfg.Exporters, cfg.Enforcer.Actuators} {
		specs = append(specs, l...)
	}
	if cfg.Analyst.Enabled {
		specs = append(specs, cfg.Analyst.ModuleSpec)
	}
	if cfg.Chat.Enabled {
		specs = append(specs, cfg.Chat.ModuleSpec)
	}
	if cfg.Scorer.Enabled {
		specs = append(specs, cfg.Scorer.ModuleSpec)
	}
	if cfg.Agent.Proactive() {
		// The agent sends through its chat provider; name it as the agent so
		// the line says which part of warden does it.
		sp := cfg.Agent.ModuleSpec
		if sp.Name == "" {
			sp.Name = "agent (" + sp.Module + ")"
		}
		specs = append(specs, sp)
	}
	var rs []Result
	for _, sp := range specs {
		o, ok := module.SendsOf(sp.Module)
		if !ok {
			rs = append(rs, Result{Warn, "sends " + sp.DisplayName(), sp.Module + " declares no sends label: what it sends off the host is unknown"})
			continue
		}
		if o.Sends == module.SendsNothing {
			continue
		}
		detail := fmt.Sprintf("%s data to %s", o.Sends, o.To)
		if def, ok := keyedModules[sp.Module]; ok && !envHasKey(s, configPath, keyEnv(sp, def)) {
			detail += "; idle: no " + keyEnv(sp, def) + " in the environment or warden.env, so nothing is sent"
		}
		rs = append(rs, Result{Info, "sends " + sp.DisplayName(), detail})
	}
	// The hub pull (W2) is not a module: it sends this host's key only.
	if cfg.Hub.URL != "" {
		r := Result{Info, "sends hub", "own data (this host's key) to " + cfg.Hub.URL + ", to pull the bans other hosts' operators approved"}
		if !envHasKey(s, configPath, cfg.Hub.TokenEnv) {
			r.Status, r.Detail = Warn, r.Detail+"; no "+cfg.Hub.TokenEnv+" in the environment or warden.env, so nothing is pulled"
		}
		rs = append(rs, r)
	}
	return rs
}

// checkCascade reads the thresholds file the cascade needs (J3), so a
// wrong path shows here and not only in the daemon's health.
func checkCascade(s System, cfg *config.Config) []Result {
	if !cfg.Scorer.Enabled || cfg.Scorer.Shadow == nil || *cfg.Scorer.Shadow {
		return nil
	}
	th, err := thresholds.Read(s.P(cfg.Scorer.Thresholds))
	if err != nil {
		return []Result{{Warn, "cascade", fmt.Sprintf("%v: the LLM decides every incident until warden eval writes the file", err)}}
	}
	cut := th.Intent()
	if cut.Act >= thresholds.Never {
		return []Result{{Info, "cascade", fmt.Sprintf("%s: act never for %s, the LLM decides every incident", cfg.Scorer.Thresholds, th.ModelVersion())}}
	}
	return []Result{{OK, "cascade", fmt.Sprintf("the LLM is skipped at or above %.2f for %s (%d labels)", cut.Act, th.ModelVersion(), th.Labels)}}
}

// execAuditKey is the key of warden's documented audit rule (E5).
const execAuditKey = "warden-exec"

// execAuditFix is how to add the documented rule: warden never installs
// audit rules itself.
const execAuditFix = "sudo cp /usr/share/doc/warden/warden-exec.rules /etc/audit/rules.d/ (keep your service users), then sudo augenrules --load"

// checkExecAudit explains what parser.auditd needs (E5): auditd, the audit
// rule with the key warden-exec, and a source reading audit.log.
func checkExecAudit(s System, cfg *config.Config) []Result {
	used := false
	for _, p := range cfg.Parsers {
		used = used || p.Module == "parser.auditd"
	}
	if !used {
		return nil
	}
	var rs []Result
	fed := false
	for _, src := range cfg.Sources {
		fed = fed || src.Tag == "auditd"
	}
	if !fed {
		rs = append(rs, Result{Warn, "exec auditing", "parser.auditd has no source: add a source.file on /var/log/audit/audit.log with tag: auditd"})
	}
	if !s.hasCommand("auditctl") {
		return append(rs, Result{Warn, "exec auditing", "auditd is not installed (apt install auditd), so no proc.exec events; then " + execAuditFix})
	}
	if out, err := s.run("auditctl", "-l"); err == nil {
		if strings.Contains(string(out), "key="+execAuditKey) || strings.Contains(string(out), "-k "+execAuditKey) {
			return append(rs, Result{OK, "exec auditing", "the audit rule with key " + execAuditKey + " is loaded"})
		}
		return append(rs, Result{Warn, "exec auditing", "no loaded audit rule has key " + execAuditKey + ", so service users' execs are not recorded: " + execAuditFix})
	}
	// Not root: auditctl -l needs it. The rule files are readable.
	files, _ := filepath.Glob(s.P("/etc/audit/rules.d/*.rules"))
	files = append(files, s.P("/etc/audit/audit.rules"))
	for _, f := range files {
		if b, err := os.ReadFile(f); err == nil && strings.Contains(string(b), execAuditKey) {
			return append(rs, Result{Info, "exec auditing", "an audit rule with key " + execAuditKey + " is in " + strings.TrimPrefix(f, s.Root) + "; run warden doctor as root to see that it is loaded"})
		}
	}
	return append(rs, Result{Warn, "exec auditing", "no audit rule with key " + execAuditKey + " in /etc/audit: " + execAuditFix})
}

// keyedModules are the senders that stay idle without an API key, with
// the variable their api_key_env defaults to.
var keyedModules = map[string]string{"analyst.anthropic": "ANTHROPIC_API_KEY", "scorer.jev": "TYPESAFE_API_KEY"}

func keyEnv(sp config.ModuleSpec, def string) string {
	var c struct {
		APIKeyEnv string `yaml:"api_key_env"`
	}
	_ = sp.Cfg().Decode(&c)
	if c.APIKeyEnv == "" {
		return def
	}
	return c.APIKeyEnv
}

// envHasKey reports whether key is set for the daemon: in warden.env next
// to the config (read by warden.service), or in this environment.
func envHasKey(s System, configPath, key string) bool {
	if s.env(key) != "" {
		return true
	}
	b, err := s.readFile(filepath.Join(filepath.Dir(configPath), "warden.env"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && strings.TrimSpace(k) == key && strings.Trim(strings.TrimSpace(v), `"'`) != "" {
			return true
		}
	}
	return false
}

// checkFeedURLs warns about lists fetched over plain http: anyone on the
// path can rewrite them, so they enrich and monitor but are never promoted.
func checkFeedURLs(cfg *config.Config) []Result {
	var rs []Result
	for _, s := range cfg.Enrichers {
		if s.Module != "enricher.iplist" {
			continue
		}
		_, lists, err := iplist.ParseConfig(s.Cfg())
		if err != nil {
			continue // config check reports it
		}
		for _, l := range lists {
			if intel.PlainHTTP(l.URL) {
				rs = append(rs, Result{Warn, "intel " + l.Name, "fetched over plain http: it can be tampered with on the way and cannot be promoted to a feed set; use https"})
			}
		}
	}
	return rs
}

// Failed reports whether any result failed.
func Failed(rs []Result) bool {
	for _, r := range rs {
		if r.Status == Fail {
			return true
		}
	}
	return false
}

func checkSources(s System, cfg *config.Config, acct Account, haveUser bool) []Result {
	var rs []Result
	if len(cfg.Sources) == 0 {
		return []Result{{Warn, "sources", "no sources configured: warden sees nothing"}}
	}
	for _, src := range cfg.Sources {
		name := "source " + src.DisplayName()
		switch src.Module {
		case "source.file":
			var c struct {
				Path string `yaml:"path"`
			}
			if err := src.Config.Decode(&c); err != nil || c.Path == "" {
				rs = append(rs, Result{Fail, name, "no path configured"})
				continue
			}
			r, ok := s.readableBy(c.Path, acct)
			switch {
			case !ok:
				rs = append(rs, Result{Warn, name, c.Path + " does not exist yet; warden waits for it"})
			case !haveUser:
				rs = append(rs, Result{Info, name, c.Path + " exists; readability not checked without the warden user"})
			case r:
				rs = append(rs, Result{OK, name, c.Path + " readable by warden"})
			default:
				rs = append(rs, Result{Fail, name, c.Path + " is not readable by the warden user (groups: warden " + strings.Join(DaemonGroups, " ") + "): fix its group or mode, or read the journal instead"})
			}
		case "source.journald":
			if !s.hasCommand("journalctl") {
				rs = append(rs, Result{Fail, name, "journalctl not found"})
			} else if _, ok := s.lookupGroup("systemd-journal"); !ok {
				rs = append(rs, Result{Warn, name, "no systemd-journal group: the daemon may not see system logs"})
			} else {
				rs = append(rs, Result{OK, name, "journalctl present; the daemon reads it as group systemd-journal"})
			}
		default:
			rs = append(rs, Result{Info, name, src.Module + ": not checked"})
		}
	}
	return append(rs, checkFaultSource(cfg)...)
}

// checkFaultSource warns when parser.fault is configured but no source can
// feed it: a journald source with kernel or matches (its trusted records are
// tagged fault), or a source tagged with one of the parser's tags.
func checkFaultSource(cfg *config.Config) []Result {
	tags := map[string]bool{}
	found := false
	for _, p := range cfg.Parsers {
		if p.Module != "parser.fault" {
			continue
		}
		found = true
		var c struct {
			Tags []string `yaml:"tags"`
		}
		_ = p.Config.Decode(&c)
		if len(c.Tags) == 0 {
			c.Tags = []string{"fault"}
		}
		for _, t := range c.Tags {
			tags[t] = true
		}
	}
	if !found {
		return nil
	}
	for _, src := range cfg.Sources {
		if tags[src.Tag] {
			return []Result{{OK, "faults", "parser.fault reads source " + src.DisplayName()}}
		}
		if src.Module == "source.journald" {
			var c struct {
				Kernel  bool       `yaml:"kernel"`
				Matches [][]string `yaml:"matches"`
			}
			if src.Config.Decode(&c) == nil && (c.Kernel || len(c.Matches) > 0) {
				return []Result{{OK, "faults", "parser.fault reads the journal's fault records (source " + src.DisplayName() + ")"}}
			}
		}
	}
	return []Result{{Info, "faults", "parser.fault has no source feeding it: add a source.journald with kernel: true, or tag a log source fault, to record service crashes"}}
}

func checkNeverTouch(s System, cfg *config.Config) []Result {
	prefixes := cfg.NeverTouch()
	for _, p := range prefixes {
		if p.Bits() == 0 {
			return []Result{{Fail, "never-touch", p.String() + " protects every address: warden can never ban anything"}}
		}
	}
	var rs []Result
	for _, a := range SessionAddrs(s) {
		if !policy.Protected(a.IP, prefixes) {
			rs = append(rs, Result{Warn, "never-touch", fmt.Sprintf("%s (%s) is not in never_touch: in enforce mode a mistyped password could ban it", a.IP, a.Iface)})
		}
	}
	if len(rs) == 0 {
		rs = append(rs, Result{OK, "never-touch", fmt.Sprintf("%d entries; every logged-in session is covered", len(cfg.Policy.NeverTouch))})
	}
	return rs
}

func systemdRunning(s System) bool { return s.exists("/run/systemd/system") }

func checkServices(s System) []Result {
	if !systemdRunning(s) {
		return []Result{{Info, "services", "systemd is not running here; service checks skipped"}}
	}
	var rs []Result
	for _, u := range []string{"warden-enforcer", "warden"} {
		out, _ := s.run("systemctl", "is-active", u)
		state := strings.TrimSpace(string(out))
		if state != "active" {
			rs = append(rs, Result{Fail, u, fmt.Sprintf("%s (see: journalctl -u %s -n 50)", orUnknown(state), u)})
			continue
		}
		en, _ := s.run("systemctl", "is-enabled", u)
		if e := strings.TrimSpace(string(en)); e != "enabled" {
			rs = append(rs, Result{Warn, u, "active but " + orUnknown(e) + ": it will not start at boot (systemctl enable " + u + ")"})
			continue
		}
		rs = append(rs, Result{OK, u, "active and enabled"})
	}
	return rs
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func checkEnforcerSocket(s System, cfg *config.Config) []Result {
	if cfg.Enforcer.Embedded {
		return []Result{{Info, "enforcer socket", "enforcer is embedded in the daemon (development only)"}}
	}
	path := cfg.Enforcer.Socket
	st, err := os.Stat(s.P(path))
	if err != nil {
		return []Result{{Fail, "enforcer socket", path + " missing: is warden-enforcer running?"}}
	}
	if st.Mode()&fs.ModeSocket == 0 {
		return []Result{{Fail, "enforcer socket", path + " is not a socket"}}
	}
	if cfg.Enforcer.SocketGroup != "" {
		gid, ok := s.lookupGroup(cfg.Enforcer.SocketGroup)
		sys, isStat := st.Sys().(*syscall.Stat_t)
		if ok && isStat && int(sys.Gid) != gid {
			return []Result{{Fail, "enforcer socket", fmt.Sprintf("%s has group %d, want %s (%d): the daemon cannot reach it", path, sys.Gid, cfg.Enforcer.SocketGroup, gid)}}
		}
	}
	return []Result{{OK, "enforcer socket", path}}
}

func checkHealth(ctx context.Context, s System, cfg *config.Config, health HealthFunc) []Result {
	if health == nil {
		return nil
	}
	if _, err := os.Stat(s.P(cfg.CtlSocket)); err != nil {
		return []Result{{Fail, "daemon", cfg.CtlSocket + " missing: is warden running?"}}
	}
	h, err := health(ctx, s.P(cfg.CtlSocket))
	if errors.Is(err, fs.ErrPermission) || (err != nil && strings.Contains(err.Error(), "permission denied")) {
		return []Result{{Info, "daemon", "cannot read " + cfg.CtlSocket + ": run doctor as root or as a member of group warden"}}
	}
	if err != nil {
		return []Result{{Fail, "daemon", err.Error()}}
	}
	status := map[string]string{core.HealthOK: OK, core.HealthOff: OK, core.HealthWarn: Warn, core.HealthFail: Fail}[h.Status]
	if status == "" {
		status = Warn
	}
	var bad []string
	for _, it := range h.Items {
		if it.Status == core.HealthWarn || it.Status == core.HealthFail {
			bad = append(bad, fmt.Sprintf("%s %s: %s", it.Component, it.Status, it.Reason))
		}
	}
	if len(bad) == 0 {
		return []Result{{status, "daemon", "healthy"}}
	}
	return []Result{{status, "daemon", strings.Join(bad, "; ")}}
}

// checkPlatform reports the platform with its evidence, the capability
// probes, and the enforce verdict. Only a wrong network namespace fails;
// probes that cannot run report unknown and never fail.
func checkPlatform(s System, cfg *config.Config) []Result {
	table, uses := NFTablesActuator(cfg)
	return platformChecks(s, uses, table)
}

// NFTablesActuator reports whether the enforcer bans with actuator.nftables,
// and in which inet table ("warden" unless its config names another).
func NFTablesActuator(cfg *config.Config) (table string, ok bool) {
	for _, a := range cfg.Enforcer.Actuators {
		if a.Module != "actuator.nftables" {
			continue
		}
		var c struct {
			Table string `yaml:"table"`
		}
		_ = a.Config.Decode(&c) // config validation reports a bad block
		if c.Table == "" {
			c.Table = "warden"
		}
		return c.Table, true
	}
	return "warden", false
}

// platformChecks are checkPlatform's lines; uses says whether the config
// has actuator.nftables, and table is the inet table it uses.
func platformChecks(s System, uses bool, table string) []Result {
	var rs []Result
	add := func(status, check, detail string) { rs = append(rs, Result{status, check, detail}) }

	p := s.Platform()
	desc := p.Kind
	if p.Detail != "" {
		desc += " (" + p.Detail + ")"
	}
	add(Info, "platform", desc+": "+strings.Join(p.Evidence, "; "))

	netns := NetNS(s, p)
	add(map[string]string{ProbeOK: OK, ProbeBad: Fail, ProbeUnknown: Info}[netns.State], "netns", netns.Detail)

	nft := NFTables(s, table)
	switch {
	case !uses:
		add(Info, "nftables", "not used (no actuator.nftables)")
	case nft.State == ProbeOK:
		add(OK, "nftables", nft.Detail+"; warden keeps to its own table, inet "+table)
	case nft.State == ProbeBad:
		add(Fail, "nftables", nft.Detail)
	default:
		add(Info, "nftables", nft.Detail)
	}

	dp := Datapath(s)
	add(map[string]string{ProbeOK: OK, ProbeBad: Warn, ProbeUnknown: Info}[dp.State], "datapath", dp.Detail)

	vis := Visible(s)
	add(map[string]string{ProbeOK: OK, ProbeBad: Info}[vis.State], "host view", vis.Detail)

	verdict, _, reason := Verdict(p, netns, nft)
	switch {
	case verdict == VerdictEnforce && nft.State == ProbeUnknown:
		add(OK, "enforce", "bans should work here (nftables not probed: "+nft.Detail+")")
	case verdict == VerdictEnforce:
		add(OK, "enforce", VerdictLine(verdict, reason))
	case verdict == VerdictHost:
		add(Fail, "enforce", VerdictLine(verdict, reason))
	case uses:
		add(Warn, "enforce", VerdictLine(verdict, reason))
	default:
		add(Info, "enforce", VerdictLine(verdict, reason)+"; this config has no actuator.nftables")
	}
	return rs
}

func checkFirewalls(s System) []Result {
	var found []string
	if b, err := s.readFile("/etc/ufw/ufw.conf"); err == nil && strings.Contains(string(b), "ENABLED=yes") {
		found = append(found, "ufw")
	}
	if systemdRunning(s) {
		if out, _ := s.run("systemctl", "is-active", "firewalld"); strings.TrimSpace(string(out)) == "active" {
			found = append(found, "firewalld")
		}
	}
	if len(found) == 0 {
		return nil
	}
	return []Result{{Info, "firewall", strings.Join(found, " and ") + " active: they coexist, warden only uses its own table and drops before their rules"}}
}

func checkClock(s System) []Result {
	out, err := s.run("timedatectl", "show", "-p", "NTPSynchronized", "--value")
	if err != nil {
		return nil
	}
	if strings.TrimSpace(string(out)) == "yes" {
		return []Result{{OK, "clock", "synchronised"}}
	}
	return []Result{{Warn, "clock", "not synchronised: rule windows and ban lengths depend on it (timedatectl set-ntp true)"}}
}
