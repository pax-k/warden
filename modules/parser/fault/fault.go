// Package fault turns "a service broke" lines into service.fault events,
// whatever the runtime (E2): kernel segfaults and OOM kills, systemd core
// dumps and unit crashes, nginx and PHP-FPM workers killed by a signal, PHP
// memory limits and JVM fatal errors. Faults have no source address, so
// they never lead to a ban; rules on them alert (service-crash-loop).
//
// Journal records reach it tagged "fault" only when journald itself says
// they come from the kernel, systemd-coredump or PID 1 (source.journald).
// Log files (kern.log, syslog, nginx's error log, PHP-FPM's log) come with
// the tag their source is configured with; a local user who can write to
// those files can make a fault event, which costs an alert, never a ban.
package fault

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/pax-k/warden/modules/parser/internal/syslog"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("parser.fault", func() module.Module { return &Parser{} })
	module.DeclareSends("parser.fault", module.SendsNothing, "")
}

// Parser implements module.Parser.
type Parser struct {
	tags  map[string]bool
	clock clock.Clock
}

type config struct {
	Tags []string `yaml:"tags"` // default [fault]
}

func (p *Parser) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg := config{Tags: []string{"fault"}}
	if c != nil {
		if err := c.Decode(&cfg); err != nil {
			return err
		}
	}
	p.tags = map[string]bool{}
	for _, t := range cfg.Tags {
		p.tags[t] = true
	}
	p.clock = d.Clock
	if p.clock == nil {
		p.clock = clock.Real{}
	}
	return nil
}

// Emits implements module.KindEmitter.
func (p *Parser) Emits() []string { return []string{model.KindServiceFault} }

func (p *Parser) Accepts(r *model.RawRecord) bool { return p.tags[r.Tag] }

var (
	// kernel
	reSegv  = regexp.MustCompile(`(?:^|\s)(\S{1,64}?)\[(\d+)\]: segfault at \S+ ip \S+ sp \S+ error \d+`)
	reTrap  = regexp.MustCompile(`traps: (\S{1,64}?)\[(\d+)\] (general protection|trap invalid opcode|trap divide error)`)
	reOOM   = regexp.MustCompile(`Out of memory: Killed process (\d+) \(([^)]{1,64})\)`)
	reOOMcg = regexp.MustCompile(`Memory cgroup out of memory: Killed process (\d+) \(([^)]{1,64})\)`)
	// systemd-coredump (the message; structured COREDUMP_* fields win)
	reCore = regexp.MustCompile(`^Process (\d+) \(([^)]{1,64})\) of user (\d+) (?:dumped core|terminated abnormally with signal (\d+)/([A-Z]+))`)
	// PID 1
	reUnitExit    = regexp.MustCompile(`^(\S{1,128}\.service): Main process exited, code=(dumped|killed), status=\d+/([A-Z]+)`)
	reUnitRestart = regexp.MustCompile(`^(\S{1,128}\.service): Scheduled restart job, restart counter is at (\d+)`)
	reUnitStop    = regexp.MustCompile(`^Stopping (\S{1,128}\.service)\b`)
	// nginx error log: "2026/11/19 05:00:00 [alert] 1234#0: worker process 5678 exited on signal 11"
	reNginx = regexp.MustCompile(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[alert\] \d+#\d+: worker process (\d+) exited on signal (\d+)`)
	// PHP-FPM: "[19-Nov-2026 05:00:00] WARNING: [pool www] child 5678 exited on signal 11 (SIGSEGV - core dumped) …"
	reFPM = regexp.MustCompile(`^\[(\d\d-[A-Z][a-z]{2}-\d{4} \d\d:\d\d:\d\d)\] WARNING: \[pool ([^\]]{1,64})\] child (\d+) exited on signal (\d+) \((SIG[A-Z]+)`)
	// "… after 3612.345678 seconds from start": how long the child ran.
	reFPMUp = regexp.MustCompile(` after (\d{1,10}(?:\.\d{1,9})?) seconds from start`)
	// PHP error log: "[19-Nov-2026 05:00:00 UTC] PHP Fatal error:  Allowed memory size of 134217728 bytes exhausted …"
	rePHPMem = regexp.MustCompile(`^(?:\[(\d\d-[A-Z][a-z]{2}-\d{4} \d\d:\d\d:\d\d)(?: [A-Za-z/_]+)?\] )?PHP Fatal error:\s+Allowed memory size of \d+ bytes exhausted`)
	// JVM, on its stdout (journald) or in hs_err files
	reJVM = regexp.MustCompile(`^# A fatal error has been detected by the Java Runtime Environment`)
	// "[ 1234.567890] " before kernel messages in kern.log
	reKTime = regexp.MustCompile(`^\[\s*\d+\.\d+\]\s*`)
)

// signalName maps Linux signal numbers to names.
func signalName(n string) string {
	switch n {
	case "4":
		return "ILL"
	case "6":
		return "ABRT"
	case "7":
		return "BUS"
	case "8":
		return "FPE"
	case "9":
		return "KILL"
	case "11":
		return "SEGV"
	}
	return n
}

// faultOf names the fault a signal means.
func faultOf(sig string) string {
	switch strings.TrimPrefix(sig, "SIG") {
	case "SEGV", "BUS", "ILL", "FPE":
		return "segv"
	case "ABRT":
		return "abort"
	}
	return "signal"
}

// journalOrigin says which trusted fault origin a journal record comes
// from, by the fields journald sets itself: "kernel", "systemd-coredump",
// "systemd" (PID 1) or "". Records without those fields (older sources,
// replays) are judged by their identifier.
func journalOrigin(meta map[string]string) string {
	if _, ok := meta["comm"]; !ok {
		switch meta["ident"] {
		case "kernel", "systemd-coredump", "systemd":
			return meta["ident"]
		}
		return ""
	}
	switch {
	case meta["_TRANSPORT"] == "kernel":
		return "kernel"
	case meta["comm"] == "systemd-coredump" && meta["uid"] == "0":
		return "systemd-coredump"
	case meta["pid"] == "1" && meta["uid"] == "0":
		return "systemd"
	}
	return ""
}

// stopSignal is a signal a service dies of on an ordinary stop.
func stopSignal(sig string) bool {
	switch sig {
	case "TERM", "INT", "HUP", "PIPE", "QUIT":
		return true
	}
	return false
}

func (p *Parser) Parse(r *model.RawRecord) ([]model.Event, error) {
	msg, t, ident := r.Line, r.Time, r.Meta["ident"]
	journal := r.Meta["ident"] != "" || r.Meta["_TRANSPORT"] != "" || r.Meta["comm"] != ""
	if journal {
		// A journal record speaks for the kernel, systemd-coredump or PID 1
		// only when journald says it comes from there (a source configured
		// with tag: fault tags everything it reads).
		ident = journalOrigin(r.Meta)
	} else if h, m, ok := syslog.Parse(r.Line, p.clock.Now()); ok {
		msg, t, ident = m, h.Time, h.Ident
	}
	msg = reKTime.ReplaceAllString(msg, "")
	f := map[string]string{}
	set := func(kv ...string) {
		for i := 0; i+1 < len(kv); i += 2 {
			if kv[i+1] != "" {
				f[kv[i]] = kv[i+1]
			}
		}
	}
	switch {
	case (r.Meta["COREDUMP_PID"] != "" || r.Meta["COREDUMP_COMM"] != "") && ident == "systemd-coredump":
		// systemd-coredump's structured fields, from a trusted record.
		sig := strings.TrimPrefix(r.Meta["COREDUMP_SIGNAL_NAME"], "SIG")
		set(model.FieldFault, "core", model.FieldOrigin, "systemd-coredump", model.FieldPID, r.Meta["COREDUMP_PID"],
			model.FieldComm, r.Meta["COREDUMP_COMM"], model.FieldUID, r.Meta["COREDUMP_UID"], model.FieldUnit, r.Meta["COREDUMP_UNIT"], model.FieldSignal, sig)
	default:
		if m := reSegv.FindStringSubmatch(msg); m != nil && ident == "kernel" {
			set(model.FieldFault, "segv", model.FieldOrigin, "kernel", model.FieldComm, m[1], model.FieldPID, m[2], model.FieldSignal, "SEGV")
		} else if m := reTrap.FindStringSubmatch(msg); m != nil && ident == "kernel" {
			set(model.FieldFault, "segv", model.FieldOrigin, "kernel", model.FieldComm, m[1], model.FieldPID, m[2])
		} else if m := reOOMcg.FindStringSubmatch(msg); m != nil && ident == "kernel" {
			set(model.FieldFault, "oom", model.FieldOrigin, "kernel", model.FieldPID, m[1], model.FieldComm, m[2])
		} else if m := reOOM.FindStringSubmatch(msg); m != nil && ident == "kernel" {
			set(model.FieldFault, "oom", model.FieldOrigin, "kernel", model.FieldPID, m[1], model.FieldComm, m[2])
		} else if m := reCore.FindStringSubmatch(msg); m != nil && ident == "systemd-coredump" {
			set(model.FieldFault, "core", model.FieldOrigin, "systemd-coredump", model.FieldPID, m[1], model.FieldComm, m[2], model.FieldUID, m[3], model.FieldSignal, m[5])
		} else if m := reUnitExit.FindStringSubmatch(msg); m != nil && ident == "systemd" {
			fault := "core"
			if m[2] == "killed" {
				if stopSignal(m[3]) {
					return nil, nil // an ordinary stop, not a crash
				}
				fault = faultOf(m[3])
			}
			set(model.FieldFault, fault, model.FieldOrigin, "systemd", model.FieldUnit, m[1], model.FieldSignal, m[3])
		} else if m := reUnitRestart.FindStringSubmatch(msg); m != nil && ident == "systemd" {
			set(model.FieldFault, "restart", model.FieldOrigin, "systemd", model.FieldUnit, m[1], "restarts", m[2])
		} else if m := reUnitStop.FindStringSubmatch(msg); m != nil && ident == "systemd" {
			set(model.FieldFault, "restart", model.FieldOrigin, "systemd", model.FieldUnit, m[1], model.FieldPlanned, "true")
		} else if m := reNginx.FindStringSubmatch(r.Line); m != nil {
			sig := signalName(m[3])
			set(model.FieldFault, faultOf(sig), model.FieldOrigin, "nginx", model.FieldComm, "nginx", model.FieldPID, m[2], model.FieldSignal, sig)
			t = localTime("2006/01/02 15:04:05", m[1], t)
		} else if m := reFPM.FindStringSubmatch(r.Line); m != nil {
			sig := strings.TrimPrefix(m[5], "SIG")
			set(model.FieldFault, faultOf(sig), model.FieldOrigin, "php-fpm", model.FieldComm, "php-fpm", model.FieldPool, m[2], model.FieldPID, m[3], model.FieldSignal, sig)
			if u := reFPMUp.FindStringSubmatch(r.Line); u != nil {
				set(model.FieldUptime, u[1])
			}
			t = localTime("02-Jan-2006 15:04:05", m[1], t)
		} else if m := rePHPMem.FindStringSubmatch(r.Line); m != nil {
			set(model.FieldFault, "memlimit", model.FieldOrigin, "php", model.FieldComm, "php")
			t = localTime("02-Jan-2006 15:04:05", m[1], t)
		} else if reJVM.MatchString(msg) {
			set(model.FieldFault, "jvm-fatal", model.FieldOrigin, "jvm", model.FieldComm, "java", model.FieldPID, r.Meta["pid"])
		} else {
			return nil, nil
		}
	}
	// The unit the record came from (journald), when the line has none:
	// not for the kernel, systemd-coredump or PID 1, which log for others.
	if f[model.FieldUnit] == "" && f[model.FieldOrigin] != "kernel" && f[model.FieldOrigin] != "systemd" && f[model.FieldOrigin] != "systemd-coredump" {
		set(model.FieldUnit, r.Meta["unit"])
	}
	// Every fault names a program, so rules can count per program.
	if f[model.FieldComm] == "" {
		f[model.FieldComm] = strings.TrimSuffix(f[model.FieldUnit], ".service")
	}
	if f[model.FieldComm] == "" {
		return nil, nil
	}
	if t.IsZero() {
		t = p.clock.Now()
	}
	return []model.Event{{ID: model.NewID(t), Time: t, Source: r.Source, Kind: model.KindServiceFault, Fields: f, Raw: r.Line}}, nil
}

// localTime parses a log's own timestamp in local time, or keeps def.
func localTime(layout, s string, def time.Time) time.Time {
	if s == "" {
		return def
	}
	t, err := time.ParseInLocation(layout, s, time.Local)
	if err != nil {
		return def
	}
	return t
}

var (
	_ module.Parser      = (*Parser)(nil)
	_ module.KindEmitter = (*Parser)(nil)
)
