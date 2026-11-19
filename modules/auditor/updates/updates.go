// Package updates reports pending (security) package updates and pending
// reboots. It only simulates; it never installs anything.
//
// With the data `warden intel update` keeps (enricher.cve), it also says
// which CVEs each pending update fixes and which of them CISA lists as known
// exploited: on dnf systems from `dnf updateinfo --with-cve`, on Debian from
// the Debian Security Tracker feed. Ubuntu has no such feed yet.
package updates

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/pax-k/warden/modules/enricher/cve"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("auditor.updates", func() module.Module { return &Auditor{} })
	module.DeclareSends("auditor.updates", module.SendsNothing, "")
}

type Auditor struct {
	cfg struct {
		// IntelDir is where `warden intel update` keeps KEV, EPSS and the
		// Debian feed (enricher.cve's dir).
		IntelDir string `yaml:"intel_dir"`
	}
}

func (a *Auditor) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	a.cfg.IntelDir = "/var/lib/warden/intel"
	if c != nil {
		return c.Decode(&a.cfg)
	}
	return nil
}

// CountApt parses `apt-get -s upgrade` output.
func CountApt(out []byte) (total, security int) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, "Inst ") {
			total++
			if strings.Contains(l, "-security") {
				security++
			}
		}
	}
	return
}

func (a *Auditor) Audit(ctx context.Context) ([]model.Finding, error) {
	var fs []model.Finding
	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		fs = append(fs, model.Finding{CheckID: "reboot-required", Severity: model.SevLow, Title: "A reboot is required to finish applying updates", Remediation: "Schedule a reboot"})
	}
	switch {
	case lookPath("apt-get"):
		out, err := exec.CommandContext(ctx, "apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade").Output()
		if err != nil {
			return fs, fmt.Errorf("apt-get -s upgrade: %w", err)
		}
		total, sec := CountApt(out)
		fs = append(fs, finding(total, sec, "apt-get update && apt-get upgrade (or enable unattended-upgrades)")...)
		if deb, err := cve.LoadDebian(a.cfg.IntelDir, ""); err == nil {
			db, _ := cve.Load(a.cfg.IntelDir)
			fs = append(fs, cveFindings(aptFixes(ParseApt(out), deb), db, func(p string) string {
				return "apt-get install --only-upgrade " + p
			})...)
		}
	case lookPath("dnf"):
		out, _ := exec.CommandContext(ctx, "dnf", "-q", "updateinfo", "list", "--security").Output()
		sec := countLines(out)
		all, _ := exec.CommandContext(ctx, "dnf", "-q", "check-update").Output()
		fs = append(fs, finding(countLines(all), sec, "dnf upgrade --security (or enable dnf-automatic)")...)
		if out, err := exec.CommandContext(ctx, "dnf", "-q", "updateinfo", "list", "--security", "--with-cve").Output(); err == nil {
			db, _ := cve.Load(a.cfg.IntelDir)
			fs = append(fs, cveFindings(ParseDnfCVEs(out), db, func(p string) string { return "dnf upgrade " + p })...)
		}
	}
	return fs, nil
}

func countLines(b []byte) int {
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(l) != "" {
			n++
		}
	}
	return n
}

func finding(total, sec int, fix string) []model.Finding {
	switch {
	case sec > 0:
		return []model.Finding{{CheckID: "security-updates", Severity: model.SevHigh, Title: fmt.Sprintf("%d security updates pending (%d total)", sec, total), Remediation: fix}}
	case total > 0:
		return []model.Finding{{CheckID: "updates", Severity: model.SevLow, Title: fmt.Sprintf("%d package updates pending", total), Remediation: fix}}
	}
	return nil
}

func lookPath(bin string) bool { _, err := exec.LookPath(bin); return err == nil }
