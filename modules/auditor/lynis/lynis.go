// Package lynis imports warnings and suggestions from a Lynis report.
//
// Lynis needs root, while the warden daemon is unprivileged, so by default
// this auditor only parses the report file written by a root cron job
// (`lynis audit system --cronjob`). Set run: true if the daemon may run it.
package lynis

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("auditor.lynis", func() module.Module { return &Auditor{} })
	module.DeclareSends("auditor.lynis", module.SendsNothing, "")
}

type config struct {
	Report string        `yaml:"report"`
	Run    bool          `yaml:"run"`
	MaxAge time.Duration `yaml:"max_age"`
}

type Auditor struct{ cfg config }

func (a *Auditor) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	a.cfg = config{Report: "/var/log/lynis-report.dat", MaxAge: 8 * 24 * time.Hour}
	return c.Decode(&a.cfg)
}

// ParseReport extracts warning[] and suggestion[] entries.
func ParseReport(path string) ([]model.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []model.Finding
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		var sev model.Severity
		switch k {
		case "warning[]":
			sev = model.SevMedium
		case "suggestion[]":
			sev = model.SevInfo
		default:
			continue
		}
		// format: TEST-ID|text|details|solution|
		parts := strings.Split(v, "|")
		fd := model.Finding{CheckID: parts[0], Severity: sev}
		if len(parts) > 1 {
			fd.Title = parts[1]
		}
		if len(parts) > 2 && parts[2] != "-" {
			fd.Detail = parts[2]
		}
		if len(parts) > 3 && parts[3] != "-" {
			fd.Remediation = parts[3]
		}
		out = append(out, fd)
	}
	return out, sc.Err()
}

func (a *Auditor) Audit(ctx context.Context) ([]model.Finding, error) {
	if a.cfg.Run {
		if _, err := exec.LookPath("lynis"); err == nil {
			_ = exec.CommandContext(ctx, "lynis", "audit", "system", "--cronjob", "--report-file", a.cfg.Report).Run()
		}
	}
	st, err := os.Stat(a.cfg.Report)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	fs, err := ParseReport(a.cfg.Report)
	if err != nil {
		return nil, err
	}
	if time.Since(st.ModTime()) > a.cfg.MaxAge {
		fs = append(fs, model.Finding{CheckID: "stale-report", Severity: model.SevLow,
			Title: "Lynis report is older than " + a.cfg.MaxAge.String(), Remediation: "Run lynis audit system --cronjob from root's crontab"})
	}
	return fs, nil
}
