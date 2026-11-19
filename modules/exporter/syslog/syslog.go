// Package syslog ships OCSF records as RFC 5424 syslog messages over UDP or
// TCP (octet-counted framing), with the record as JSON or as CEF.
package syslog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("exporter.syslog", func() module.Module { return &Exporter{} })
	module.DeclareSends("exporter.syslog", module.SendsHost, "the configured syslog server (OCSF incidents, actions and findings)")
}

type config struct {
	Address string `yaml:"address"` // host:port
	Network string `yaml:"network"` // udp (default) | tcp
	Format  string `yaml:"format"`  // json (default) | cef
	AppName string `yaml:"app_name"`
}

// Exporter implements module.Exporter.
type Exporter struct {
	cfg     config
	host    string
	version string
}

func (x *Exporter) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg := config{Network: "udp", Format: "json", AppName: "warden"}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	if _, _, err := net.SplitHostPort(cfg.Address); err != nil {
		return fmt.Errorf("exporter.syslog: address: %w", err)
	}
	if cfg.Network != "udp" && cfg.Network != "tcp" {
		return errors.New("exporter.syslog: network must be udp or tcp")
	}
	if cfg.Format != "json" && cfg.Format != "cef" {
		return errors.New("exporter.syslog: format must be json or cef")
	}
	x.cfg, x.host, x.version = cfg, d.Host, "dev"
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		x.version = bi.Main.Version
	}
	if x.host == "" {
		x.host, _ = os.Hostname()
	}
	return nil
}

// syslogSeverity maps OCSF severity_id (1-5) to syslog severities.
func syslogSeverity(id any) int {
	switch fmt.Sprint(id) {
	case "5":
		return 2 // critical
	case "4":
		return 3 // error
	case "3":
		return 4 // warning
	case "2":
		return 5 // notice
	}
	return 6 // informational
}

var cefHeader = strings.NewReplacer(`\`, `\\`, `|`, `\|`)
var cefValue = strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\n", `\n`, "\r", `\r`)

// CEF renders a record as ArcSight Common Event Format.
func CEF(r module.ExportRecord, version string) string {
	o := r.OCSF
	name := fmt.Sprint(o["message"])
	if fi, ok := o["finding_info"].(map[string]any); ok {
		name = fmt.Sprint(fi["title"])
	}
	sev := map[string]int{"1": 1, "2": 3, "3": 5, "4": 8, "5": 10}[fmt.Sprint(o["severity_id"])]
	ext := []string{"rt=" + fmt.Sprint(r.Time.UnixMilli()), "externalId=" + cefValue.Replace(r.ID)}
	if ep, ok := o["src_endpoint"].(map[string]any); ok {
		ext = append(ext, "src="+cefValue.Replace(fmt.Sprint(ep["ip"])))
	}
	if evs, ok := o["evidences"].([]any); ok && len(evs) > 0 {
		if ep, ok := evs[0].(map[string]any)["src_endpoint"].(map[string]any); ok {
			ext = append(ext, "src="+cefValue.Replace(fmt.Sprint(ep["ip"])))
		}
	}
	if s, ok := o["status"].(string); ok {
		ext = append(ext, "outcome="+cefValue.Replace(s))
	}
	ext = append(ext, "msg="+cefValue.Replace(fmt.Sprint(o["message"])))
	return fmt.Sprintf("CEF:0|warden|warden|%s|%v|%s|%d|%s", cefHeader.Replace(version), o["class_uid"], cefHeader.Replace(name), sev, strings.Join(ext, " "))
}

// Message renders one RFC 5424 message (facility local0).
func (x *Exporter) Message(r module.ExportRecord) (string, error) {
	var msg string
	if x.cfg.Format == "cef" {
		msg = CEF(r, x.version)
	} else {
		b, err := json.Marshal(r.OCSF)
		if err != nil {
			return "", err
		}
		msg = string(b)
	}
	pri := 16*8 + syslogSeverity(r.OCSF["severity_id"])
	return fmt.Sprintf("<%d>1 %s %s %s - %v - %s", pri, r.Time.UTC().Format(time.RFC3339Nano), x.host, x.cfg.AppName, r.OCSF["class_uid"], msg), nil
}

func (x *Exporter) Export(ctx context.Context, batch []module.ExportRecord) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, x.cfg.Network, x.cfg.Address)
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	for _, r := range batch {
		m, err := x.Message(r)
		if err != nil {
			return err
		}
		if x.cfg.Network == "tcp" {
			m = fmt.Sprintf("%d %s", len(m), m) // RFC 6587 octet counting
		}
		if _, err := conn.Write([]byte(m)); err != nil {
			return err
		}
	}
	return nil
}
