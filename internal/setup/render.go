package setup

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"text/template"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/pkg/module"
)

// Render writes a config for the facts. The policy is always dry-run: no
// generated config blocks anything until the operator says so.
func Render(f Facts, o Options, now time.Time) ([]byte, error) {
	if o.Webhook != "" && o.Webhook != "slack" && o.Webhook != "discord" && o.Webhook != "json" {
		return nil, fmt.Errorf("webhook format %q: use slack, discord or json", o.Webhook)
	}
	var b bytes.Buffer
	err := tmpl.Execute(&b, struct {
		F   Facts
		O   Options
		Now string
	}{f, o, now.UTC().Format(time.RFC3339)})
	if err != nil {
		return nil, err
	}
	check := b.Bytes()
	if _, err := module.New("actuator.nftables"); err != nil {
		// Built for another OS (tests on macOS): validate everything else.
		check = bytes.Replace(check, []byte("module: actuator.nftables"), []byte("module: actuator.dryrun"), 1)
	}
	cfg, err := config.Parse(check)
	if err != nil {
		return nil, fmt.Errorf("generated config does not validate (a bug in warden init): %w", err)
	}
	if cfg.Policy.Mode != "dryrun" {
		return nil, fmt.Errorf("generated config is not in dry-run (a bug in warden init)")
	}
	return b.Bytes(), nil
}

var tmpl = template.Must(template.New("warden.yaml").Funcs(template.FuncMap{
	"q": func(s string) string { b, _ := json.Marshal(s); return string(b) },
	"ports": func(ps []int) string {
		s := make([]string, len(ps))
		for i, p := range ps {
			s[i] = fmt.Sprint(p)
		}
		return "[" + strings.Join(s, ", ") + "]"
	},
	// comment keeps text on one comment line: every control character
	// (\n, \r, ...) would end it in YAML.
	"comment": func(s string) string {
		return strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
				return ' '
			}
			return r
		}, s)
	},
}).Parse(`# warden configuration, written by "warden init" on {{.Now}}
# for {{if .F.OS}}{{.F.OS}}{{else}}this host{{end}}. Edit freely: init never overwrites it without --force.
{{- if .F.Target.Name}}
# Platform: {{.F.Platform.Kind}}{{if .F.Platform.Detail}} ({{comment .F.Platform.Detail}}){{end}}. Target: {{.F.Target.Name}} (warden init --target).
{{- end}}
# Validate: warden check   Check the install: warden doctor
# Reference with every option: /usr/share/doc/warden/warden.example.yaml
{{- range .F.Notes}}
#
# NOTE: {{comment .}}
{{- end}}

host: ""                       # defaults to the hostname
data_dir: /var/lib/warden
ctl_socket: /run/wardend/ctl.sock
log_level: info

pipeline:
  queue_size: 10000
  retention: 168h

# History (incidents, actions, audit runs, chat, drafts, decisions) is kept
# until you set a window. To prune it hourly, uncomment and adjust; rows
# behind an active ban, a pending approval or a label are always kept.
# store:
#   warn_bytes: 2147483648   # store health warns past 2 GiB
#   retention:
#     incidents: 2160h       # 90 days
#     actions: 2160h
#     findings: 2160h
#     chat: 720h             # 30 days
#     drafts: 2160h
#     decisions: 8760h       # a year; labels are never pruned

sources:
{{- if .F.Journald}}
  - name: journal-ssh
    module: source.journald
    config: { identifiers: [sshd, sshd-session] }
{{- else if .F.AuthLog}}
  - name: auth
    module: source.file
    tag: sshd
    config: { path: {{q .F.AuthLog}} }
{{- end}}
{{- range $i, $p := .F.WebLogs}}
  - name: web{{if $i}}{{$i}}{{end}}
    module: source.file
    tag: nginx                 # combined log format (nginx and Apache)
    config: { path: {{q $p}} }
{{- end}}
{{- if and (not .F.Journald) (not .F.AuthLog) (not .F.WebLogs)}} []
{{- end}}

parsers:
  - module: parser.sshd
  - module: parser.nginx

rules:
  # your own packs, and packs shipped with warden (nuclei-cves: CVE probe
  # paths); new packs start in monitor mode
  dirs: [/etc/warden/rules.d, /usr/share/warden/packs]
  on_error: keep

enrichers:
  # Country and network owner; run "warden geoip update" once, then monthly
  # (warden-geoip.timer). IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0.
  - module: enricher.geoip
  # CDNs, search crawlers and research scanners (bundled MISP warninglists,
  # CC0): policy asks before automatically blocking them.
  - module: enricher.warninglist
  # CDN, WAF and cloud ranges (ProjectDiscovery cdncheck, MIT; bundled, kept
  # current by warden-intel.timer): never ban a CDN or WAF edge.
  - module: enricher.cdncheck
  # Known exploited CVEs (CISA KEV) and EPSS scores for CVE-labelled
  # incidents and the policy kev match; data from warden-intel.timer.
  - module: enricher.cve
  # IP reputation lists, off by default. Enable, then "warden intel update"
  # and: systemctl enable --now warden-intel.timer
  # - module: enricher.iplist
  #   config: { lists: [spamhaus-drop, spamhaus-drop-v6, feodo] }

detectors:
  - module: detector.threshold
    config:
      rule_files: [{{q (print .F.RulesDir "/*.yaml")}}]
  - module: detector.pathprobe
    config:
      threshold: 3
      window: 10m

correlation:
  window: 1h

policy:
  # dryrun records what warden would block and blocks nothing. Review
  # "warden ctl actions --status dryrun" for a few days, then set enforce
  # and run "systemctl reload warden".
  mode: dryrun
  never_touch:                 # checked by the daemon AND by the enforcer
{{- range .F.NeverTouch}}
    - {{printf "%-24s" .Prefix.String}} # {{comment .Why}}
{{- end}}
  rate_limit: { max_actions: 60, per: 1h }
  max_ttl: 168h
  escalation:
    block_ip: [1h, 24h, 168h]
  rules:
    # Rules that label themselves low confidence (a 4xx flood is often a
    # broken site or a crawler) ask first; the others block for up to 24h.
    - match: { kind: block_ip, by: "rule:*", confidence: "<2" }
      decide: ask
    - match: { kind: block_ip, by: "rule:*", max_ttl: 24h }
      decide: auto
    - match: { kind: block_ip, by: "analyst:*" }
      decide: ask
  default: ask

enforcer:
  socket: /run/warden/enforcer.sock
  socket_group: warden
  on_unreachable: queue
  actuators:
{{- if .F.NoEnforce}}
    # detection only: {{comment .F.NoEnforce}}
    - module: actuator.dryrun
{{- else}}
    - module: actuator.nftables
{{- end}}

analyst:
  enabled: false               # see the example config to enable Claude or a local model
  module: analyst.anthropic
  config:
    model: claude-opus-5-5
    api_key_env: ANTHROPIC_API_KEY

auditors:
  - module: auditor.sshd
  - module: auditor.listeners
    config: { expected: {{ports .F.Listening}} }   # what was listening when init ran
  - module: auditor.sysctl
  - module: auditor.suid
  - module: auditor.updates
audit:
  every: 24h

notifiers:
  - module: notifier.stdout    # the journal: journalctl -u warden
{{- if .O.Webhook}}
  - module: notifier.webhook
    config: { url_env: WARDEN_WEBHOOK_URL, format: {{.O.Webhook}}, min_severity: high }   # URL in /etc/warden/warden.env
{{- end}}
reporting:
  alert_min_severity: high
  digest_every: 24h

metrics:
  listen: 127.0.0.1:9477

web:
  listen: {{if .O.Web}}127.0.0.1:9478{{else}}""{{end}}   # loopback only: ssh -L 9478:127.0.0.1:9478 <host>
  token_env: WARDEN_WEB_TOKEN  # in /etc/warden/warden.env

chat:
  enabled: false
`))
