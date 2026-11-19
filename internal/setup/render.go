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
// generated config blocks anything until the operator says so. The config
// names the detected profiles; Render validates it merged with them.
func Render(f Facts, o Options, now time.Time) ([]byte, error) {
	if o.Webhook != "" && o.Webhook != "slack" && o.Webhook != "discord" && o.Webhook != "json" {
		return nil, fmt.Errorf("webhook format %q: use slack, discord or json", o.Webhook)
	}
	switch o.Analyst {
	case "", "anthropic", "off":
	default:
		return nil, fmt.Errorf("analyst %q: use anthropic or off", o.Analyst)
	}
	var b bytes.Buffer
	err := tmpl.Execute(&b, struct {
		F        Facts
		O        Options
		Now      string
		Profiles []string
	}{f, o, now.UTC().Format(time.RFC3339), ProfileNames(f)})
	if err != nil {
		return nil, err
	}
	check := b.Bytes()
	if _, err := module.New("actuator.nftables"); err != nil {
		// Built for another OS (tests on macOS): validate everything else.
		check = bytes.Replace(check, []byte("module: actuator.nftables"), []byte("module: actuator.dryrun"), 1)
	}
	layers, err := config.ProfileLayers(check)
	if err != nil {
		return nil, err
	}
	cfg, err := config.ParseLayers(append(layers, config.Layer{Source: "warden.yaml", Data: check}))
	if err != nil {
		return nil, fmt.Errorf("generated config does not validate (a bug in warden init): %w", err)
	}
	if cfg.Policy.Mode != "dryrun" {
		return nil, fmt.Errorf("generated config is not in dry-run (a bug in warden init)")
	}
	return b.Bytes(), nil
}

// ProfileNames are the profiles a config for f names: the detected ones,
// or base alone when none was found.
func ProfileNames(f Facts) []string {
	var out []string
	for _, p := range f.Profiles {
		out = append(out, p.Profile)
	}
	if len(out) == 0 {
		out = []string{config.BaseProfile}
	}
	return out
}

var tmpl = template.Must(template.New("warden.yaml").Funcs(template.FuncMap{
	"q":    func(s string) string { b, _ := json.Marshal(s); return string(b) },
	"join": strings.Join,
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
# for {{if .F.OS}}{{.F.OS}}{{else}}this host{{end}}. Edit freely: init --write keeps the old file as a backup.
{{- if .F.Target.Name}}
# Platform: {{.F.Platform.Kind}}{{if .F.Platform.Detail}} ({{comment .F.Platform.Detail}}){{end}}. Target: {{.F.Target.Name}} (warden init --target).
{{- end}}
# Validate: warden check   Check the install: warden doctor
# Reference with every option: /usr/share/doc/warden/warden.example.yaml
{{- range .F.Notes}}
#
# NOTE: {{comment .}}
{{- end}}

# Profiles: base and the ones below are merged under this file (maps merge,
# lists append, a value tagged !replace replaces). Override them here or in
# /etc/warden/conf.d/*.yaml. "warden config explain" shows the result and
# where each value comes from. Profiles live in
# /usr/share/warden/catalogue/profiles/.
{{- range .F.Profiles}}
#   {{.Profile}}, because{{range $i, $r := .Reasons}}{{if $i}} and{{end}} {{comment $r}}{{end}}.
{{- end}}
profiles: [{{join .Profiles ", "}}]

host: ""                       # defaults to the hostname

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
{{- range .F.Logs}}
  - name: {{.Name}}
    module: source.file
    tag: {{.Tag}}
    config: { path: {{q .Path}} }
{{- end}}
{{- if .F.Faults}}
  # Service faults (segfaults, core dumps, OOM kills, unit crashes) from the
  # kernel, systemd-coredump and PID 1; parser.fault reads them.
  - name: journal-faults
    module: source.journald
    config: { kernel: true, matches: [[SYSLOG_IDENTIFIER=systemd-coredump], [_PID=1]] }
{{- end}}
{{- if and (not .F.Journald) (not .F.AuthLog) (not .F.Logs) (not .F.Faults)}} []
{{- end}}

detectors:
  - module: detector.threshold
    config:
      rule_files: [{{q (print .F.RulesDir "/*.yaml")}}]

policy:
  # dryrun records what warden would block and blocks nothing. Review
  # "warden ctl actions --status dryrun" for a few days, then set enforce
  # and run "systemctl reload warden".
  mode: dryrun
  never_touch:                 # checked by the daemon AND by the enforcer
{{- range .F.NeverTouch}}
    - {{printf "%-24s" .Prefix.String}} # {{comment .Why}}
{{- end}}
  rules:
    # Rules that label themselves low confidence (a 4xx flood is often a
    # broken site or a crawler) ask first; the others block for up to 24h.
    - match: { kind: block_ip, by: "rule:*", confidence: "<2" }
      decide: ask
    - match: { kind: block_ip, by: "rule:*", max_ttl: 24h }
      decide: auto
    - match: { kind: block_ip, by: "analyst:*" }
      decide: ask

enforcer:
  actuators:
{{- if .F.NoEnforce}}
    # detection only: {{comment .F.NoEnforce}}
    - module: actuator.dryrun
{{- else}}
    - module: actuator.nftables
{{- end}}

analyst:
{{- if eq .O.Analyst "off"}}
  enabled: false               # warden init --analyst=off; see the example config to enable it
{{- else}}
  # On, and idle until ANTHROPIC_API_KEY is set in /etc/warden/warden.env:
  # without a key nothing is sent. With one, the evidence of incidents at
  # high or above (the attacker's address and sanitised log text) goes to
  # Anthropic; see "What leaves the host" in the install guide. Its
  # proposals always ask first. warden init --analyst=off writes it off.
  enabled: true
{{- end}}
  module: analyst.anthropic
  config:
    model: claude-opus-5-5
    api_key_env: ANTHROPIC_API_KEY

agent:
{{- if eq .O.Analyst "off"}}
  level: off                   # warden init --analyst=off; proactive runs jobs that fill an inbox
{{- else}}
  # Proactive: jobs run on their own and fill an inbox (warden ctl agent
  # inbox). Its Investigate job takes the analyst's place with the same
  # evidence, and its proposals ask first too. Idle until ANTHROPIC_API_KEY
  # is set, like the analyst. warden ctl agent pause stops it.
  level: proactive
{{- end}}
  module: chat.anthropic
  config:
    model: claude-opus-5-5
    api_key_env: ANTHROPIC_API_KEY

auditors:
  - module: auditor.listeners
    config: { expected: {{ports .F.Listening}} }   # what was listening when init ran
{{- if .O.Webhook}}

notifiers:
  - module: notifier.webhook
    config: { url_env: WARDEN_WEBHOOK_URL, format: {{.O.Webhook}}, min_severity: high }   # URL in /etc/warden/warden.env
{{- end}}

web:
  listen: {{if .O.Web}}127.0.0.1:9478{{else}}""{{end}}   # loopback only: ssh -L 9478:127.0.0.1:9478 <host>
  token_env: WARDEN_WEB_TOKEN  # in /etc/warden/warden.env
`))
