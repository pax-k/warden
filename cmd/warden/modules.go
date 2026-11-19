package main

// Built-in modules. Each registers itself in init(). Linux-only modules
// (actuator.nftables) are compiled in only on Linux.
import (
	_ "github.com/pax-k/warden/modules/actuator/dryrun"
	_ "github.com/pax-k/warden/modules/analyst/anthropic"
	_ "github.com/pax-k/warden/modules/analyst/openaicompat"
	_ "github.com/pax-k/warden/modules/auditor/listeners"
	_ "github.com/pax-k/warden/modules/auditor/lynis"
	_ "github.com/pax-k/warden/modules/auditor/runtime"
	_ "github.com/pax-k/warden/modules/auditor/sshd"
	_ "github.com/pax-k/warden/modules/auditor/suid"
	_ "github.com/pax-k/warden/modules/auditor/sysctl"
	_ "github.com/pax-k/warden/modules/auditor/updates"
	_ "github.com/pax-k/warden/modules/chat/anthropic"
	_ "github.com/pax-k/warden/modules/chat/offline"
	_ "github.com/pax-k/warden/modules/chat/openaicompat"
	_ "github.com/pax-k/warden/modules/detector/baseline"
	_ "github.com/pax-k/warden/modules/detector/filetraffic"
	_ "github.com/pax-k/warden/modules/detector/pathprobe"
	_ "github.com/pax-k/warden/modules/detector/threshold"
	_ "github.com/pax-k/warden/modules/enricher/cdncheck"
	_ "github.com/pax-k/warden/modules/enricher/cve"
	_ "github.com/pax-k/warden/modules/enricher/geoip"
	_ "github.com/pax-k/warden/modules/enricher/iplist"
	_ "github.com/pax-k/warden/modules/enricher/warninglist"
	_ "github.com/pax-k/warden/modules/exporter/http"
	_ "github.com/pax-k/warden/modules/exporter/otlp"
	_ "github.com/pax-k/warden/modules/exporter/syslog"
	_ "github.com/pax-k/warden/modules/notifier/sighting"
	_ "github.com/pax-k/warden/modules/notifier/stdout"
	_ "github.com/pax-k/warden/modules/notifier/webhook"
	_ "github.com/pax-k/warden/modules/parser/auditd"
	_ "github.com/pax-k/warden/modules/parser/fault"
	_ "github.com/pax-k/warden/modules/parser/fswatch"
	_ "github.com/pax-k/warden/modules/parser/json"
	_ "github.com/pax-k/warden/modules/parser/nginx"
	_ "github.com/pax-k/warden/modules/parser/regex"
	_ "github.com/pax-k/warden/modules/parser/sshd"
	_ "github.com/pax-k/warden/modules/scorer/jev"
	_ "github.com/pax-k/warden/modules/source/file"
	_ "github.com/pax-k/warden/modules/source/fswatch"
	_ "github.com/pax-k/warden/modules/source/journald"
	_ "github.com/pax-k/warden/modules/source/replay"
)

// moduleDataNotes names third-party data a module reads and its licence.
var moduleDataNotes = map[string]string{
	"enricher.cdncheck":    "ProjectDiscovery cdncheck CDN/WAF/cloud ranges, MIT (https://github.com/projectdiscovery/cdncheck); snapshot bundled, refreshed by `warden intel update`",
	"enricher.cve":         "CISA KEV (US government public data), FIRST EPSS (free with attribution), the Debian Security Tracker feed (free to use) on Debian and Canonical's Ubuntu Security Notices OVAL (CC BY-SA 4.0, https://security-metadata.canonical.com/oval/, rechecked 2026-11-19) on Ubuntu, downloaded by `warden intel update`, never re-served",
	"enricher.geoip":       "DB-IP Lite country and ASN databases, CC BY 4.0 (https://db-ip.com), downloaded by `warden geoip update`",
	"enricher.iplist":      "IP reputation lists you enable (Spamhaus DROP, abuse.ch Feodo, blocklist.de, your own), each under its own terms: `warden intel lists`",
	"enricher.warninglist": "MISP warninglists subset, CC0 1.0 (https://github.com/MISP/misp-warninglists), bundled",
	"warden scan":          "YARA engine yargo v0.4.3 by Sansec, MIT (https://github.com/sansecio/yargo, rechecked 2026-11-19), compiled in; packs/yara-webshells.yaml is warden's own, MIT",
}
