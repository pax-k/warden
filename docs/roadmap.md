# Roadmap

## v0.1 (MVP) — released as v0.1.0

Goal: drop it on a VPS and it stops SSH and web scanners, tells you about it,
audits the box nightly, and an LLM writes readable incident and audit
summaries. Safe to run unattended (starts in dry-run).

| Area | v0.1 |
|---|---|
| Sources | `source.file` (tail with rotation), `source.journald` (linux, via `journalctl -o json`), `source.replay` |
| Parsers | `parser.sshd`, `parser.nginx` (combined) |
| Detectors | `detector.threshold` (generic YAML rules), `detector.pathprobe` (known-bad paths) |
| Correlation | group signals by key (`ip:`, `user:`) within a window, severity escalation |
| Policy | enforce/dryrun mode, never-touch CIDRs, first-match rules, rate limit, escalating TTLs |
| Enforcement | separate enforcer process over a unix socket; `actuator.nftables` (linux) and `actuator.dryrun` |
| Store | SQLite (pure Go): events with retention, incidents, actions/receipts, findings |
| Analyst | `analyst.anthropic`, `analyst.openaicompat` (Ollama etc.); advisory only, budget-capped, off by default |
| Auditors | sshd, listeners, sysctl, suid/world-writable, pending updates, optional lynis |
| Reporting | `notifier.stdout`, `notifier.webhook`; immediate alerts + digest |
| CLI | `daemon`, `enforcer`, `replay`, `audit`, `ctl status/incidents/bans/approve` |
| Ops | hardened systemd units, slog JSON logs, `/metrics` on localhost |

### Known limitations of v0.1.0

- Systemd filesystem hardening (`ProtectSystem`, `PrivateTmp`, enforcer `NoNewPrivileges`) is verified only to load; OrbStack's LXC test machines override it. Verify on a full VM.
- Open incidents live in memory: a daemon restart during an attack starts a new incident.
- The analyst has no IP lookup tool (`ip_info`); the audit schedule is `every:` only (no cron syntax).
- Detection rules stay quiet for one rule window after firing for a key, so a ban can lag up to one window behind a policy change.

### Not in v0.1 (interfaces leave room)

eBPF sensors, behavioural baselines, Falco/Suricata ingest, analyst
auto-actions, LLM-authored rules, auto-applied hardening, fleet mode, web UI.

## Later

- **v0.2 More signal**: `source.falco`, more parsers (postfix, JSON app logs), blocklist feeds, GeoIP/ASN `Enricher` module kind between parse and detect.
- **v0.3 Adaptive**: per-host baselines (`detector.baseline`), feedback loop (`warden ctl mark benign|malicious`) tuning thresholds/allowlists.
- **v0.4 Autonomous agent**: analyst proposals may be `auto` under narrow policy (e.g. block_ip ≤ 24h at confidence ≥ 0.9); agent drafts rules into a review queue.
- **v0.5 eBPF**: `source.ebpf` (cilium/ebpf) for exec/connect/file; `kill_proc` and cgroup egress isolation actuators.
- **v0.6 Hardening as code**: auditors emit fix diffs; `warden harden plan|apply` with backup and rollback; CIS profiles.
- **v1.0 Fleet**: agents stream to a `warden-hub`; shared bans; UI.
