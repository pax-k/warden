# Roadmap

> Milestones v0.2–v1.0 include the phases of the
> [decision-models plan](decision-models-plan.md) (marked P0a…P5) and the
> [rule packs plan](rule-packs-plan.md) (marked R0…R10).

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
| Dashboard | embedded web UI on loopback (`-tags ui`): live activity, incidents, approvals, event search, posture, rules; token login |
| Chat agent | `chat.anthropic`; reads state, proposes blocks, drafts rules (simulated against stored events), creates watches; never acts on its own ([ADR 0005](adr/0005-web-ui-and-chat-agent.md)) |

### Known limitations of v0.1.0

- Systemd filesystem hardening (`ProtectSystem`, `PrivateTmp`, enforcer `NoNewPrivileges`) is verified only to load; OrbStack's LXC test machines override it. Verify on a full VM.
- Open incidents live in memory: a daemon restart during an attack starts a new incident.
- The analyst has no IP lookup tool (`ip_info`); the audit schedule is `every:` only (no cron syntax).
- Detection rules stay quiet for one rule window after firing for a key, so a ban can lag up to one window behind a policy change.

### Not in v0.1 (interfaces leave room)

eBPF sensors, behavioural baselines, Falco/Suricata ingest, analyst
auto-actions, auto-applied hardening, fleet mode. (The web UI and
LLM-drafted rules behind a review queue were pulled forward; see ADR 0005.)

## Later

### v0.2 More signal

- `source.falco`, more parsers (postfix, JSON app logs), blocklist feeds.
- GeoIP/ASN `Enricher` module kind between parse and detect.
- **P0a** Rule: successful login after failures from the same source (likely
  compromise); "A then B within window" support in `detector.threshold`.
  Can land early.
- **P0b** Evidence builder: incident → trusted facts (counts, distinct users,
  success after fail, first seen, path classes, UA class, ASN/hosting from the
  enricher). The analyst reads evidence; raw lines become quoted extras.
- **R0** Docs: where warden fits (fail2ban, CrowdSec, Falco, edge WAF) and an
  attack walkthrough; bans cover Docker-published ports, not yet behind a CDN.
- **R1** Rule packs: one YAML file with metadata (id, version, references,
  mode, expiry) and rules for `threshold` and `pathprobe`; path-probe defaults
  move into a built-in pack; loaded from `rules.d/`.
- **R2** Hot reload of rules (file watch, SIGHUP, `ctl rules reload`); old
  set kept on error; reloads recorded.
- **R3** Monitor mode per pack/rule, backtest on load against stored events,
  "would have blocked N" and Promote in the dashboard.
- **R4** `ua_class` in `parser.nginx` (scanner / tool / bot / browser /
  empty); scanner UA fires on the first request; feeds P0b.
- **R5** Failure behaviour as settings (enforcer unreachable, bad pack,
  store full), each with a metric and a health tile.

### v0.3 Adaptive

- **P1** `detector.baseline`: per-minute series per key, per account and
  host-wide; per-account profile (usual sources, hours). Prediction behind a
  `Forecaster` interface: pure-Go EWMA + MAD by default, optional
  time-series model sidecar (Chronos-Bolt, Toto 2.0). Target: low-and-slow
  distributed spraying.
- **P0c** Decision log: model id/version, evidence hash, per-question
  probabilities, operator feedback.
- **P0d** Feedback loop: confirm/reject in the web UI and
  `warden ctl mark benign|malicious`, tuning thresholds/allowlists.
- **P2** `warden eval`: replay a labelled corpus (testdata, AuditBench subset,
  operator labels) through analysts (Qwen3.5-9B, Foundation-Sec-8B,
  RedSage-8B, Claude; Jev opt-in) and forecasters (Go vs TSFM). Reports
  accuracy, false-positive rate, calibration, latency, cost.
- **R6** `warden init`: fingerprint the host, pick profiles (ssh, nginx,
  wordpress, docker…), merge them (maps deep, scalars override, lists
  append), propose a config in dry-run; `warden config explain`.
- **R7** Container logs through the Docker journald driver; container name on
  events and incidents; parser chosen per container.
- **R8** Container posture audit (privileged, caps, root, Docker socket mounts,
  `0.0.0.0` ports) as a separate root one-shot job without network; ADR 0006
  amends ADR 0002.

### v0.4 Autonomous agent

- **P3** Typed questions (intent, credential misuse, risk score); the engine,
  not the model, builds ban proposals from the incident key; cascade (cheap
  scorer first, LLM only for the uncertain band). Optional `analyst.jev` and
  Prompt Guard 2 sidecar.
- **P4** Confidence bands in `policy.Match` mapped to an action ladder (block /
  short TTL or rate limit + notify / watch). Analyst proposals may be `auto`
  under narrow policy (e.g. block_ip ≤ 24h at confidence ≥ 0.9) only after P2
  numbers justify a new ADR superseding ADR-0004.
- **P5** Pilot report: share reaching a model, attacks no rule caught, wrong
  actions, added latency; funnel view in the web UI. Rollout watch → learn →
  act.
- Agent drafts rules into a review queue.

### v0.5 eBPF

- `source.ebpf` (cilium/ebpf) for exec/connect/file; `kill_proc` and cgroup
  egress isolation actuators.
- **R9** Blocking behind a CDN: `trusted_proxies` for the real client IP and
  an nginx / Caddy deny-map actuator in the enforcer (not an inline proxy).
- Forecasters on eBPF series (egress, process rates).

### v0.6 Hardening as code

- Auditors emit fix diffs; `warden harden plan|apply` with backup and
  rollback; CIS profiles.

### v1.0 Fleet

- Agents stream to a `warden-hub`; shared bans; UI.
- Cross-host forecasting; anonymised cross-host summaries (same attack on
  several hosts within an hour).
- Answer cache keyed on bucketed evidence.
- **R10** Signed rule feeds (minisign / Sigstore), always starting in
  monitor; distributed by warden-hub.
