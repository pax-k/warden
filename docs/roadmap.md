# Roadmap

> Milestones v0.2–v1.0 include the phases of the
> [decision-models plan](decision-models-plan.md) (marked P0a…P5), the
> [rule packs plan](rule-packs-plan.md) (marked R0…R10) and the
> [integrations plan](integrations-plan.md) (marked I1…I10). X1…X4 come from
> [ADR 0008](adr/0008-deployment-model-and-integrations.md) (deployment model,
> SIEM / SOAR / EDR).
>
> **Renumbered on 2026-11-18.** Two new milestones were added (v0.3 Threat intel and
> v0.5 Files and host state), so later milestones moved: Adaptive v0.3 → v0.4,
> Autonomous agent v0.4 → v0.6, eBPF v0.5 → v0.7, Hardening as code v0.6 → v0.8.
> Accepted ADRs keep the old numbers. ADR 0004's "v0.4" and ADR 0005's
> "roadmap v0.6" now mean v0.6 Autonomous agent and v0.8 Hardening as code.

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

eBPF sensors, behavioural baselines, Falco/Suricata ingest, threat-intel
feeds, file scanning, analyst auto-actions, auto-applied hardening, fleet mode. (The web UI and
LLM-drafted rules behind a review queue were pulled forward; see ADR 0005.)

## Later

### v0.2 More signal

Done on `main` (not yet released):

- ✅ **P0a** Sequence rules in `detector.threshold` (`then: {match}`: N
  first-stage events, then a second-stage event, within the window, per key);
  match values accept `a|b`; `ssh-login-after-failures` (critical, notify).
  (#24)
- ✅ **P0b** Evidence builder (`internal/evidence`): incident → facts computed
  by code (counts, distinct users, success after failures, path, status and UA
  classes, network owner / hosting, past incidents, ban state); the analyst
  leads with evidence; it skips re-assessment when the evidence hash is unchanged.
  (#32)
- ✅ GeoIP/ASN enrichment: `Enricher` and `Runner` module kinds,
  `enricher.geoip` (`geo.country`, `geo.asn`, `geo.org`, `geo.hosting`),
  `warden geoip update` timer with the DB-IP Lite downloader. (#27)
- ✅ **R0** README "where warden fits" table and
  [attack walkthrough](attack-walkthrough.md). (#28)
- ✅ **R1** Rule packs (`internal/packs`): metadata, `threshold` and
  `pathprobe` sections, per-pack validation, built-in path-probe and UA packs,
  `rules.dirs`, `warden rules list`, `GET /v1/packs`. (#29)
- ✅ **R2** Hot reload: fsnotify, SIGHUP, `ctl rules reload`; all-or-nothing,
  window state kept for unchanged rules; reloads recorded and shown. (#30)
- ✅ **R3** Monitor by default, backtest on load (7 days), promote / demote
  per pack version (operator only), `warden rules test --pack FILE --since`.
  (#29, #31)
- ✅ **R4** `ua_class` in `parser.nginx`; `http-scanner-ua` fires on the first
  request. (#25)
- ✅ **R5** Failure behaviour as settings (`on_unreachable`, `rules.on_error`,
  store drop alerts), health endpoint and dashboard; see
  [failure modes](failure-modes.md). (#33)

Still open:

- `source.falco`, more parsers (postfix, JSON app logs).
- **I1** Generalize threshold rules to Sigma correlation vocabulary. Today's
  `count`, `distinct` and `then` become `event_count`, `value_count` and
  `temporal_ordered` (the old fields stay as aliases). Add unordered
  `temporal`, multi-field `group_by`, match-only rules referenced by id, an
  optional `when:` condition in expr-lang, and labels `confidence`,
  `spoofable` and `attack` (ATT&CK IDs) carried into incidents and evidence and
  matchable by policy.
- **I2** Pack test fixtures, complementing the backtest against stored events:
  `tests/` with a log file, parser tag and expected incidents and counts;
  `warden rules test --pack FILE --fixtures` (`--generate` writes the
  expectations), `warden rules coverage`. CI runs every built-in pack; a reload
  refuses a pack that fails its own fixtures. Corpora from `testdata/` plus
  Nuclei / CRS-generated traffic (`make corpus`).
- **I3** Intel enrichers on the existing `Enricher` / `Runner` kinds:
  `enricher.iplist` (Spamhaus DROP, abuse.ch Feodo, blocklist.de; all off by
  default; keyed sources need the operator's key) and `enricher.warninglist`
  (bundled MISP warninglists, CC0). Lists are downloaded by a
  `warden intel update` timer, the way `warden geoip update` works, and reloaded
  on change. Intel facts go into evidence (P0b). Feed-flagged benign keys
  (CDNs, crawlers, research scanners) are never `auto`-banned by
  low-confidence rules.

### v0.3 Threat intel

Goal: consume and contribute threat intelligence without letting a feed ban
anything the operator has not promoted.

- **I4** Feed-driven set blocking: action kind `block_set` (list id, content
  hash, expiry) loaded into an nftables interval set by atomic swap;
  never-touch checked by **prefix overlap** in daemon and enforcer; size caps;
  feeds start in monitor ("would have dropped N") and the operator promotes
  them. [ADR 0007](adr/0007-feed-derived-blocking.md).
- **I5** Indicator consumers: `enricher.taxii` (TAXII 2.1 polling),
  `enricher.opencti` (resumable SSE live stream; honours `valid_until`,
  decay and revocation), `enricher.misp` (feeds / events, `to_ids` IP
  attributes). Only the STIX IP-equality pattern is used. `warden intel pull-rules`
  turns Sigma/YARA indicators into a draft pack for normal review.
- **I6** `notifier.sighting` (OpenCTI, MISP, STIX file): sightings for
  incidents, negative / false-positive sightings when the operator rejects,
  unbans or marks benign. Opt-in; sends only key, counts, times and rule ids.
- **Sigma import:** `warden rules import sigma`, an offline converter for
  `product: linux` (sshd, auth, syslog) and `category: webserver`, with a
  field-mapping file. Output is a normal pack (tests, backtest, monitor).
- **X1** Decisions stream: read-only, applied bans and feed sets only,
  wire-compatible with the CrowdSec bouncer API subset so existing nginx /
  Traefik / Caddy / HAProxy / Cloudflare bouncers block in the proxy. Own
  listener, loopback by default. [ADR 0008](adr/0008-deployment-model-and-integrations.md).
- **X2** `Exporter` module kind for SIEMs: store cursor (at least once,
  never blocks the pipeline), OCSF with an ECS mapping; `exporter.otlp`,
  `exporter.http` (Splunk HEC, Elastic bulk, Sentinel presets),
  `exporter.syslog` (RFC 5424 / CEF). Incidents, decisions, findings and bans by
  default; raw events opt-in.
- **X3** Scoped integration keys (`decisions:read`, `proposals:write`,
  `findings:write`), separate from the operator login token. SOAR proposals
  are attributed to `soar:<key>` and are `ask` unless a policy rule matches
  them explicitly.

### v0.4 Adaptive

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
  `0.0.0.0` ports) as a separate root one-shot job without network;
  [ADR 0006](adr/0006-one-shot-jobs.md) amends ADR 0002.

### v0.5 Files and host state

Goal: see what logs cannot — dropped webshells and miners, new SSH keys, cron
entries and units — and tie it back to the traffic that caused it.

- **I7** `warden scan`: YARA file scanning as a one-shot systemd job outside
  the daemon (no network, CPU / IO quotas, its own hardening; ADR 0006).
  Engines: pure-Go `yargo` (default, in the static binary) and an optional
  pinned YARA-X `yr` binary for modules. Webroots, upload dirs, tmp,
  `/dev/shm`, cron and systemd paths; size, time and mtime/hash caching. Built-in pack of
  MIT/DRL rules with attribution in findings; larger sets fetched at runtime.
  New YARA packs start in monitor and are checked against a clean scan
  first. No quarantine or delete.
- **I8** Files × traffic correlation: `file.yara` events in the same store as
  web events (requests to a flagged path → block the requester; upload
  followed by a flagged file → critical). `source.fswatch` (inotify) triggers
  single-path scans in the scan unit. The chat agent may draft YARA rules for
  review, not promote them.
- **I9** `parser.osquery` for osquery's differential results log, plus a
  shipped osquery pack (`authorized_keys`, crontab, systemd units, kernel
  modules, listeners, SUID, users) and a matching warden rule pack.
  Optional; warden never depends on osquery or uses its audit/BPF tables.

### v0.6 Autonomous agent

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

### v0.7 eBPF

- **X4** EDR coexistence: fingerprinting and audit record EDR agents
  that are present; warden's eBPF sensors stay off by default when one is found;
  authenticated webhook source for EDR alerts (untrusted, correlation only).
  [ADR 0008](adr/0008-deployment-model-and-integrations.md).

- `source.ebpf` (cilium/ebpf) for exec/connect/file; `kill_proc` and cgroup
  egress isolation actuators.
- **R9** Blocking behind a CDN: `trusted_proxies` for the real client IP and
  an nginx / Caddy deny-map actuator in the enforcer (not an inline proxy).
- Forecasters on eBPF series (egress, process rates).

### v0.8 Hardening as code

- Auditors emit fix diffs; `warden harden plan|apply` with backup and
  rollback; CIS profiles.
- **I10** Check packs: declarative audit checks as data (Wazuh SCA style:
  `condition: all|any|none`, file / regex / dir / allowlisted command /
  process / sysctl / listener rules, rationale, remediation, CIS IDs), with
  Velociraptor-style `precondition` and parameters. Go auditors stay for
  checks that need code.

### v1.0 Fleet

- Agents stream to a `warden-hub`; shared bans; UI.
- Cross-host forecasting; anonymised cross-host summaries (same attack on
  several hosts within an hour).
- Answer cache keyed on bucketed evidence.
- **R10** Signed rule feeds (minisign / Sigstore), always starting in
  monitor; distributed by warden-hub. Also carries runtime-fetched YARA sets
  (I7).
- Hub consensus (CrowdSec-style): only signals from hash-pinned, unmodified
  packs count; a quorum of independent hosts; every shared decision expires.
  The hub never redistributes feeds whose terms forbid it.
