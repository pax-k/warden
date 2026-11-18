# Roadmap

> Milestones v0.2–v1.0 include the phases of the
> [decision-models plan](decision-models-plan.md) (marked P0a…P5), the
> [rule packs plan](rule-packs-plan.md) (marked R0…R10) and the
> [integrations plan](integrations-plan.md) (marked I1…I10) and the
> [ProjectDiscovery plan](projectdiscovery-plan.md) (marked I11…I15), the
> [SpiderFoot plan](spiderfoot-plan.md) (marked S1…S7) and the
> [prevention plan](prevention-plan.md) (marked K1…K8). X1…X4 come from
> [ADR 0008](adr/0008-deployment-model-and-integrations.md) (deployment model,
> SIEM / SOAR / EDR). The [Jev plan](jev-plan.md) (J1…J6) and the
> [agent plan](agent-plan.md) (A1…A5) were added on 2026-11-18, and the
> [runtime-exploits plan](runtime-exploits-plan.md) (E1…E6) on the same day.
> The [extensibility map](extensibility-map.md) (G0…G10, added 2026-11-18)
> lists what is hardcoded and schedules each seam with the phase that first
> needs it. The [storage audit](storage-audit.md) (T1…T3) and the
> [host coverage plan](host-coverage-plan.md) (H1…H7) were added on the same
> day.
>
> **v0.9 Prevention added on 2026-11-18** between v0.8 and v1.0 (no
> renumbering): in-kernel exec blocking, memory protections and
> self-protection ([ADR 0009](adr/0009-in-kernel-prevention.md), proposed).
>
> Every item planned in a milestone below has a GitHub issue (#N) in the milestone of the same name.
> The unscheduled distribution phases under [Later](#later) have no milestone:
> D9, D4 and D10 have issues, D5 has none, and D0 is tracked by G10 (#133).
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

- Systemd filesystem hardening (`ProtectSystem`, `PrivateTmp`, enforcer `NoNewPrivileges`) is verified only to load; OrbStack's LXC test machines override it. Verify on a full VM with `make vm-lab` ([vm-lab.md](vm-lab.md)).
- Open incidents live in memory: a daemon restart during an attack starts a new incident.
- The analyst has no IP lookup tool (`ip_info`); the audit schedule is `every:` only (no cron syntax).
- Detection rules stay quiet for one rule window after firing for a key, so a ban can lag up to one window behind a policy change.

### Not in v0.1 (interfaces leave room)

eBPF sensors, behavioural baselines, Falco/Suricata ingest, threat-intel
feeds, file scanning, analyst auto-actions, auto-applied hardening, fleet mode. (The web UI and
LLM-drafted rules behind a review queue were pulled forward; see ADR 0005.)

## Later

Installing on Linux, Docker and Kubernetes (packages, `warden init`/`doctor`,
image, Helm chart, RareCloud pilot) is planned in
[distribution-plan.md](distribution-plan.md) as D0…D10. D6–D10 make the
platform a detected fact instead of a code path
([Platforms](distribution-plan.md#platforms-detect-then-configure)): D6 and
D7, D8 and D3 are listed under v0.4 and v0.5 below. Still unscheduled:
**D9** (#161) edge log intake for platforms without a host; **D4** (#162)
the Helm chart, ingress and node modes, with the RareCloud pilot; **D10**
(#163) OpenRC and hosts without systemd; **D5** the RareCloud pilot kit (no
issue; its first-boot recipes shipped in v0.3.0). D0 is G10's distro matrix
(#133).

### v0.2 More signal — released as v0.2.0

Shipped in v0.2.0 (2026-11-18, see [CHANGELOG](../CHANGELOG.md)):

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

- ✅ **I1** Sigma correlation vocabulary: `event_count`, `value_count`,
  `temporal`, `temporal_ordered`, match-only rules referenced by id, list
  `group_by`, `when:` (expr-lang), labels `confidence` / `spoofable` /
  `attack` in incidents, evidence and policy matches; [rules reference](rules.md).
  (#38)
- ✅ **I2** Pack tests (`tests:`; `warden rules test --pack FILE --fixtures`,
  `--generate`; `warden rules coverage`); a reload refuses a pack failing its
  own tests; every shipped rule has a test; `make corpus` (Nuclei traffic).
  (#39)
- ✅ **I3** `enricher.iplist` (Spamhaus DROP, Feodo, blocklist.de; off by
  default; `warden intel update` timer), `enricher.warninglist` (bundled MISP
  warninglists, CC0), intel in evidence, benign targets of low-confidence
  rules need approval, `rules/intel.yaml`. (#40)

Moved to later milestones: `enricher.cdncheck` (I11, #64), keyed intel sources (#44) and CRS regression
traffic for `make corpus` (#47) to v0.3; more parsers (#51) to v0.4;
`source.falco` (#55) to v0.5.

### v0.3 Threat intel — released as v0.3.0

Goal: consume and contribute threat intelligence without letting a feed ban
anything the operator has not promoted.

Shipped in v0.3.0 (2026-11-18, see [CHANGELOG](../CHANGELOG.md) and the
[milestone brief](milestones/v0.3-threat-intel.md)): every phase below, the
milestone demo (`make demo-v0.3`, PR #103) and the fixes found before the
release (G0, the config audit). Follow-ups split from shipped phases moved to
v0.4: I13c (#78), X2b (#86) and I6b (#98).

- ✅ **I4** (#42, PR #75) Feed-driven set blocking: action kind `block_set` (list id, content
  hash, expiry) loaded into an nftables interval set by atomic swap;
  never-touch checked by **prefix overlap** in daemon and enforcer; size caps;
  feeds start in monitor ("would have dropped N") and the operator promotes
  them. [ADR 0007](adr/0007-feed-derived-blocking.md).
- ✅ **I5** (#43, PR #97) Indicator consumers: `enricher.taxii` (TAXII 2.1 polling),
  `enricher.opencti` (resumable SSE live stream; honours `valid_until`,
  decay and revocation), `enricher.misp` (feeds / events, `to_ids` IP
  attributes). Only the STIX IP-equality pattern is used. `warden intel pull-rules`
  turns Sigma/YARA indicators into a draft pack for normal review.
  *As shipped:* list formats `taxii` (TAXII 2.1 collections, also how OpenCTI
  serves indicators) and `misp` (attribute restSearch) in the intel list
  registry rather than separate enrichers; `pull-rules` converts Sigma
  indicators.
- ✅ **I6** (#45, PR #99) `notifier.sighting` (OpenCTI, MISP, STIX file): sightings for
  incidents, negative / false-positive sightings when the operator rejects,
  unbans or marks benign. Opt-in; sends only key, counts, times and rule ids.
  *As shipped:* MISP and STIX 2.1 files (OpenCTI's STIX import); the OpenCTI
  API target and mark-benign sightings are I6b (#98).
- ✅ **Sigma import** (#46, PR #88): `warden rules import sigma`, an offline converter for
  `product: linux` (sshd, auth, syslog) and `category: webserver`, with a
  field-mapping file. Output is a normal pack (tests, backtest, monitor).
- ✅ **I11** (#64, PR #74) `enricher.cdncheck`: ProjectDiscovery cdncheck's CDN / WAF / cloud
  CIDR data (MIT; embedded snapshot, refreshed by `warden intel update`, not the
  Go library) sets `cdn.kind` and `cdn.provider`. A built-in policy rule
  denies `block_ip` on a CDN or WAF edge, and a health finding warns when most web
  traffic arrives through a CDN while `trusted_proxies` is unset (bans would
  miss the attacker). Shares I3's prefix set (`internal/intel`).
- ✅ **I12** (#65, PR #76) Nuclei CVE path pack: `warden packs gen nuclei`, an offline generator
  that turns HTTP CVE templates from a pinned nuclei-templates release (MIT)
  into a path-probe pack with `cve` labels, filtering out paths that are too
  generic or match the benign corpus. `detector.pathprobe` gets an Aho-Corasick
  matcher and `cve` / `ref` fields. A new `cve-probe-answered` rule: CVE probe
  plus 2xx status → critical, notify. Ships in monitor; each templates release
  is a new pack version.
- ✅ **I13** (#66, PRs #77, #79) CVE exploitability: `warden intel update` loads CISA KEV and FIRST
  EPSS (no key) into a `cve_intel` table. Evidence shows KEV / EPSS for
  CVE-labelled signals, and policy can match `kev`. `auditor.updates` maps pending
  updates to CVEs with distro data (dnf updateinfo; Debian tracker / Ubuntu
  OSV, not CPE) and flags KEV fixes. Optional `intel.vulnx` with the
  operator's ProjectDiscovery key backs an analyst / chat tool, `cve_info`.
  *As shipped:* KEV and EPSS live in the intel data directory, read by
  `enricher.cve`; `cve_info` uses them; dnf and the Debian Security Tracker
  map updates to CVEs. `intel.vulnx` and Ubuntu OSV are not done.
- ✅ **X1** (#48, PR #84) Decisions stream: read-only, applied bans and feed sets only,
  wire-compatible with the CrowdSec bouncer API subset so existing nginx /
  Traefik / Caddy / HAProxy / Cloudflare bouncers block in the proxy. Own
  listener, loopback by default. [ADR 0008](adr/0008-deployment-model-and-integrations.md).
- ✅ **X2** (#49, PR #87) `Exporter` module kind for SIEMs: store cursor (at least once,
  never blocks the pipeline), OCSF with an ECS mapping; `exporter.otlp`,
  `exporter.http` (Splunk HEC, Elastic bulk, Sentinel presets),
  `exporter.syslog` (RFC 5424 / CEF). Incidents, decisions, findings and bans by
  default; raw events opt-in.
  *As shipped:* incidents, actions and audit findings as OCSF 1.3 through
  `exporter.otlp`, `exporter.http` and `exporter.syslog`, at least once from a
  store outbox; raw event export is X2b (#86).
- ✅ **X3** (#50, PR #82) Scoped integration keys (`decisions:read`, `proposals:write`,
  `findings:write`), separate from the operator login token. SOAR proposals
  are attributed to `soar:<key>` and are `ask` unless a policy rule matches
  them explicitly. *As shipped:* `proposals:write` and `findings:write` are
  served on `integrations.listen`; `decisions:read` serves X1's decisions stream.
- ✅ Keyed reputation sources (#44, PR #80): ThreatFox, AbuseIPDB with the operator's
  own key, through `warden intel update` like the built-in lists.
- ✅ **S1** (#114, ec55260; [SpiderFoot plan](spiderfoot-plan.md)) More lists without a key:
  `cins-army`, `et-compromised`, `greensnow`; `intel.count` (independent
  providers) and the `intel-corroborated` rule; `tor-exits` as the
  `net.anon=tor` label, not a listing.
- ✅ CRS regression traffic (#47, PR #71) in `make corpus`, attack and benign requests
  apart, so the corpus also measures false positives.
- ✅ **G0** (#127, PR #138; [extensibility map](extensibility-map.md#fixed-in-g0-before-v030))
  Fixes before the release: the enforcer refuses action kinds it has no
  checks for, `geoip lookup` reads the configured files, one
  `enricher.iplist` / `enricher.cdncheck` block, unwired chat tools hidden.
- ✅ Config audit (PR #139; [config audit](config-audit.md)): threshold rules
  above 1024 events, capped temporal state, `max_ttl` and escalation
  defaults, safer `warden init` defaults.

### v0.4 Adaptive

Goal: adapt to each host. Learn its normal traffic, record every model
decision with the operator's labels and measure models against them before
they get more say, and catch runtime exploits from crashes and traffic shape
instead of one signature per CVE. Models stay advisory throughout.
Execution plan: [milestone brief](milestones/v0.4-adaptive.md).

- Follow-ups from v0.3:
  - **I6b** (#98) sightings straight to OpenCTI's API, and mark-benign
    sightings once P0d (#4) lands.
  - **X2b** (#86) opt-in raw event export (personal data in raw lines).
  - **I13c** (#78) optional `intel.vulnx` (the operator's ProjectDiscovery
    key) behind `cve_info`.
- **P1** (#5) `detector.baseline`: per-minute series per key, per account and
  host-wide; per-account profile (usual sources, hours). Prediction behind a
  `Forecaster` interface: pure-Go EWMA + MAD by default, optional
  time-series model sidecar (Chronos-Bolt, Toto 2.0). Target: low-and-slow
  distributed spraying.
- **P0c** (#3) Decision log: model id/version, evidence hash, per-question
  probabilities, operator feedback.
- **P0d** (#4) Feedback loop: confirm/reject in the web UI and
  `warden ctl mark benign|malicious`, tuning thresholds/allowlists.
- **P2** (#6) `warden eval`: replay a labelled corpus (testdata, AuditBench subset,
  operator labels) through analysts (Qwen3.5-9B, Foundation-Sec-8B,
  RedSage-8B, Claude; Jev opt-in) and forecasters (Go vs TSFM). Reports
  accuracy, false-positive rate, calibration, latency, cost.
- **R6** (#19) `warden init`: fingerprint the host, pick profiles (ssh, nginx,
  wordpress, docker…), merge them (maps deep, scalars override, lists
  append), propose a config in dry-run; `warden config explain`. It also
  configures the agent's model provider (A1). Log discovery becomes data
  (H1's service catalogue, adding Caddy and Traefik) and `--analyst=`
  replaces the hardcoded default model.
- Host coverage, proposed ([plan](host-coverage-plan.md)): **H1** (#148) a
  service catalogue as data and an unprivileged inventory (units, packages,
  journal streams, `/var/log`, listeners); **H3** (#150) unparsed lines
  counted per stream, with a few redacted samples; **H2** (#149)
  `warden services`, which says per service whether warden covers it, could
  cover it with config, or cannot see it, and why; **H4** (#151) a generic
  auth-failure pattern set in monitor for services without a parser.
- Platforms, proposed ([plan](distribution-plan.md#d6-platform-facts-probes-and-the-doctor-verdict)):
  **D6** (#157) warden detects where it runs (metal, VM, LXC, OpenVZ,
  container, Kubernetes pod, gVisor, WSL) and probes what works there.
  `warden doctor` says whether bans work, fails when they would land in the
  wrong network namespace, and `warden init --target auto` picks a target
  profile kept as data.
- More parsers (#51): postfix (SASL auth as `service: smtp`) and generic JSON
  application logs with a field mapping, both on G1.
- **G1** (#128) Generic parsers: `parser.regex` and `parser.json` mapped onto
  events by config, kinds and fields declared once in `pkg/model` (and
  exported to the dashboard), fixtures with parser config, `detector.pathprobe`
  not tied to `http.req`, a journald `fields:` list. Before E2 (#117), which
  adds `service.fault` and needs `UNIT=` / `COREDUMP_*`.
  [Extensibility map](extensibility-map.md#g1-generic-parsers-and-an-event-schema).
- **G6** (#134) Pack-section registry: packs, fixtures, backtest, coverage and
  drafts for any engine. Before E3 (#122) and E4b (#123), whose `attribution:`
  and `shape:` sections become registered sections; v0.5's YARA (I7) and
  osquery (I9) packs reuse it.
  [Extensibility map](extensibility-map.md#g6-pack-section-registry).
- **G2** (#129) Intel source registry: feed formats as a registry with generic
  `json` / `csv`, one catalogue file for built-in sources, every enricher block
  read, health for cdncheck, CVE and geo data.
- **G3** (#130) `intel.Lookup` for per-IP APIs (InternetDB, GreyNoise,
  AbuseIPDB check): asynchronous, rate-limited, cached; groundwork for
  SpiderFoot S3 (`ip_info`).
- **G4** (#131) LLM provider parity: `chat.openaicompat` (agent on a local
  model), one token ledger for analyst, chat, agent and scorer, a chat tool
  registry. Before A1 and J1.
- ✅ **G5** (#132, PR #143) Store role interfaces; P0c, J1 and A1 add their tables behind
  them rather than on `*store.Store`.
- **G10** (#133) One source for release facts: arch list, `WARDEN_REPO`, actions
  pinned by SHA, a Debian / Ubuntu / Rocky test matrix.
- Storage ([storage audit](storage-audit.md), added 2026-11-18):
  - **T1** (#144) Store fast paths and counted drops: event queries that use
    their indexes, bounded `SourceCounts`, cached status counts, one GeoIP set,
    cached feed parses, metrics for every drop nothing counts today, store
    size and free-space health.
  - **T2** (#145) Event log layout: `events.db` apart from durable state, raw
    lines with their own retention, G1's well-known fields as columns, an
    `incident_signals` table, per-minute rollups.
  - **T3** (#146) Retention for the tables that are never pruned (off by
    default), batched prunes, incremental vacuum, sightings file rotation,
    orphaned-file checks in `warden doctor`.
- **J1** (#104) `scorer.jev` in shadow mode: a new `module.Scorer` kind
  answers five typed questions about the incident's evidence (no IP, no raw
  lines); answers go to the decision log and the web UI and change nothing.
  [Jev plan](jev-plan.md). P0c and P0d are its J0; P2 measures it (J2).
- **A1** (#105) Agent core: `internal/agent` jobs on the
  `internal/chat` tool loop, run log, inbox page and store, the analyst moved
  over as the Investigate job, a daily Briefing job, the `proactive` level,
  `warden ctl agent`. [Agent plan](agent-plan.md),
  [ADR 0010](adr/0010-proactive-agent.md) (proposed).
- **A2** (#106) Agent tools computed in code (`timeline`,
  `related_keys`, `rule_stats`, `retro_hunt`, `simulate_rule`), bounded
  follow-ups, read-only audit runs, notes, `raise`, watches with TTL; the
  Compromise follow-up job.

Runtime exploits ([runtime-exploits plan](runtime-exploits-plan.md)): generic
defences against memory-corruption bugs in nginx, PHP, the JVM and similar
runtimes (nginx2root, Java4Shell, PHP2Shell), built from what surrounds the
payload instead of a signature per CVE. Waves: E2, E1a and E4a in parallel;
then E1b and E6; then E3; E4b with P1.

- **E2** (#117) `service.fault` events: `parser.fault` for kernel
  segfaults, systemd-coredump, unit core dumps, OOM kills, nginx and PHP-FPM
  worker crashes, PHP memory-limit errors and JVM fatal errors;
  `source.journald` gains raw field matches, kernel messages and per-record
  tags; an alert-only crash-loop rule and a health item.
- **E1a** (#118) `auditor.runtime`, unprivileged: inventory of running
  runtimes (including JREs bundled with Jira, Keycloak, …), processes running
  since before their package was updated (start time against package install
  time) with the CVEs that update fixed; `internal/pkgdb` (file → package);
  `warden ctl runtimes`.
- **E4a** (#119) Extended nginx log format: optional `key=value`
  fields after the user agent (request length and time, connection and
  requests per connection, upstream address and status, protocol).
- **E1b** (#120) Exposure check files: YAML checks tied to CVEs
  (config tokens, php.ini, process command lines, CPU flags, kernel modules,
  versions), hot-reloaded, no arbitrary commands. The first file covers the
  November 2026 nginx, JVM, PHP and kernel SCTP preconditions. A subset of
  I10's format.
- **E6** (#121) Derived events: a pack rule may turn its signal into a
  `derived.<rule>` event that runs through the detectors once, so ordinary
  `temporal` rules combine weak signals per source; multi-stream pack fixtures
  (`logs:`) that interleave access and fault lines.
- **E3** (#122) Fault attribution, a new pack section: a source active
  before nearly every fault of a service, far more often than its share of
  time explains (binomial tail), is proposed for a ban. Planned restarts,
  never-touch and CDN sources are excluded. `runtime-faults` built-in pack in
  monitor; fault facts in evidence; a corpus scenario and a VM lab test.
- **E4b** (#123) Traffic-shape outliers against the site's own
  population (robust z on request length, requests per connection, request
  time, error rate) as weak derived signals, combined with E3 in
  `runtime-exploit-suspect`. Shares its statistics with P1.

R7 and R8 moved to v0.5 (2026-11-18): R8 needs the one-shot job runner of
[ADR 0006](adr/0006-one-shot-jobs.md), which v0.5 builds for I7 anyway.

### v0.5 Files and host state

Goal: see what logs cannot — dropped webshells and miners, new SSH keys, cron
entries and units — and tie it back to the traffic that caused it.

- **R7** (#20, moved from v0.4) Container logs through the Docker journald
  driver; container name on events and incidents; parser chosen per container
  (an explicit `parser:` on the source, G1's journald `fields:` and generic
  parsers).
- **G7** (#135) Distro-neutral updates and CVE data: a `pkgmgr` interface
  (apt, dnf, zypper, apk) and a `CVESource` interface, adding Ubuntu (I13's
  leftover).
- **R8** (#21, moved from v0.4) Container posture audit (privileged, caps,
  root, Docker socket mounts, `0.0.0.0` ports) as a separate root one-shot job
  without network; [ADR 0006](adr/0006-one-shot-jobs.md) amends ADR 0002.
- **E1c** (#124) Root runtime checks on R8's one-shot job runner:
  deleted or replaced libraries in `/proc/PID/maps`, exact executable paths,
  `nginx -T`; findings merged into `auditor.runtime` (E1a).
  [Runtime-exploits plan](runtime-exploits-plan.md).
- **E5** (#125) `parser.auditd`: `execve` by web and app service users
  as `proc.exec` events (a documented audit rule set; warden does not install
  it). Shipped rules for a service user starting a shell, a downloader or
  anything in `/tmp`, tied through E3/E6 to the source that faulted the
  service. The bridge until the eBPF sensor (K3, v0.7).
- **I7** (#52) `warden scan`: YARA file scanning as a one-shot systemd job outside
  the daemon (no network, CPU / IO quotas, its own hardening; ADR 0006).
  Engines: pure-Go `yargo` (default, in the static binary) and an optional
  pinned YARA-X `yr` binary for modules. Webroots, upload dirs, tmp,
  `/dev/shm`, cron and systemd paths; size, time and mtime/hash caching. Built-in pack of
  MIT/DRL rules with attribution in findings; larger sets fetched at runtime.
  New YARA packs start in monitor and are checked against a clean scan
  first. No quarantine or delete.
- **I8** (#53) Files × traffic correlation: `file.yara` events in the same store as
  web events (requests to a flagged path → block the requester; upload
  followed by a flagged file → critical). `source.fswatch` (inotify) triggers
  single-path scans in the scan unit. The chat agent may draft YARA rules for
  review, not promote them.
- **I9** (#54) `parser.osquery` for osquery's differential results log, plus a
  shipped osquery pack (`authorized_keys`, crontab, systemd units, kernel
  modules, listeners, SUID, users) and a matching warden rule pack.
  Optional; warden never depends on osquery or uses its audit/BPF tables.
- `source.falco` (#55): Falco's JSON alerts as events (process, file and
  container activity after a request lands), correlated with web and SSH
  incidents; evidence, never a block on its own.
- **I14** (#67) `warden scan exposure`: an optional, pinned `nuclei` binary run as a
  one-shot job against the host's own listeners and vhosts, with a tag
  allowlist (exposure, misconfig, panels, config, backup). No intrusive,
  credential, code, headless or OAST templates. Findings go over the ctl socket.
  The job registers a run so its own traffic is tagged `selfscan`
  and skipped by detectors. The host's own addresses join loopback as
  always protected. Needs an amendment to ADR 0006 point 2 (reach the host's
  own addresses only).
- **K1** (#89) Kernel posture and readiness: `auditor.kernel` (lockdown,
  Secure Boot, active LSMs, BPF LSM / fanotify / BTF, module signing,
  ptrace scope, taint) and a `warden scan kernel` job (unknown BPF programs,
  hidden modules); `warden doctor` says which prevention mode the host can
  run. [Prevention plan](prevention-plan.md#k1-kernel-posture-and-readiness-audit-v05-files-and-host-state-89).
- **K2** (#90) `warden scan memory`: a one-shot job (`CAP_SYS_PTRACE`, no
  network) that looks for fileless indicators (memfd or deleted executables,
  executables in writable dirs, executable anonymous memory outside JITs,
  `LD_PRELOAD`) and runs YARA over those regions; findings correlate with web
  and SSH incidents; it never kills or dumps.
- **J3** (#107) Cascade: the LLM runs only when Jev is uncertain or
  disagrees with the rules; `urgency` can bring a notification forward.
  [Jev plan](jev-plan.md).
- **J4** (#108) Disagreement as review items: possible false positive
  of an automatic action, monitor rule ready for promotion, likely miss.
  Nothing is reverted automatically.
- **A3** (#109) Agent jobs: detection engineering (weekly rule review,
  narrower and gap-filling drafts, promote/demote suggestions) and
  false-positive review (narrower drafts, never allowlists).
  [Agent plan](agent-plan.md).
- **A4** (#110) Agent jobs: posture × traffic (audit, YARA and osquery
  findings linked to live probing), intel retro-hunt on KEV and feed updates,
  health triage.
- Host coverage, proposed ([plan](host-coverage-plan.md)): **H5** (#152)
  template mining over unparsed lines; **H6** (#153) parser drafts from those
  templates, approved by the operator and installed in monitor; **H7** (#154)
  `warden scan host`, a root one-shot job that names the process behind each
  port, the group that would make a log readable, containers, and runs Lynis.
- Platforms, proposed ([plan](distribution-plan.md#platforms-detect-then-configure)):
  **D7** (#158) `host_root:` for every auditor, and globs,
  `format: docker-json|cri` and fields from the path in `source.file`;
  **D8** (#159) `source.syslog`, `actuator.edge` and a Kubernetes ingress
  mode with no privileged pod, where a bouncer at the ingress enforces;
  **D3** (#160) the Docker image and compose file, on D6 and D7.

### v0.6 Autonomous agent

- **P3** (#7) Typed questions (intent, credential misuse, risk score); the engine,
  not the model, builds ban proposals from the incident key; cascade (cheap
  scorer first, LLM only for the uncertain band). The scorer's typed questions
  (J1, v0.4) and the cascade (J3, v0.5) arrive earlier through the
  [Jev plan](jev-plan.md); what remains here is the LLM analyst answering the
  same typed questions, with the engine building its ban proposals. Jev's
  injection check (J6) replaces the Prompt Guard 2 sidecar.
- **P4** (#8) Confidence bands in `policy.Match` mapped to an action ladder (block /
  short TTL or rate limit + notify / watch). Analyst proposals may be `auto`
  under narrow policy (e.g. block_ip ≤ 24h at confidence ≥ 0.9) only after P2
  numbers justify a new ADR superseding ADR-0004.
- **P5** (#9) Pilot report: share reaching a model, attacks no rule caught, wrong
  actions, added latency; funnel view in the web UI. Rollout watch → learn →
  act.
- **J5** (#111) Confidence bands from the scorer in `policy.Match`,
  choosing among actions a rule already proposed; part of P4 and its ADR.
  [Jev plan](jev-plan.md).
- **J6** (#112) Unknown User-Agents and paths classified into warden's closed
  class sets, plus an injection check; cached, asynchronous, evidence only.
  [Jev plan](jev-plan.md).
- **A5** (#113) Agent `act` level: narrow automatic actions for
  rule-proposed targets only, after `warden eval` numbers and the same new
  ADR. [Agent plan](agent-plan.md).
- The analyst drafts rules into the review queue (#56); the chat agent already
  can (ADR 0005, shipped in v0.2).

### v0.7 eBPF

- **X4** (#57) EDR coexistence: fingerprinting and audit record EDR agents
  that are present; warden's eBPF sensors stay off by default when one is found;
  authenticated webhook source for EDR alerts (untrusted, correlation only).
  [ADR 0008](adr/0008-deployment-model-and-integrations.md).

- `source.ebpf` (#58) (cilium/ebpf) for exec/connect/file; `kill_proc` and cgroup
  egress isolation actuators.
- **K3** (#91) `warden sensor`: the eBPF source of #58 as a fourth process
  (root, BPF capabilities only, no network), committed CO-RE objects so the
  build stays cgo-free; process trees on incidents.
  [ADR 0009](adr/0009-in-kernel-prevention.md).
- **K4** (#92) Exec and memory rules in **monitor**: pack section `exec:`,
  BPF LSM in audit mode (fanotify fallback on writable mounts), backtest over
  stored process events, suspicious events trigger memory scans, shipped
  `exec-*` packs with an Atomic Red Team corpus.
- **G8** (#136) Action-kind registry used by policy, core and the enforcer
  (kinds without checks stay refused, as since G0), composite actuators (several
  per kind), nftables hook and priority in config. Needed by #58's
  `kill_proc` / egress actuators and R9's deny-map; new kinds need an ADR.
  [Extensibility map](extensibility-map.md#g8-action-kind-registry-and-composite-actuators).
- **R9** (#22) Blocking behind a CDN: `trusted_proxies` for the real client IP
  (accepting `cdn:cloudflare`-style names resolved from I11's data) and
  an nginx / Caddy deny-map actuator in the enforcer (not an inline proxy).
- Forecasters on eBPF series (egress, process rates) (#10).

### v0.8 Hardening as code

- Auditors emit fix diffs; `warden harden plan|apply` (#60) with backup and
  rollback; CIS profiles.
- **I10** (#59) Check packs: declarative audit checks as data (Wazuh SCA style:
  `condition: all|any|none`, file / regex / dir / allowlisted command /
  process / sysctl / listener rules, rationale, remediation, CIS IDs), with
  Velociraptor-style `precondition` and parameters. Go auditors stay for
  checks that need code. The sysctl and sshd baselines, Go tables today, become
  the first shipped check packs.

### v0.9 Prevention

Goal: enforce, in the kernel, what monitor mode proved, and keep a root
attacker from silencing warden quietly. Every deny comes from a pack the
operator promoted. [Prevention plan](prevention-plan.md),
[ADR 0009](adr/0009-in-kernel-prevention.md) (proposed).

- **K5** (#93) Exec rules enforced: promote per pack version, `-EPERM` from
  the BPF LSM hook, never-deny list and caps in the sensor's own config,
  leases that fall back to audit, fanotify enforce with a watchdog.
- **K6** (#94) Memory protections per unit: W^X with a JIT allowlist, no
  memfd exec, no `ptrace` / `process_vm_writev` into other processes;
  systemd equivalents recommended through `warden harden`.
- **K7** (#95) Self-protection: BPF LSM hooks guarding warden's processes,
  files, programs and maps; pinned links; drift checks; maintenance windows
  signed with an off-host operator key; `warden.disarm=1` break-glass;
  heartbeat to an external monitor. Limits stated: root with module loading,
  `/dev/mem` or another kernel still wins.

### v1.0 Fleet

- Agents stream to a `warden-hub`; shared bans; UI (#61).
- **G9** (#137) Backend-neutral core for the hub: a neutral ban type with the
  CrowdSec shape as one encoder, a second store backend (Postgres) behind G5's
  interfaces, a metrics sink.
- Cross-host forecasting (#11); anonymised cross-host summaries (same attack on
  several hosts within an hour).
- Answer cache keyed on bucketed evidence (#12).
- **R10** (#23) Signed rule feeds (minisign / Sigstore), always starting in
  monitor; distributed by warden-hub. Also carries runtime-fetched YARA sets
  (I7).
- Hub consensus (#62, CrowdSec-style): only signals from hash-pinned, unmodified
  packs count; a quorum of independent hosts; every shared decision expires.
  The hub never redistributes feeds whose terms forbid it.
- **I15** (#68) Outside-in exposure: the hub runs naabu (connect scan) and httpx
  against each agent's public addresses, with consent per agent, and compares the
  result with `auditor.listeners` ("Redis 6379 reachable from the internet").
- **K8** (#96) Fleet tamper evidence: the hub flags hosts whose heartbeat,
  sensor state or program hashes go silent or drift; optional TPM / IMA
  measurements; exec packs as signed rule feeds.
