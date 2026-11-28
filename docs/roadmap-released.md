# Released milestones

What each released milestone shipped, moved here from
[roadmap.md](roadmap.md) at release. Links inside point to the same docs as before.

## v0.1 (MVP) — released as v0.1.0

Goal: drop it on a VPS and it stops SSH and web scanners, tells you about it,
audits the box nightly, and an LLM writes readable incident and audit
summaries. Safe to run unattended (starts in dry-run).

| Area | v0.1 |
|---|---|
| Sources | `source.file` (tail with rotation), `source.journald` (linux, via `journalctl -o json`), `source.replay` |
| Parsers | `parser.sshd`, `parser.nginx` (combined) |
| Detectors | `detector.threshold` (generic YAML rules), `detector.pathprobe` (known-bad paths), `detector.baseline` (host baselines, distributed spraying; v0.5, monitor by default) |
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
- The analyst has no IP lookup tool (`ip_info`); the audit schedule is `every:` only (no cron syntax).
- Detection rules stay quiet for one rule window after firing for a key, so a ban can lag up to one window behind a policy change.

### Not in v0.1 (interfaces leave room)

eBPF sensors, behavioural baselines, Falco/Suricata ingest, threat-intel
feeds, file scanning, analyst auto-actions, auto-applied hardening, fleet mode. (The web UI and
LLM-drafted rules behind a review queue were pulled forward; see ADR 0005.)

## v0.2 More signal — released as v0.2.0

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
`source.falco` (#55) to v0.5 (both now in v0.6).

## v0.3 Threat intel — released as v0.3.0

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

## v0.4 Production on RareCloud — released as v0.4.0

Goal: what already ships (SSH and web bans, intel, the nightly audit, alerts,
the dashboard) targets RareCloud's Debian 12 and Ubuntu 22.04 /
24.04 Cloud VMs and VPSes. No new detection on the hot path. A pilot soak on
real RareCloud hosts is the exit gate. Scope and acceptance: [MVP plan](mvp-plan.md).
Milestone brief: [v0.4-production.md](milestones/v0.4-production.md).

Shipped in v0.4.0 (2026-11-19, see [CHANGELOG](../CHANGELOG.md) and the
[milestone brief](milestones/v0.4-production.md)): every phase below except
D11, verified on the local VM lab (Step 4, PR #231) with a 2-hour soak; the
12-hour lab soak runs after the tag. The tag is on `main`, so v0.4.0 also
carries early v0.5 work, off, idle or in shadow by default. Left over: D11
(#173), deferred until there is RareCloud access, and #168 (CI), which stays
open while `/pr-review` is the gate. #168 left the milestone at the
2026-11-19 tidy, and the GitHub milestone is closed.

- ✅ **G5** (#132, PR #143) Store role interfaces; P0c, J1 and A1 add their tables behind
  them rather than on `*store.Store`. (Done under the old v0.4 Adaptive.)
- ✅ **CI** (#168, PR #181): `/pr-review` plus the local matrix is the
  documented release gate. Fixing GitHub Actions is deferred; #168 stays open.
- ✅ **G10** (#133, PR #188) One source for release facts: arch list, `WARDEN_REPO`, actions
  pinned by SHA, a Debian 12, Ubuntu 22.04 and 24.04 test matrix and a package
  upgrade test from v0.3.0. The RHEL family is G10b (#175, v0.6).
- Platforms ([plan](distribution-plan.md#d6-platform-facts-probes-and-the-doctor-verdict)):
  ✅ **D6** (#157, PR #187) warden detects where it runs (metal, VM, LXC, OpenVZ,
  container, Kubernetes pod, gVisor, WSL) and probes what works there.
  `warden doctor` says whether bans work, fails when they would land in the
  wrong network namespace, and `warden init --target auto` picks a target
  profile kept as data.
- ✅ **T1** (#144, PR #189) Store fast paths and counted drops: event queries that use
  their indexes, bounded `SourceCounts`, cached status counts, one GeoIP set,
  cached feed parses, metrics for every drop nothing counts today, store
  size and free-space health.
- ✅ **T3** (#146, PR #192) Retention for the tables that are never pruned (off by
  default), batched prunes, incremental vacuum, sightings file rotation,
  orphaned-file checks in `warden doctor`.
- ✅ **G1** (#128, PR #186) Generic parsers: `parser.regex` and `parser.json` mapped onto
  events by config, kinds and fields declared once in `pkg/model` (and
  exported to the dashboard), fixtures with parser config, `detector.pathprobe`
  not tied to `http.req`, a journald `fields:` list. Before E2 (#117), which
  adds `service.fault` and needs `UNIT=` / `COREDUMP_*`.
  [Extensibility map](extensibility-map.md#g1-generic-parsers-and-an-event-schema).
- ✅ **G7a** (#135, PR #194) A `CVESource` interface and Ubuntu CVE data, so
  `auditor.updates` flags exploited CVEs fixed by pending updates on Ubuntu as
  it does on Debian (I13's leftover). The `pkgmgr` interface for dnf, zypper
  and apk is G7b (#174, v0.6).
- ✅ **R6** (#19, PR #191) `warden init`: fingerprint the host, pick profiles (ssh, nginx,
  wordpress, docker…), merge them (maps deep, scalars override, lists
  append), propose a config in dry-run; `warden config explain`.
  `--analyst=` replaces the hardcoded default model. Profiles use the
  parsers that exist after G1 and D6's `catalogue/`; the postfix profile
  waits for #51 (v0.6). H1's service catalogue is v0.6 and the agent-provider
  prompt comes with A1 (v0.5); how R6 makes log discovery data before H1 is
  an open question in the [brief](milestones/v0.4-production.md#gates).
- ✅ **P0c** (#3, PR #185) Decision log: model id/version, evidence hash, per-question
  probabilities, operator feedback.
- ✅ **P0d** (#4, PR #190) Feedback loop: confirm/reject in the web UI and
  `warden ctl mark benign|malicious`. P0c and P0d are in v0.4 so incidents
  (the lab's now, the pilot's later) get labels for J2.
- ✅ **T4** (#171, PR #193) Open incidents survive a daemon restart (check first that the
  v0.1.0 limitation still holds).
- ✅ **D5** (#172, PR #197) RareCloud kit: snapshot recipe and `warden reset --for-image`,
  a Terraform example, RareCloud management ranges for never-touch,
  `docs/rarecloud-pilot.md`. The first-boot scripts shipped in v0.3.0.
- ~~**D11** (#173) Pilot soak~~: **deferred** on 2026-11-19, not in v0.4.0, until there is
  RareCloud access (see [Later](roadmap.md#later)). v0.4 is verified on the local VM
  lab instead, with a 12-hour lab soak
  ([brief](milestones/v0.4-production.md)).
- Operator decisions on 2026-11-19: warden protects customer VMs, there are
  no webhook alerts, and the Anthropic analyst is on by default
  ([ADR 0011](adr/0011-outbound-data.md), accepted 2026-11-19; R6 writes it).

## v0.5 MVP — released as v0.5.0

Goal: one thin slice of every pillar, working together: baselines, runtime
faults, files, process activity, Jev as the decision model, the proactive
agent, hardening and fleet. Every new feature is off, in monitor or in dry-run,
and the v0.4 lab hosts must upgrade with no change in their decisions.
Accepted by `make demo-mvp`; see [MVP plan](mvp-plan.md).
Milestone brief: [v0.5-mvp.md](milestones/v0.5-mvp.md).

Shipped in v0.5.0 (2026-11-19, see [CHANGELOG](../CHANGELOG.md)): every
phase below, verified on the local VM lab (Step 4, PR #253) and by
`make demo-mvp` on two VMs with live Anthropic and Jev. Not yet run on
RareCloud hosts.

- ✅ **G4** (#131, PR #198) LLM provider parity: `chat.openaicompat` (agent on a local
  model), one token ledger for analyst, chat, agent and scorer, a chat tool
  registry. Before A1 and J1.
- ✅ **G6** Pack-section registry, split on 2026-11-19: **G6a** (#134, PR #223)
  packs, fixtures, backtest and coverage for any section, which I7's YARA
  packs use; **G6b** (#195, PR #242, after G6a) drafts for any section and a `Condition`
  interface, which H6 uses. E3's `attribution:`, E4b's `shape:`, I9's osquery
  and K4's `exec:` sections come later.
  [Extensibility map](extensibility-map.md#g6-pack-section-registry).
- ✅ **P1** (#5, PR #204) `detector.baseline`: per-minute series per key, per account and
  host-wide; per-account profile (usual sources, hours). Prediction behind a
  `Forecaster` interface, with the pure-Go EWMA + MAD forecaster. Target:
  low-and-slow distributed spraying. The foundation-model sidecar is P1b
  (#177, v0.8).
- ✅ **R7** (#20, PR #241) Container logs through the Docker journald
  driver; container name on events and incidents; parser chosen per container
  (an explicit `parser:` on the source, G1's journald `fields:` and generic
  parsers).
- ✅ **E2** (#117, PR #213) `service.fault` events: `parser.fault` for kernel
  segfaults, systemd-coredump, unit core dumps, OOM kills, nginx and PHP-FPM
  worker crashes, PHP memory-limit errors and JVM fatal errors;
  `source.journald` gains raw field matches, kernel messages and per-record
  tags; an alert-only crash-loop rule and a health item.
- ✅ **E1a** (#118, PR #219) `auditor.runtime`, unprivileged: inventory of running
  runtimes (including JREs bundled with Jira, Keycloak, …), processes running
  since before their package was updated (start time against package install
  time) with the CVEs that update fixed; `internal/pkgdb` (file → package);
  `warden ctl runtimes`.
- ✅ **I7** (#52, PR #229; I7b #224, PR #250; I7c #247, PR #255) `warden scan`: YARA file scanning as a one-shot systemd job outside
  the daemon (no network, CPU / IO quotas, its own hardening; ADR 0006).
  Engines: pure-Go `yargo` (default, in the static binary) and an optional
  pinned YARA-X `yr` binary for modules. Webroots, upload dirs, tmp,
  `/dev/shm`, cron and systemd paths; size, time and mtime/hash caching. Built-in pack of
  MIT/DRL rules with attribution in findings; larger sets fetched at runtime.
  New YARA packs start in monitor and are checked against a clean scan
  first. No quarantine or delete.
- ✅ **I8** (#53, PR #240; I8b #236, PR #243; I8c #237, PR #246) Files × traffic correlation: `file.yara` events in the same store as
  web events (requests to a flagged path → block the requester; upload
  followed by a flagged file → critical). `source.fswatch` (inotify) triggers
  single-path scans in the scan unit. The chat agent may draft YARA rules for
  review, not promote them.
- ✅ **E5** (#125, PR #245) `parser.auditd`: `execve` by web and app service users
  as `proc.exec` events (a documented audit rule set; warden does not install
  it). Shipped rules for a service user starting a shell, a downloader or
  anything in `/tmp`. The tie-in to the source that faulted the service comes
  with E3 (#122, v0.7). The bridge until the eBPF sensor (K3, v0.9).
- ✅ **J1** (#104, PR #207) `scorer.jev` in shadow mode: a new `module.Scorer` kind
  answers five typed questions about the incident's evidence (no IP, no raw
  lines); answers go to the decision log and the web UI and change nothing.
  [Jev plan](jev-plan.md). P0c and P0d are its J0; P2a measures it (J2).
- ✅ **P2a** (#6, PR #221) `warden eval` (J2): replays testdata and the v0.4
  labels through `scorer.jev` and the LLM analyst's verdict, and the Go
  forecaster over spray and busy-period series. Reports accuracy,
  false-positive rate, calibration, latency and cost, and writes the
  thresholds file J3 reads. The model and forecaster bake-off is P2b (#178,
  v0.8).
- ✅ **J3** (#107, PR #226) Cascade: the LLM runs only when Jev is uncertain or
  disagrees with the rules; `urgency` can bring a notification forward.
  [Jev plan](jev-plan.md).
- ✅ **A1a** (#105, PR #205) Agent core: `internal/agent` jobs on the
  `internal/chat` tool loop, run log and inbox store, the analyst moved over
  as the Investigate job, the `proactive` level, pause, `warden ctl agent`.
  [Agent plan](agent-plan.md), [ADR 0010](adr/0010-proactive-agent.md)
  (accepted 2026-11-19).
- ✅ **A1b** (#202, PR #206) The daily Briefing job in place of the digest, the Inbox
  and Agent activity pages in the dashboard, and `warden init` asking for a
  provider. [Agent plan](agent-plan.md).
- ✅ **A2a** (#106, PR #218) Agent tools computed in code (`timeline`,
  `related_keys`, `evidence`, `rule_stats`, `retro_hunt`, `simulate_rule`,
  `scores` behind J1), with a test that no tool can reduce protection.
- ✅ **A2b** (#214, PR #222) Bounded follow-ups, read-only audit runs, notes, `raise`,
  watches with TTL; the Compromise follow-up job. Per-IP lookup tools (`ip_info`) come with G3
  (#130, v0.6).
- ✅ **A4** (#110, PR #235) Agent jobs: posture × traffic (audit and YARA findings
  linked to live probing), intel retro-hunt on KEV and feed updates, health
  triage. osquery findings come with I9 (#54, v0.6).
- ✅ **A3a** (#109, PR #227) False-positive review: when the operator rejects or unbans,
  a narrower rule draft with its simulation, never an allowlist. The weekly
  detection-engineering job is A3b (#179, v0.8).
- ✅ **F1** (#199, PR #230) The sshd and sysctl auditors attach a typed fix to their
  findings, and `warden harden plan` shows the diff of the two files warden
  would write, which fixes are risky, and which another file overrides.
  [Harden plan](harden-plan.md).
- ✅ **F2** (#200, PR #234) `sudo warden harden apply` with a backup, `sshd -t`, a read
  back and a rollback window that undoes sshd changes unless confirmed from a
  new SSH session; `rollback` and `status`. Never automatic
  ([ADR 0012](adr/0012-operator-applied-hardening.md)). Closes #60. Other
  auditors and CIS profiles are F3 (#176, v0.7). [Harden plan](harden-plan.md).
- ✅ **W1** (#208, PR #228) `warden hub serve` for one customer's hosts: per-host keys,
  incidents and actions pushed by the existing `exporter.http`, a fleet API.
  [Hub plan](hub-plan.md), [ADR 0013](adr/0013-thin-hub.md).
- ✅ **W2** (#209, PR #233) A ban an operator approves on one host arrives on the others
  as an `ask` proposal through their own policy and never_touch; an unban
  withdraws it. [Hub plan](hub-plan.md).
- ✅ **W3** (#210, PR #249) The hub's read-only Fleet view. Closes #61.
  [Hub plan](hub-plan.md).
