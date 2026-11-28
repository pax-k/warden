# Roadmap

> Milestones v0.2–v1.0 include the phases of the
> [decision-models plan](decision-models-plan.md) (marked P0a…P5), the
> [rule packs plan](rule-packs-plan.md) (marked R0…R10) and the
> [integrations plan](integrations-plan.md) (marked I1…I10 and I16) and the
> [ProjectDiscovery plan](projectdiscovery-plan.md) (marked I11…I15), the
> [SpiderFoot plan](spiderfoot-plan.md) (marked S1…S7) and the
> [prevention plan](prevention-plan.md) (marked K1…K8). X1…X4 come from
> [ADR 0008](adr/0008-deployment-model-and-integrations.md) (deployment model,
> SIEM / SOAR / EDR). The [Jev plan](jev-plan.md) (J1…J6) and the
> [agent plan](agent-plan.md) (A1…A6) were added on 2026-11-18, and the
> [runtime-exploits plan](runtime-exploits-plan.md) (E1…E6) on the same day.
> The [extensibility map](extensibility-map.md) (G0…G10, added 2026-11-18)
> lists what is hardcoded and schedules each seam with the phase that first
> needs it. The [storage audit](storage-audit.md) (T1…T3) and the
> [host coverage plan](host-coverage-plan.md) (H1…H9) were added on the same
> day. The [harden plan](harden-plan.md) (F1…F3), the [hub plan](hub-plan.md)
> (W1…W3), the [quality plan](quality-plan.md) (Q1…Q17), the
> [console plan](console-plan.md) (M1…M5) and the
> [network plan](network-plan.md) (N1…N7) followed on 2026-11-19.
>
> **Shirudo integration added on 2026-11-25** (Y1…Y6, no plan doc or issues
> yet; Y because M is the console plan).
> [Shirudo](https://github.com/shirudo-dev/shirudo) (Cisco and OpenAI,
> BSD-2) loads signed, TPM-measured eBPF and Java "shields" per CVE. warden
> treats it as an outside tool under
> [ADR 0008](adr/0008-deployment-model-and-integrations.md): a one-shot job
> reads its JSON; warden never loads, unloads or signs a shield. It needs a
> patched bpf-next kernel, a TPM 2.0 and systemd 256, so Y2 onward only
> matters on hosts that run it.
>
> **RareCloud vps-apps added on 2026-11-28** (Z1…Z6,
> [plan](rarecloud-plan.md)): SSH on vps-apps servers in v0.6, their Caddy
> access log and app logins in v0.7.
>
> **v0.9 Prevention added on 2026-11-18** between v0.8 and v1.0 (no
> renumbering; since merged into v0.9 Kernel and prevention): in-kernel exec blocking, memory protections and
> self-protection ([ADR 0009](adr/0009-in-kernel-prevention.md), proposed).
>
> Every item planned in a milestone below has a GitHub issue (#N) in the milestone of the same name.
> The unscheduled distribution phases under [Later](#later) (D4, D9, D10, D11)
> have issues but no milestone, and so do M5 (#284, under Later) and #168 (CI).
> The Shirudo phases (Y1…Y4 in v0.7, Y5 in v0.9, Y6 in v1.0) have no plan doc
> or issues yet; run /shape before scheduling them.
>
> **Replanned on 2026-11-19** ([MVP plan](mvp-plan.md)): breadth first. v0.4
> is now Production on RareCloud and v0.5 the MVP; the rest of the old v0.4
> Adaptive and v0.5 Files and host state moved to themed milestones. Old →
> new: Autonomous agent v0.6 → v0.8 (with the decision models), Hardening as
> code v0.8 → part of v0.6 Coverage and posture, eBPF v0.7 and Prevention v0.9
> → v0.9 Kernel and prevention; v0.7 Runtime exploits is new. The
> [v0.4 Adaptive brief](milestones/v0.4-adaptive.md) is superseded and says
> where each phase went.
>
> **Renumbered on 2026-11-18.** Two new milestones were added (v0.3 Threat intel and
> v0.5 Files and host state), so later milestones moved: Adaptive v0.3 → v0.4,
> Autonomous agent v0.4 → v0.6, eBPF v0.5 → v0.7, Hardening as code v0.6 → v0.8.
> Accepted ADRs keep the old numbers. ADR 0004's "v0.4" and ADR 0005's
> "roadmap v0.6" meant v0.6 Autonomous agent and v0.8 Hardening as code; since
> 2026-11-19 they mean v0.8 Autonomous agent and decision models and v0.6
> Coverage and posture.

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

## Later

Installing on Linux, Docker and Kubernetes (packages, `warden init`/`doctor`,
image, Helm chart, RareCloud pilot) is planned in
[distribution-plan.md](distribution-plan.md) as D0…D10. D6–D10 make the
platform a detected fact instead of a code path
([Platforms](distribution-plan.md#platforms-detect-then-configure)): D6 is
in v0.4, D7 and D8 in v0.6, D3 in v0.7. The RareCloud kit (D5, #172) is in v0.4,
built from RareCloud's public docs. The pilot soak (**D11**, #173) is
unscheduled until there is RareCloud access (deferred 2026-11-19). It adds
vps-apps hosts and stays SSH only ([RareCloud plan](rarecloud-plan.md)). D0 is G10's distro matrix (#133, Debian and Ubuntu;
the RHEL family is G10b, #175). Still unscheduled: **D9** (#161) edge log
intake for platforms without a host; **D4** (#162) the Helm chart, ingress
and node modes, including RareCloud Managed Kubernetes; **D10** (#163)
OpenRC and hosts without systemd.

**M5** (#284) `warden config set`, a root command that writes
`conf.d/90-local.yaml` after checking it, linked from the Settings page;
unscheduled ([console plan](console-plan.md#m5-warden-config-set-not-scheduled)).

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
`source.falco` (#55) to v0.5 (both now in v0.6).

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

### v0.4 Production on RareCloud — released as v0.4.0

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
  RareCloud access (see [Later](#later)). v0.4 is verified on the local VM
  lab instead, with a 12-hour lab soak
  ([brief](milestones/v0.4-production.md)).
- Operator decisions on 2026-11-19: warden protects customer VMs, there are
  no webhook alerts, and the Anthropic analyst is on by default
  ([ADR 0011](adr/0011-outbound-data.md), accepted 2026-11-19; R6 writes it).

### v0.5 MVP — released as v0.5.0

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

### v0.6 Coverage and posture

Goal: see every service and the host state, and fix what the audit finds.
Scope, order and gates: [v0.6 brief](milestones/v0.6-coverage.md).

- Quality ([plan](quality-plan.md)): fixes from the 2026-11-19 code
  audit, in four waves.
  - **Wave 1**
    - **Q1** (#261) `make test` passes on Linux with `-race`, and removing the
      package disables every warden timer.
    - **Q2** (#262) attacker-controlled log text never reaches a model outside
      the untrusted fence, and llmsafe caps and cleans it.
    - **Q3** (#263) only rule, feed and SOAR proposals can be automatic. Queued
      bans are checked again when the enforcer comes back. Enforcer refusals
      are counted.
    - **Q4** (#264) failure-modes.md, the extensibility map and the "Keep
      hardcoded" list match the code.
  - **Wave 2**
    - **Q5** (#265) every model call is charged, including failed and cut-off
      ones. Budgets survive restarts. The analyst uses prompt caching.
    - **Q6** (#266) bad tokens can't lock out the operator, `web.hosts` always
      applies, and integration and hub keys are throttled.
    - **Q7** (#267) encoded SQLi and Log4Shell payloads, payloads in the
      User-Agent, and WordPress login brute force are detected (new rules in
      monitor).
    - **Q8** (#268) OpenSSH 10 `sshd-auth`, pre-auth disconnects, new keys,
      per-user and low-and-slow SSH attacks (new rules in monitor).
    - **Q9** (#269) auditors say what they can't see. Alerts no longer repeat
      when a count changes. Update checks work beyond Debian.
    - **Q10** (#270) the dashboard shows API errors and cut-off lists instead
      of empty states.
  - **Wave 3**
    - **Q11** (#271) IPv6 attackers rotating through a /64 are counted and can
      be banned as one prefix (waits on
      [ADR 0014](adr/0014-ipv6-prefix-bans.md)).
    - **Q12** (#272) adding an address to never-touch lifts its ban at once.
      `warden init` proposes the host's own subnets.
    - **Q13** (#273) an operator unban no longer lengthens the next ban,
      overlapping rules don't escalate one behaviour, and each rule shows its
      approve, reject and unban record.
    - **Q14** (#274) migrations, config ranges, schedules across restarts,
      notifiers that can't block each other, and strict module config checks.
    - **Q15** (#275) harden can't lock out key-based or LDAP logins, and
      rollback is safe after a crashed apply.
  - **Wave 4**
    - **Q16** (#276) a slow disk no longer stalls the pipeline: SQLite writes
      leave the hot-path lock.
    - **Q17** (#277) the analyst gets host facts and scores up front. Local
      model servers that return content in parts work. Plus the remaining
      data fixes.
- Host coverage ([plan](host-coverage-plan.md)): **H1** (#148) a
  service catalogue as data and an unprivileged inventory (units, packages,
  journal streams, `/var/log`, listeners); **H3** (#150) unparsed lines
  counted per stream, with a few redacted samples; **H2** (#149)
  `warden services`, which says per service whether warden covers it, could
  cover it with config, or cannot see it, and why; **H4** (#151) a generic
  auth-failure pattern set in monitor for services without a parser.
- Host coverage ([plan](host-coverage-plan.md)): **H5** (#152)
  template mining over unparsed lines; **H6** (#153) parser drafts from those
  templates, approved by the operator and installed in monitor; **H7** (#154)
  `warden audit host`, a root one-shot job that names the process behind each
  port, the group that would make a log readable, containers, and runs Lynis.
- Host coverage: **H8** (#281) the System page shows warden's own timers,
  intel and GeoIP age, host id, platform and hub link, with a new `geoip`
  health item. [Host coverage](host-coverage-plan.md#h8-wardens-own-state-on-the-system-page).
- Console ([plan](console-plan.md)): read-only pages, no config
  writes from the browser.
  - **M1** (#279) the daemon's memory, CPU, goroutines and file
    descriptors on a new Stats page and in `/metrics`.
  - **M2** (#280) LLM tokens and an estimated cost per day, per consumer
    and per model, from a dated price table.
  - **M3** (#282) events, incidents, bans and decisions per day, after T2's
    rollups.
  - **M4** (#283) a read-only Settings page: each value, the file it came
    from, reload or restart, "restart pending", and a snippet to copy; the
    runtime switches in one place. After Q10.
- **H9** (#51) More parsers: postfix (SASL auth as `service: smtp`) and generic JSON
  application logs with a field mapping, both on G1.
- **G2** (#129) Intel source registry: feed formats as a registry with generic
  `json` / `csv`, one catalogue file for built-in sources, every enricher block
  read, health for cdncheck, CVE and geo data.
- **G3** (#130) `intel.Lookup` for per-IP APIs (InternetDB, GreyNoise,
  AbuseIPDB check): asynchronous, rate-limited, cached; groundwork for
  SpiderFoot S3 (`ip_info`).
- **T2** (#145) Event log layout: `events.db` apart from durable state, raw
  lines with their own retention, G1's well-known fields as columns, an
  `incident_signals` table, per-minute rollups.
- **R8** (#21) Container posture audit (privileged, caps,
  root, Docker socket mounts, `0.0.0.0` ports) as `warden audit containers`, a
  separate root one-shot job
  without network; [ADR 0006](adr/0006-one-shot-jobs.md) amends ADR 0002.
- **I9** (#54) `parser.osquery` for osquery's differential results log, plus a
  shipped osquery pack (`authorized_keys`, crontab, systemd units, kernel
  modules, listeners, SUID, users) and a matching warden rule pack.
  Optional; warden never depends on osquery or uses its audit/BPF tables.
- **I16** (#55) `source.falco`: Falco's JSON alerts as events (process, file and
  container activity after a request lands), correlated with web and SSH
  incidents; evidence, never a block on its own.
- **I14** (#67) `warden audit exposure`: an optional, pinned `nuclei` binary run as a
  one-shot job against the host's own listeners and vhosts, with a tag
  allowlist (exposure, misconfig, panels, config, backup). No intrusive,
  credential, code, headless or OAST templates. Findings go over the ctl socket.
  The job registers a run so its own traffic is tagged `selfscan`
  and skipped by detectors. The host's own addresses join loopback as
  always protected. Needs an amendment to ADR 0006 point 2 (reach the host's
  own addresses only).
- Platforms ([plan](distribution-plan.md#platforms-detect-then-configure)):
  **D7** (#158) `host_root:` for every auditor, and globs,
  `format: docker-json|cri` and fields from the path in `source.file`;
  **D8** (#159) `source.syslog`, `actuator.edge` and a Kubernetes ingress
  mode with no privileged pod, where a bouncer at the ingress enforces.
- Follow-ups from v0.3:
  - **I6b** (#98) sightings straight to OpenCTI's API, and mark-benign
    sightings once P0d (#4) lands.
  - **X2b** (#86) opt-in raw event export (personal data in raw lines).
  - **I13c** (#78) optional `intel.vulnx` (the operator's ProjectDiscovery
    key) behind `cve_info`.
- **I10** (#59) Check packs: declarative audit checks as data (Wazuh SCA style:
  `condition: all|any|none`, file / regex / dir / allowlisted command /
  process / sysctl / listener rules, rationale, remediation, CIS IDs), with
  Velociraptor-style `precondition` and parameters. Go auditors stay for
  checks that need code. The sysctl and sshd baselines, Go tables today, become
  the first shipped check packs.
- **G7b** (#174) The `pkgmgr` interface: apt, dnf, zypper and apk, with the
  reboot-required check per distro.
- **G10b** (#175) The RHEL family in the test matrix: Rocky, AlmaLinux,
  CentOS Stream.
- Network evidence ([network plan](network-plan.md)): Suricata or Zeek, run
  by the operator as a passive IDS, is the network sensor; warden reads its
  JSON output and links no code from either.
  - **N1** (#286) `net.flow`, `net.alert`, `net.anomaly` kinds;
    `src_port`, `dst_ip`, `dst_port`, `community_id`, `proven` fields;
    Community ID v1.
  - **N2** (#287) Suricata EVE ingest: alerts, anomalies and flows as
    events, with handshake proof per flow; catalogue entry and `warden init`
    detection; health when EVE goes silent.
  - **N3** (#288) Zeek JSON ingest (`conn`, `notice`, `weird`), proof from
    `conn_state`; TSV logs reported, not guessed.
  - **N4** (#289) `network` pack in monitor: port scans, closed-port
    sweeps, per-port floods, high-severity IDS alerts. Unproven (spoofable)
    flows are capped at `ask` by policy.
- Fixes: #232 (journald `TestFollow` flake, before Q1) and #294 (the Claude
  `fallbacks` key will default to off for `analyst.anthropic` and
  `chat.anthropic`).
- RareCloud vps-apps servers, SSH side ([plan](rarecloud-plan.md)):
  - **Z1** (#302) A tail on RareCloud's vps-apps recipe installs warden
    once the vps-apps install ends. `warden doctor` names fail2ban, other nftables tables,
    sshd drop-ins read before warden's, and a missing Docker mask.
  - #301 The installer waits for the dpkg lock instead of failing on a
    busy first boot.

### v0.7 Runtime exploits

Runtime exploits ([runtime-exploits plan](runtime-exploits-plan.md)): generic
defences against memory-corruption bugs in nginx, PHP, the JVM and similar
runtimes (nginx2root, Java4Shell, PHP2Shell), built from what surrounds the
payload instead of a signature per CVE. E2 and E1a ship in v0.5. Waves here:
E4a and E1b in parallel; then E6; then E3; then E4b.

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
- **E1c** (#124) Root runtime checks on R8's one-shot job runner:
  deleted or replaced libraries in `/proc/PID/maps`, exact executable paths,
  `nginx -T`; findings merged into `auditor.runtime` (E1a).
  [Runtime-exploits plan](runtime-exploits-plan.md).
- **K1** (#89) Kernel posture and readiness: `auditor.kernel` (lockdown,
  Secure Boot, active LSMs, BPF LSM / fanotify / BTF, module signing,
  ptrace scope, taint) and a `warden scan kernel` job (unknown BPF programs,
  hidden modules); `warden doctor` says which prevention mode the host can
  run. [Prevention plan](prevention-plan.md#k1-kernel-posture-and-readiness-audit-v07-runtime-exploits-89).
- **K2** (#90) `warden scan memory`: a one-shot job (`CAP_SYS_PTRACE`, no
  network) that looks for fileless indicators (memfd or deleted executables,
  executables in writable dirs, executable anonymous memory outside JITs,
  `LD_PRELOAD`) and runs YARA over those regions; findings correlate with web
  and SSH incidents; it never kills or dumps.
- Virtual patches for the operator's WAF ([network plan](network-plan.md#n5-the-waf-pack-section-and-seclang-export)):
  warden backtests and exports them; it never evaluates a request
  ([ADR 0008](adr/0008-deployment-model-and-integrations.md) §3).
  - **N5** (#290) `waf:` pack section, `warden rules import
    crowdsec-vpatch` (MIT), `warden waf export --format seclang` as a CRS
    plugin for Coraza; monitor exports log only.
  - **N6** (#291) WAF backtest over stored `http.req` events and the CRS
    corpora; rules that logs can't show are reported, not passed.
  - **N7** (#292) `warden waf export --format suricata`: alert-only
    Suricata rules for hosts without a proxy WAF; alerts come back as
    `net.alert`.

- Shirudo shields, read only (see the note at the top). Waves: Y1; then
  Y2; then Y3 and Y4 in parallel.
  - **Y1** Lab and fixtures: a Lima profile with Shirudo's bpf-next kernel
    and swtpm, and recorded `shirudo status --json`, `keys` and
    `bpm tree show` output in `testdata/` (healthy, tampered, key revoked,
    init failed). Nothing parses Shirudo output before these exist.
  - **Y2** `auditor.shirudo` and a `warden scan shirudo` job (root, no
    network): loaded shields, signers, tamper and integrity counters,
    boot-restore state. Findings for tampering, a host that booted
    unprotected, a revoked or unloaded shield and an event log near its
    8 MiB limit; each failure path gets a metric, a health item and a line in
    [failure-modes.md](failure-modes.md).
  - **Y3** Exposure says "shielded": E1a and E1b findings joined with the
    `fixes` CVEs of loaded shields ("exposed, contained by `app-sandbox`" or
    "exposed, no shield"); a JVM that started before a Java shield loaded
    counts as unshielded. A Shield column on the dashboard.
  - **Y4** Coexistence: K1's `warden scan kernel` recognises Shirudo's guard
    programs and signed shields instead of reporting unknown BPF. On a
    Shirudo host, `warden doctor` says warden's own sensor (K3–K7) stays
    off, as X4 does next to an EDR, because Shirudo admits only BPF signed
    by its operator.

- AI acts under policy ([ADR 0015](adr/0015-model-autonomy-under-policy.md),
  accepted 2026-11-19): the analyst and agent may ban on their own, but
  only under a policy rule the operator writes, for a model `warden eval`
  measured on the host, and within hardcoded ceilings. Off by default.
  - **J5** (#111) A policy rule naming `analyst:` or `agent:` may decide a
    model proposal `auto`; `model_confidence` and Jev `scorer` match
    conditions; the thresholds file gets one entry per measured model, and
    unmeasured models stay `ask`. [Jev plan](jev-plan.md#j5-model-proposals-decided-by-policy-and-confidence-in-policymatch).
  - **A6** (#296) Ceilings no rule can lift: `block_ip` on the incident key
    only, TTL ≤ 24h after escalation, no spoofable, benign or edge target,
    a model rate limit (default 10/h, at most 30/h) apart from the global
    one, a breaker after 3 operator reversals in 24h, and undo labels.
    [Agent plan](agent-plan.md#a6-hardcoded-ceilings-for-model-origin-automatic-actions).
  - **A5** (#113) The agent's `act` level; "Applied by AI" with Undo in the
    dashboard, the briefing and `warden ctl ai status|resume`.
    [Agent plan](agent-plan.md#a5-the-agents-act-level).

- RareCloud vps-apps servers, web side ([plan](rarecloud-plan.md)):
  - **Z2** (#303) Container services in the catalogue: Caddy in Docker read
    from journald by exact container name; IPv6 visitors seen as the Docker
    gateway are dropped and counted; journald's suppressed lines are counted.
  - **Z3** (#304) An access log for vps-apps' Caddy, upstream: an issue
    first, then one PR.
  - **Z4** (#305) `make vm-lab-vpsapps`: vps-apps at a pinned commit next to
    warden, with real bans on 443 and an upgrade.
  - **Z5** (#306) Login-guessing rules in monitor for Forgejo, n8n and
    Grafana, and Nextcloud from its redirect header or its own log.
  - **Z6** (#307) Upgrading a vps-apps host: a runbook, and `warden services`
    suggests sources added since the first install.
- Moved from v0.6 on 2026-11-28 ([v0.6 brief](milestones/v0.6-coverage.md#decisions)):
  **D3** can't be signed or published while GitHub Actions is off (#168);
  **F3** needs a plan section and ADR 0012 amendments first.
  - **D3** (#160) the Docker image and compose file, on D6 and D7.
    [Platforms](distribution-plan.md#platforms-detect-then-configure).
  - **F3** (#176) Harden, the rest: fix diffs from the other auditors and
    I10's check packs; CIS profiles select which fixes apply.
    [Harden plan](harden-plan.md).

### v0.8 Autonomous agent and decision models

Goal: models earn more say, measured against the operator's labels first.
Model autonomy itself starts in v0.7 (J5, A6, A5); v0.8 widens it with the
engine-built targets of P3 and the action ladder of P4.

- **P1b** (#177) Optional time-series foundation-model forecaster sidecar
  (Chronos-Bolt, Toto 2.0); default only if P2b shows it wins clearly.
- **P2b** (#178) `warden eval` bake-off: local analysts (Qwen3.5-9B,
  Foundation-Sec-8B, RedSage-8B), Claude as reference, an AuditBench subset;
  the Go forecaster against P1b.
- **J4** (#108) Disagreement as review items: possible false positive
  of an automatic action, monitor rule ready for promotion, likely miss.
  Nothing is reverted automatically.
- **J6** (#112) Unknown User-Agents and paths classified into warden's closed
  class sets, plus an injection check; cached, asynchronous, evidence only.
  [Jev plan](jev-plan.md).
- **A3b** (#179) The weekly detection-engineering agent job: per-rule fire
  rates and verdict mix, narrower and gap-filling drafts, promote / demote
  suggestions, J4's likely misses.
- **P3** (#7) The engine, not the model, builds ban proposals from the
  incident key. Jev answers the typed questions (J1) and the cascade is J3,
  both in v0.5 ([Jev plan](jev-plan.md)). Jev's injection check (J6) replaces
  the Prompt Guard 2 sidecar.
- **P4** (#8) Confidence bands in `policy.Match` mapped to an action ladder (block /
  short TTL or rate limit + notify / watch), built on v0.7's J5 and inside
  A6's ceilings ([ADR 0015](adr/0015-model-autonomy-under-policy.md)).
- **P5** (#9) Pilot report: share reaching a model, attacks no rule caught, wrong
  actions, added latency; funnel view in the web UI. Rollout watch → learn →
  act.
- The analyst drafts rules into the review queue (#56); the chat agent already
  can (ADR 0005, shipped in v0.2).

### v0.9 Kernel and prevention

Goal: kernel telemetry first, then enforce in the kernel what monitor mode
proved, and keep a root attacker from silencing warden quietly. Every deny
comes from a pack the operator promoted. [Prevention plan](prevention-plan.md),
[ADR 0009](adr/0009-in-kernel-prevention.md) (proposed).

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
- **Y5** Shirudo shield hits and tamper counts as events: new hits on a
  shield's detector and new tamper counts become events that rules
  correlate with web and SSH activity (a source active just before a
  CVE detector's hits rose). Evidence only, never a ban by themselves; the
  rules start in monitor. Needs Y2 and E6.

### v1.0 Fleet

- The rest of `warden-hub` beyond v0.5's thin hub (#183, the rest of #61): G9's second store
  backend, consensus, signed feeds below.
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
- **Y6** Shirudo attestation on the hub: the hub sends a nonce, the
  agent's job runs `shirudo attest`, and the hub checks the quote with
  `attest verify` against a pinned key and the expected config root
  (without them verify proves nothing). K8 flags hosts whose shields drift
  or go silent.
