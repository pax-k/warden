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
> access log and app logins in v0.7. Z8 and Z9 added to v0.6 on 2026-12-04:
> vps-apps orders get warden through an opt-in `--with warden` step, since
> no endpoint appends Z1's tail.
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

## Released

Released milestones moved to [roadmap-released.md](roadmap-released.md),
so this file only holds what is still ahead. Each release moves its section
there ([blueprint](milestone-blueprint.md) Step 5).

| Milestone | Section |
|---|---|
| v0.1 (MVP) | [roadmap-released.md](roadmap-released.md#v01-mvp--released-as-v010) |
| v0.2 More signal | [roadmap-released.md](roadmap-released.md#v02-more-signal--released-as-v020) |
| v0.3 Threat intel | [roadmap-released.md](roadmap-released.md#v03-threat-intel--released-as-v030) |
| v0.4 Production on RareCloud | [roadmap-released.md](roadmap-released.md#v04-production-on-rarecloud--released-as-v040) |
| v0.5 MVP | [roadmap-released.md](roadmap-released.md#v05-mvp--released-as-v050) |

v0.5.1 (2026-12-04) is a point release between milestones: v0.5.0 plus the
first v0.6 work, the dpkg-lock fix (#301) and Z1 (#302), so RareCloud can
use the vps-apps recipe tail. It moves no section.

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
  - **Z8** (#327) A customer who ticks warden when ordering a vps-apps
    app gets it from vps-apps itself: an opt-in `--with warden` step
    installs a pinned warden `.deb` in dry-run before the app is ready. One
    PR in vps-apps
    ([plan](rarecloud-plan.md#z8-opt-in---with-warden-in-vps-apps-their-repo-v06)).
  - **Z9** (#328) warden's side of it: `scripts/vpsapps-pin.sh` prints
    the pin for a release, the release checklist opens the bump PR on
    request, and the docs cover vps-apps orders, including no enforce
    before RareCloud's never-touch ranges are set
    ([plan](rarecloud-plan.md#z9-wardens-side-of---with-warden-v06)).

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
