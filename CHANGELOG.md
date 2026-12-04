# Changelog

## Unreleased

## v0.5.1 — 2026-12-04

A point release between milestones, for RareCloud's vps-apps servers. It
carries the first work of the v0.6 cycle: a recipe tail that installs
warden only after the vps-apps app install is done, `warden doctor` lines
for what vps-apps sets up beside warden, the installer's wait for the dpkg
lock, and the dashboard catching up with v0.4 and v0.5 (a new Intel page).
Nothing is on by default that was off, and a host upgraded from v0.5.0 makes
the same detection and policy decisions as before. v0.6.0 stays the next
milestone release.

### Upgrading from v0.5.0
- No store migration: the schema stays at 15.
- No new config key and no changed default. Your config is not changed.
- Two units change. `warden.service` starts after `docker.service` and
  `containerd.service` (ordering only), and `warden-runtime.service` sets
  `IPAddressDeny=any`. The packages replace both; after a manual install,
  copy both units and run `systemctl daemon-reload`.
- `auditor.sysctl` finding titles changed, so each open sysctl finding
  shows once as resolved and as new in the next audit: exporters receive
  them again, and the agent's posture job runs once if the agent is on.
- A restart no longer resets the day's LLM token counts, so
  `llm.daily_tokens` and `agent.daily_token_budget` can run out sooner on
  a day with a restart, the upgrade day included.
- `warden doctor` runs four new checks: fail2ban, other nftables tables,
  sshd drop-ins and the Docker mask. They print Info or Warn lines (one
  Warn per sshd key another file sets first) and never a Fail, so its exit
  status does not change.
- Like v0.5.0, the release is built locally and not signed (#168). On a
  host with `cosign` installed, `install.sh` refuses an unsigned release:
  install the `.deb` or `.rpm` directly there.

### Fixed
- `install.sh` waits up to 10 minutes for the dpkg lock and tries a failed
  install once more, so it no longer fails on a first boot while
  unattended-upgrades runs. dnf 4 and yum already waited; dnf 5 gets the
  retry. When both tries fail, `warden-bootstrap.sh` also writes the failure
  to the journal (`journalctl -t warden-bootstrap`).
- `warden-runtime.service` sets `IPAddressDeny=any` next to
  `PrivateNetwork=yes`, like the other job units (ADR 0006 point 2).
- The dashboard's Inbox no longer shows an empty error box reading "null".
- A daemon restart no longer resets the agent's, the analyst's and the
  scorer's token counts for the day, so `agent.daily_token_budget` and
  `llm.daily_tokens` hold across restarts. Before, only chat tokens were
  kept.
- The Agent page opens a run: what it was about, the tools it called, its
  tokens and the inbox item it left.
- `auditor.sysctl` findings name the value wanted, so they no longer read
  backwards: `kernel.randomize_va_space = 0, want 2 (full ASLR)` instead of
  `kernel.randomize_va_space = 0 (full ASLR)`, where 0 means ASLR is off.
  The title is part of a finding's identity, so after the upgrade each open
  sysctl finding shows once as resolved and as new in the next audit.
- System, and the new Decisions page, say what the analyst does: judges
  incidents, only summarises audits, or is replaced by the agent's
  Investigate job, instead of a bare "off".
- Posture says "no auditors configured" when none are, instead of "found
  nothing".

### Added
- **A recipe tail for RareCloud vps-apps servers.**
  `deploy/rarecloud/warden-vpsapps-tail.sh` goes after the last line of the
  vps-apps recipe. It writes the bootstrap to `/usr/local/lib/warden-kit`
  (0700) and runs it, and nothing in it can fail the recipe. The bootstrap
  waits until vps-apps reports `ready` or a failure its timer won't retry:
  `warden-kit.timer` runs it every minute and `warden-kit.path` runs it as
  soon as the status file changes. Then it installs warden in dry-run and
  removes the kit, settings included. After 3 hours it installs anyway;
  after 30 failed runs it gives up and keeps the kit so you can run it
  again, counting from 0. `scripts/render-vpsapps-tail.sh KEY=VALUE ...`
  fills the settings. A plain recipe or cloud-init run still installs at
  once.
- `warden doctor` names what bans or changes sshd beside warden: fail2ban
  and its sshd jail's ban time next to warden's first ban; other nftables
  tables with an input or prerouting chain (`inet vps_apps`); a warning
  when an sshd file read before `10-warden.conf` sets a key that
  `warden harden apply` would fix; and a warning when a Docker path is not
  masked in the running daemon, which a restart fixes.
- **Where the intel comes from, in the dashboard.** A new Intel page lists
  every configured IP list with its provider, source, licence, weight, how
  many prefixes it holds, when the copy in use was downloaded and whether it
  is missing, too old or late, and checks any address against the lists now
  (`GET /v1/intel/lists`, `GET /v1/intel/check/{addr}`, both read only). The
  IP page shows the same check as "Intel now", with the date of each list's
  copy, so an old incident's list names can be compared with today's lists.
  An incident's Evidence shows the exploitation facts of the CVEs it
  probed: CISA KEV (and ransomware use) and the FIRST EPSS score. `make dev`
  loads three offline sample lists so the page has data.
- **The dashboard catches up with v0.4 and v0.5.** An incident lists the
  signals that joined it through a shared file, folder or pid, with the
  reason, and its containers. Events filter on every kind, including
  `service.fault`, `proc.exec`, `file.created`, `file.yara` and
  `host.harden`. Posture shows the hardening plan for the sshd and sysctl
  findings (`GET /v1/harden/plan`, read only, planned against the tree
  `auditor.sshd` reads; applying stays `sudo warden harden apply`) with
  the applies recorded on the host, the YARA scan's last run, unrun packs
  and queue (`GET /v1/scan/status`), and the running services from
  `auditor.runtime`. A new **Decisions** page lists the whole decision log
  and every label, per model with failures, tokens, latency and how often
  you marked it right or wrong, and says whether the cascade is off, in
  shadow or on. System lists the config
  files merged, the exporters, the scorer, and what each enabled module
  sends off the host. `GET /v1/config` gains `layers`, `profiles`,
  `outbound`, `exporters`, `scorer` and a `sends` label per module.
- **SECURITY.md and CONTRIBUTING.md.** Report vulnerabilities privately
  through GitHub private vulnerability reporting
  (<https://github.com/pax-k/warden/security/advisories/new>), not in a
  public issue. Contributions are under the Developer Certificate of
  Origin: sign off every commit with `git commit -s`. There is no CLA.
- **NOTICE and THIRD_PARTY_NOTICES ship with warden.** They list the code
  and assets built into the binary and their licences. The release
  tarballs carry them, and the `.deb` and `.rpm` packages install them in
  `/usr/share/doc/warden/`, which now also holds LICENSE.
- `warden modules` names the nuclei-templates data behind
  `packs/nuclei-cves.yaml` (v10.5.1, MIT) on `detector.pathprobe`.

### Changed
- `warden.service` starts after `docker.service` and `containerd.service`
  when they exist (ordering only), so its mask on Docker's files is in
  place from boot.
- The `warden-webshells` YARA pack (`packs/yara-webshells.yaml`) is
  relicensed from MIT to Apache-2.0, like the rest of the repository. Its
  findings name Apache-2.0 as the rule's licence. The pack version stays 1,
  so a pack you promoted stays promoted.

### Dependencies
- Go: anthropic-sdk-go v2.15.0, expr v1.18.1, netlink v1.11.2 (warden's
  netlink code now uses `binary.NativeEndian` instead of `nlenc`), modernc
  sqlite v1.63.0, x/net v0.55.0.
- Dashboard: patch and minor updates of react-query, react-virtual,
  lucide-react, tailwind-merge, biome, vitest and the React and Node types.

## v0.5.0 — 2026-11-19

"MVP": one thin slice of every pillar, working together on one host and
across a few. warden learns each host's normal rate (`detector.baseline`),
reads service crashes (`parser.fault`), audits running services against
their packages (`auditor.runtime`), scans files with YARA (`warden scan`,
yargo or the pinned YARA-X `yr`, with curated packs) and ties a flagged
file to the request that uploaded it (`detector.filetraffic`), sees what a
service user executes (`parser.auditd`) and reads container logs. A
webshell upload, the shell it starts and the crashes that follow land in
one incident. Jev scores incidents as a second decision model (in shadow,
or as a cascade in front of the LLM), and `warden eval` measures both
against labelled incidents. The proactive agent investigates incidents,
writes the briefing, follows up a compromise, hunts back through stored
incidents for newly exploited CVEs and reviews rules you reject, all as
items in an Inbox and all `ask`. `warden harden plan` and `sudo warden
harden apply` fix sshd and sysctl findings with a self-rollback window,
and `warden hub serve` gives one view of several hosts and shares
operator-approved bans between them as `ask`. Every new feature is off, in
monitor, in shadow or in dry-run, and a host upgraded from v0.4.0 makes
the same decisions as before. Shown end to end by `make demo-mvp` (14
steps on two local VMs, live Anthropic and Jev), not yet on RareCloud
hosts.

### Upgrading from v0.4.0
- No new store migrations: v0.4.0 already shipped 0012 to 0015 with the
  early v0.5 work, so the schema stays at 15.
- Units: `warden-runtime.service` + `.timer` (`auditor.runtime`),
  `warden-scan.service` + `.timer` and `warden-hub.service` came with
  v0.4.0. New in v0.5.0: `warden-scan-queue.service` + `.timer` (scans
  files `source.fswatch` queued; idle unless that source is configured).
  The packages install these units and enable none of them. A manual install
  copies them as docs/install.md says.
- `warden.service` gains `InaccessiblePaths=` for Docker's and
  containerd's paths. Run `systemctl daemon-reload` after a manual install.
- No new binary: the hub is `warden hub serve` of the same binary, run by
  `warden-hub.service` as its own `warden-hub` user (created by the
  package; `useradd` it for a manual install).
- New opt-in config, all off unless set: `scan.yr` (`path`, `sha256`; also
  needs a `MemoryDenyWriteExecute=no` drop-in on `warden-scan.service`),
  `scan.clean_roots`, `source.fswatch`, `detector.filetraffic` (monitor
  when enabled), `source.journald` `containers:`, and `dashboards:` in
  `hub.yaml`. The new vendored YARA packs (`sigbase-webshells`, `rl-linux`,
  `bartblaze-webshells`) load in monitor and need `engine: yr`.
- Your config is not changed. The agent written as `proactive` by v0.4.0's
  `warden init` stays idle until `ANTHROPIC_API_KEY` is set.
- Evidence sent to the analyst is version 5 (`linked`).

### Fixed
- **Release assets.** The release ships `cloud-init.yaml` and
  `warden-bootstrap.sh` from the RareCloud kit, as meant. v0.4.0 also
  attached the kit's Terraform example (`main.tf`, `variables.tf`,
  `outputs.tf`) by a too-wide glob; use it from
  `deploy/rarecloud/terraform/` in the repository, as
  docs/rarecloud-pilot.md says.
- **Incident links stay with one attacker.** A webshell's folder and file
  follow the newest upload to that path, so a second attacker's shell and
  crashes no longer join the first attacker's open incident. A crashed
  PHP-FPM worker links only to a shell it was running (its start time, from
  the new `uptime` field of `service.fault`, is before the shell); a crash
  with no start time links nothing: kernel, systemd-coredump, nginx and
  systemd crash lines carry none, so they no longer link by pid. A folder
  where two requesters uploaded different files links neither. Each link
  has a `reason`.
  `make demo-mvp` resets both hosts' warden state first and fails if a key
  value shows up in its output or the VMs' logs.

### Added
- **The yr engine and curated YARA packs (I7c).** A pack's `yara:` section
  can say `engine: yr` to run with the YARA-X `yr` binary (BSD-3-Clause, not
  shipped) for rules yargo can't run, including the `math`, `hash` and
  `elf` modules. `scan.yr` (`path`, `sha256`; off by default) pins it: the
  job runs it only when the sha256 matches, from a copy of the bytes it
  checked, and needs a `MemoryDenyWriteExecute=no` drop-in on
  `warden-scan.service`. Three vendored packs ship in monitor:
  `sigbase-webshells` (68 webshell and miner rules from signature-base, DRL
  1.1), `rl-linux` (22 ReversingLabs Linux rules, MIT) and
  `bartblaze-webshells` (MIT); every finding names the rule's author and
  licence. Packs that can't run are listed, never skipped silently:
  `scan: warn` when `scan.yr` is set, metric
  `warden_scan_packs_not_run_total`. `warden rules check --yr PATH` compiles
  yr rules; `make yara-packs` (`warden packs gen yara`) regenerates the
  vendored packs from pinned, checksum-checked archives.
- **One incident for a webshell chain.** A shell that a service user starts
  in the folder of a file `detector.filetraffic` tied to a requester (not
  a webroot), or runs that file, joins the requester's incident, and so does a crash loop
  that counted the crash of the process that ran the shell. The incident
  lists each link (`links`: the rule, the shared file, folder or pid) and
  the evidence names them (`linked`, evidence v5). Links use only paths
  and pids warden derived itself. Metric `warden_incident_links_total`.
- **The fleet dashboard (W3).** `warden hub serve` serves the dashboard in
  a hub mode, behind `WARDEN_HUB_TOKEN`: each host's last push, open
  incidents, bans in force and the shared bans waiting there, with a link
  to its own dashboard (`dashboards:` in `hub.yaml`). Read only. Also
  `GET /hub/v1/fleet`.
- YARA rule drafts (I8c): the chat agent and the Rules page can draft one
  YARA rule. The nightly `warden-scan.service` runs pending drafts over
  `scan.roots` as a clean scan; the draft shows how many files it would
  match (never findings). Approving one writes a pack of its own in
  monitor to `data_dir/packs.d`, which the daemon and `warden scan` load
  with `rules.dirs`. The chat agent cannot approve or promote. A YARA rule
  named like its pack gets the pack's id as its rule id.
- **YARA pack backtest (I7b).** `scan.clean_roots` names known-clean copies
  (a pristine CMS release) that the nightly scan also matches. The first
  scan after a YARA pack loads records its hits there, and on files unchanged
  since the scan before (a false positive, or an old infection the earlier
  rules missed). The pack card and
  `GET /v1/packs/{id}/backtest` show them before you promote the pack.
  Those hits are never findings.
- Rule drafts work for any pack section that allows them, written as
  `<section>: [entry]`; a bare rule is still a threshold draft. Threshold
  rules take `lang:` for their `when:` condition (`expr`, the default); an
  unknown `lang:` fails the rule at load.
- **Exec auditing (E5).** `parser.auditd` turns auditd's execve records
  into `proc.exec` events (`exe`, `argv` as bounded quoted text, `cwd`,
  `uid`, `ppid`, `parent_comm`). `rules/exec.yaml` alerts, critical and
  without a ban, when a service user starts a shell, a downloader, an
  interpreter with inline code, or a program in `/tmp` or `/dev/shm`.
  warden ships the audit rule (`warden-exec.rules`) but does not install
  it; `warden doctor` says what is missing.
- **Container logs (R7).** `source.journald` with `containers:` reads
  what containers log through Docker's `journald` driver and picks a parser
  per container by name or image glob. Only lines journald says the Docker
  daemon wrote as root count. Events carry `container` and `image`,
  incidents list their containers, and the dashboard and API filter on
  them. `warden.service` now makes `/var/lib/docker`, the Docker socket
  and containerd inaccessible to the daemon.
- `source.fswatch` and `parser.fswatch` (I8b): inotify on upload and tmp
  dirs gives `file.created` events (names only). The daemon queues those
  under `scan.roots`, and `warden-scan-queue.timer` scans just those files
  every minute (`warden scan --submit --queue`, the same user and limits
  as the nightly scan), merging their findings into the last full run's.
  The daemon never opens the files. The two runs share the cache under a
  lock. Off unless the source is configured.
- **`sudo warden harden apply`, `confirm`, `rollback`, `status`.** apply
  backs up warden's two files and the live sysctl values, checks sshd with
  `sshd -t` before reloading, reads the result back with `sshd -T`, and puts
  the backup back on any failure. An sshd change opens a 120-second confirm
  window: without `warden harden confirm` from a new session, it rolls
  itself back. Risky fixes need `--only`, and `PasswordAuthentication no`
  is refused when you have no SSH key. A running daemon records each result
  as a `host.harden` event (`warden_harden_total{result}`), and the audits
  report warden's files edited by hand or overridden.
- `detector.filetraffic` (I8a) ties YARA hits from `warden scan` to web
  traffic. A request for a flagged file, and a POST to an upload endpoint
  followed by a flagged file in an upload dir within 10 minutes (by the
  file's mtime, however late the scan), become critical incidents keyed
  on the requester, proposing a ban. It starts in monitor (dry runs).
  `file.yara` events now carry the file's `mtime`.

## v0.4.0 — 2026-11-19

"Production on RareCloud": warden is ready to protect Debian 12 and Ubuntu
22.04 / 24.04 Cloud VMs and VPSes (amd64 and arm64). The RareCloud first-boot
script or `cloud-init.yaml` takes a fresh VM to `warden doctor` green in under
2 minutes with no manual edits, and a snapshot made with
`warden reset --for-image` gives each clone a new host id. `warden init`
recognises the host's services and proposes a layered config in dry-run;
`warden doctor` names the platform and says whether bans work there. Open
incidents survive a restart, an upgrade from v0.3.0 keeps config, store and
bans, every table can have a retention window and the store gives disk back,
and every dropped record is counted in a metric. `auditor.updates` names
exploited CVEs fixed by pending updates on Ubuntu as on Debian, `parser.json`
and `parser.regex` read other log formats from config, and a decision log
records each assessment with the operator's labels. Tested on the local VM lab
(Debian 12, Ubuntu 22.04 and 24.04, with a 2-hour soak), not yet on RareCloud
hosts; a 12-hour lab soak runs after the tag.

This release is tagged on `main`, so it also carries early v0.5 work: the
proactive agent and its inbox, warden-hub and shared bans, `warden harden
plan`, the Jev scorer and the cascade, `detector.baseline`, service faults,
`auditor.runtime` and YARA file scanning (`warden scan`). Each is off, idle
without an API key, in monitor or in shadow by default, and changes nothing
on its own: `warden init` writes the agent proactive, and it sends nothing
until `ANTHROPIC_API_KEY` is set; the scorer, the hub, `auditor.runtime` and
`scan.roots` are off; the cascade stays in shadow; `harden plan` only prints.
They are verified in full with v0.5.

Fixes from a security and performance audit. Two of them close ways to get
any address banned without compromising anything.

### Added
- Agent jobs for health triage, intel retro-hunt and posture × traffic
  (A4). A health item that turns bad gets an FYI with the likely cause
  and the fix. A CVE your stored incidents name that is newly in CISA KEV
  triggers a search of the requests behind them; if a probe was answered
  2xx, the item is urgent. New audit findings (listening ports, YARA
  hits) are ranked by the probing of the last day. Code computes the
  facts and stores the item even when the model fails. The jobs run only
  with `agent.level: proactive`.
- **warden-hub (W1).** `warden hub serve` collects a customer's hosts'
  incidents and actions from their `exporter.http` (one key per host; the
  key decides the host; deduplicated, capped and rate limited) and serves
  `GET /hub/v1/hosts`, `/incidents` and `/bans` with an operator token.
  `warden hub key add|list|revoke`. Its own user and `warden-hub.service`,
  not enabled by the package. Exported actions carry `approved_by` and
  `approved_at`.
- **`warden harden plan`.** sshd and sysctl findings carry a typed fix, and
  the command shows the lines warden would write to its own two files,
  `/etc/ssh/sshd_config.d/10-warden.conf` and `/etc/sysctl.d/99-warden.conf`.
  It marks each fix `apply`, `risky` (left out unless named),
  `overridden` (another file wins) or `skipped`, and changes nothing.
  `PermitRootLogin` is fixed to `prohibit-password`. Applying comes later.
- **Shared bans through warden-hub (W2).** With `hub: {url: ...}` and a
  `bans:read` key, a host pulls the bans operators approved on the
  customer's other hosts and offers each as an `ask` proposal
  (`by: hub:<host>`), through its own policy and never_touch. An unban at
  the origin withdraws one still pending. Off by default. New health item
  `hub` and `warden_hub_*` metrics on the host.
- **False-positive review.** After you reject a rule's proposal or unban an
  address a rule banned, the agent drafts a narrower rule with its
  simulation under Suggestions in the Inbox. It never suggests an allowlist
  or a never_touch entry; an answer that does is refused.
- **Compromise follow-up.** A login right after repeated failures (a T1078
  rule) makes the agent watch the account, run the sshd audit and leave an
  urgent item with the steps to take, even if the model fails. Agent jobs
  can schedule follow-ups (3 per case), run read-only auditors (once an hour
  each), add notes and raise a case to urgent (`agent.urgent_per_day`,
  default 5). The agent's watches expire after 7 days (`ttl_days` up to 30)
  and are capped by `agent.max_watches` (default 10).
- YARA file scanning (I7a): `warden scan` matches files under
  `scan.roots` against the `yara:` sections of your rule packs, with
  yargo (pure Go, compiled in). It runs nightly as `warden-scan.service`:
  its own `warden-scan` user, no network, capped CPU, IO and memory, no
  symlinks followed, size, per-file and per-run limits, and an mtime +
  hash cache so a run reads only new and changed files. Hits go to the
  daemon over the ctl socket, where that user may do nothing else, and
  become audit findings with the rule's author and licence, plus a
  `file.yara` event per new hit. Nothing is quarantined or deleted. The
  shipped `warden-webshells` pack (webshell and miner markers, MIT) starts
  in monitor, so its findings are `info` until you promote it. Off while
  `scan.roots` is empty. `warden rules check FILE` refuses a YARA rule
  yargo can't run. Packages create the `warden-scan` user.
- Rule pack sections are a registry: `threshold`, `pathprobe` and
  `ua_classes` register from their own engines, and fixtures, backtests and
  coverage work for any section. A key no engine knows fails the pack as an
  unknown section. Operator packs may now carry `ua_classes:`, which come
  before the built-in User-Agent classes.
- **The cascade (J3).** With `scorer.shadow: false` and `scorer.thresholds`
  (from `warden eval`), the analyst or the agent's Investigate job is
  skipped when the scores are confident at or above `act` and agree with a
  rule of confidence 2+; every other case, a scorer failure included, runs
  the LLM as before. A most-urgent incident below the alert threshold is
  reported at once. Off by default (`shadow: true`).
- Agent and chat tools computed in code: `timeline`, `related_keys`,
  `evidence`, `rule_stats`, `retro_hunt` (a CVE, a path fragment or a feed),
  `simulate_rule` (replays a candidate rule without saving it), and `scores`
  once the scorer is wired. The Investigate job uses the first three. A test
  checks that no tool can unban, allowlist, edit config, load rules, run
  commands or fetch URLs.
- **`warden eval` (P2a).** Replays a labelled corpus
  (`testdata/eval/corpus.yaml`, 15 incidents) and reports accuracy, the
  false-positive rate, recall, calibration (Brier, ECE), latency and cost
  for Jev (`--jev`) and the analyst (`--analyst`), both opt-in, and whether
  the Go forecaster catches a distributed spray without paging on a busy
  hour. `--from` measures a host's own decision log and operator labels.
  Writes the thresholds file the cascade will read.
- Analyst decision-log rows record tokens and latency; a scorer cache hit
  is logged as the incident's judgement with no tokens.
- **The agent's inbox and briefing.** While the agent runs, the dashboard
  opens on the Inbox: pending approvals with the agent's case summary,
  investigations and briefings, with a one-tap dismiss whose reason labels
  the assessment ("wrong" → reject, "already handled" → confirm). Agent
  activity lists every run. The briefing replaces the digest, with warden's
  own counts appended, and falls back to the digest when it fails. `warden
  init` writes the agent proactive where it writes the Anthropic analyst on.
  The Live page moves to `/live`.
- **Service faults.** `parser.fault` turns crashes into `service.fault`
  events: kernel segfaults and OOM kills, systemd core dumps and unit
  crashes, nginx and PHP-FPM workers killed by a signal, PHP memory limits,
  JVM fatal errors. `source.journald` takes `matches:` and `kernel: true`,
  and tags only the journal's trusted fault records. `warden init` adds a
  `journal-faults` source. `service-crash-loop` (5 in 10 minutes per
  program) alerts and never bans. The `faults` health item lists the last
  day's crashes per program.
- **Proactive agent, first job** (ADR 0010). With `agent.level: proactive`,
  the Investigate job takes new incidents over from the analyst, on the
  chat tool loop with read-only tools, and leaves a case item in an inbox.
  Every run is stored with its trigger, tools and tokens. Its proposals are
  forced to `ask` like the analyst's. `warden ctl agent
  status|inbox|show|dismiss|run|runs|pause|resume`. Off by default;
  `agent.daily_token_budget` caps it.
- **Jev scorer, shadow mode (J1).** `scorer.jev` asks TypeSafe's Jev five
  typed questions about an incident (intent, credential misuse, exploit
  progress, collateral, urgency) and records every answer with its full
  probabilities, the model id Jev returned and the hash of the state sent, in
  the decision log and on the incident page. Off by default. It sends the
  incident's behaviour without the address, user names, paths, User-Agent
  strings, log lines or timestamps. In this release nothing acts on the
  answers. See install.md, "The Jev scorer".
- The decision log records scorer rows: state hash, questions version,
  latency, tokens and the error of a failed call (new store migration).
- `auditor.runtime`: an inventory of nginx, PHP-FPM, JVMs and other
  long-running programs, and a finding (`runtime-stale:<unit>`) for each
  service still running code that an update replaced, with the CVEs the
  update fixed, KEV first. Bundled runtimes (a JRE inside Jira) are listed
  as such. `warden ctl runtimes` shows the inventory, and
  `warden audit runtime` runs just this auditor. Off by default. When
  enabled, it runs in `warden-runtime.service` (a `User=warden` timer unit
  without network). The daemon keeps its `ProtectProc=invisible`, so it
  can't see other users' processes; the unit sends the inventory over the
  ctl socket.
- **RareCloud pilot kit.** `warden reset --for-image` clears a host's
  state, host id and config before it is snapshotted; on a clone's first
  boot `warden-firstboot.service` (enabled by the reset) runs `warden init --write` with the kit's
  saved settings (`/etc/warden/init.env`). The daemon makes a host id in
  `/var/lib/warden/host-id`, and doctor prints it. The bootstrap script and
  `cloud-init.yaml` take `WARDEN_ANTHROPIC_API_KEY`, `WARDEN_ANALYST` and a
  `WARDEN_BASE_URL` mirror. `deploy/rarecloud/terraform/` creates a Cloud VM
  with the kit. See [docs/rarecloud-pilot.md](docs/rarecloud-pilot.md).
- `WARDEN_ANTHROPIC_API_KEY` for `warden init` and `install.sh` stores the
  analyst's key in `/etc/warden/warden.env` (mode 0600).
- `scripts/lab-soak.sh` replays the traffic corpus and SSH brute forces on
  the lab VM, with the SSH rules on enforce and a short retention window,
  and samples memory, CPU, store size, the oldest event, drops, bans, bans
  inside never_touch and never_touch refusals into a CSV. It fails on a ban
  inside never_touch, on no bans, and on events kept past the window.
  `make vm-lab-kit` proves the first-boot kit on a fresh VM.
- **`chat.openaicompat`**: the dashboard chat on any OpenAI-compatible
  server with tool calls (Ollama, llama.cpp, vLLM), so it can run on a local
  model.
- `analyst.openaicompat` takes `max_tokens` and `temperature`, and stops
  without a result when the answer is cut off or refused. Both analysts take
  `max_turns` (default 8, at most 32).
- **One token ledger.** Analyst and chat tokens are counted together per UTC
  day (`warden_llm_tokens_total{consumer}`). `llm.daily_tokens` caps them
  together; 0, the default, adds no cap. Assessments record their tokens.
- Chat tools come from a registry: a tool whose backing service is missing
  is not offered and not run.
- `detector.baseline` (in monitor by default): per-minute host baselines that
  catch distributed password spraying, where many addresses each stay under
  the per-address rules. It also signals 4xx bursts when their share of
  requests rises too, sources and accounts busier than their own recent
  minutes, and logins from a source an account has not used. A pure-Go
  forecaster (EWMA and a robust range) sits behind a `Forecaster` interface.
  The state survives restarts. It never proposes a ban. See docs/rules.md
  "Baselines".
- A configured detector whose rules are in monitor mode is treated like a
  monitor-mode pack: its signals are recorded but page nobody, and its
  proposals dry-run.
- **Retention for history.** `store.retention` sets a window per table:
  incidents, actions, findings, chat, drafts and decisions. Every window is
  off by default (keep everything), and `warden init` writes suggested
  windows as comments. Rows an active ban, a pending approval or an operator
  label depends on are always kept, and labels are never pruned. After each
  prune the WAL is checkpointed and, on new stores, freed pages go back to
  the disk. `store.warn_bytes` makes the store health item warn past a size.
- `warden store vacuum` gives the space back on stores created before v0.4
  and switches them to incremental auto-vacuum.
- `warden doctor` lists intel and geoip files no configured source uses, and
  temp files left by interrupted downloads.
- `notifier.sighting` stix-file rotates with `max_bytes` and `keep` (off by
  default).
- `enricher.cdncheck` stores its refreshed copy gzip (`cdncheck.json.gz`).
- **`warden init` profiles.** init recognises sshd, nginx, Apache, Caddy
  and Traefik from their logs, systemd units, packages and listening ports,
  and names a profile for each in the config (`profiles: [ssh, nginx]`), with
  the reason as a comment. A service that runs without a readable log gets a
  note saying what to change.
- **Layered config.** The daemon and the enforcer merge the `base` profile,
  the profiles `warden.yaml` names, `/etc/warden/conf.d/*.yaml`, then
  `warden.yaml`: maps merge, later values win, lists append, `!replace`
  replaces. `warden config explain` prints the result with the file each
  value came from. A config without `profiles:` or `conf.d` loads as before.
- **What leaves the host.** Every module declares what it sends off the host
  (`nothing`, `own`, `attacker` or `host`). `warden doctor` lists the enabled
  senders, `warden modules --sends` prints the table, and install.md has it.
- A `store` health item shows the database size and the free space in
  `data_dir`: warn under 1 GiB, fail under 100 MiB. Metrics
  `warden_store_bytes` and `warden_data_dir_free_bytes`.
- Live-stream updates lost to a slow dashboard client and deferred pack
  backtests are counted (`warden_live_updates_lost_total`,
  `warden_backtests_deferred_total`).
- `parser.json` and `parser.regex`: logs in other formats (Caddy, Traefik,
  Docker, application logs) become events from config, with no code. Both
  drop and count a line whose address does not parse
  (`warden_parser_dropped_total`). Example packs with tests:
  `packs/examples/example-caddy-json.yaml`, `example-app-regex.yaml`.
- Pack tests can carry the parser config they need (`parser:` on a test).
- Event kinds and well-known field names are declared once, and the
  dashboard's generated types list them.
- `detector.pathprobe` takes `kind`, `fields`, `key` and `labels` from config.
  Defaults are unchanged.
- `source.journald` `fields:` copies journal fields (`UNIT`, `COREDUMP_*`)
  into record meta for parsers.
- **Decision log.** Every analyst assessment is recorded with the model it
  asked for and the one that answered, the hash of the evidence it saw, its
  verdict and confidence, and the actions it proposed. See it with
  `warden ctl decision-log [--incident ID]` or `GET /v1/decision-log`. Nothing
  is written while the analyst is off.
- **Operator labels.** Mark an incident malicious or benign, and an
  assessment or action right or wrong, from the incident page or with
  `warden ctl mark ID benign|malicious|confirm|reject [--note]`. Labels show
  in the decision log and in `warden ctl labels`, with who gave them
  (`ctl:<user>` from the socket, `web` from the dashboard). They change
  nothing on their own; P2a uses them to measure rules and models.
- Approve, reject and unban record who did it in the action's decision
  ("rejected by ctl:alice") instead of "by operator".
- `install.sh`, `warden-bootstrap.sh` and `cloud-init.yaml` take
  `WARDEN_REPO=owner/name` to install from a fork. With cosign installed,
  install.sh then expects that repository's release workflow as the signer.
- The VM lab runs on Debian 12, Ubuntu 22.04 and Ubuntu 24.04
  (`WARDEN_VM_DISTRO`, `make vm-lab-matrix`), and `make vm-lab-upgrade`
  upgrades a v0.3.0 package with an active ban to the current build and
  checks that config, store and ban are kept and migrations run once.
- Release facts (repository, architectures, lab distros) live in
  `release-facts.env`. A test fails when goreleaser, install.sh or the
  first-boot kit disagree with it, or when a workflow uses an action that is
  not pinned by commit SHA. The workflows' actions are now pinned.
- `auditor.updates` names the CVEs that pending updates fix on Ubuntu too,
  known exploited (KEV) ones first, as on Debian. `warden intel update` keeps
  Canonical's Ubuntu Security Notices OVAL for the host's release (source
  `ubuntu-security`, about 2 MB a day, CC BY-SA 4.0). `ubuntu_release` on
  `enricher.cve` overrides the release or turns it off with `none`.
- `enricher.cve` sources (`cisa-kev`, `first-epss`, `debian-security`,
  `ubuntu-security`) each have a shrink guard, `min_ratio` (default 0.8, as
  before), and `warden intel update --allow-shrink` now reaches them too.
- Open incidents survive a daemon restart. At start, incidents updated within
  `correlation.window` go back into the correlator, so an attack that goes on
  after a restart or upgrade continues the same incident (same id, signals and
  severity). Older ones are closed. If the store can't be read, the daemon
  starts anyway, counts `warden_incident_restore_errors_total` and shows
  `incidents: warn`.

### Upgrading from v0.3.0
- `warden init` no longer writes without `--write` (or the old `--force`).
  Scripts that ran plain `warden init` now get the proposal on stdout.
- `warden init` writes the Anthropic analyst **on** (ADR 0011). It sends
  nothing until `ANTHROPIC_API_KEY` is set in `/etc/warden/warden.env`, and
  health shows `analyst: off (no API key ...)` as information.
  `--analyst=off` or `WARDEN_ANALYST=off` writes it off. Existing configs
  are not touched.
- A new config from `warden init` names profiles from
  `/usr/share/warden/catalogue/profiles/`, so a manual install must copy
  that directory too (docs/install.md).
- The store migrates itself on first start, once (migrations 0007 to 0015:
  draft modes, outbox refs, the decision log, indexes, retention, the agent's
  runs and inbox, scorer rows in the decision log, the runtime inventory, the
  agent's follow-ups). Drafts approved before the upgrade keep enforcing.
- Stores created before v0.4 don't shrink after a prune. Run
  `warden store vacuum` once, with the daemon stopped, to switch them to
  incremental auto-vacuum.
- `pipeline.incident_retention` and `pipeline.action_retention` are now
  aliases of `store.retention.incidents` and `.actions`; move them before
  v0.5. Setting both to different values is a config error.
- The enforcer now accepts only root and the `warden` user's uid when
  `enforcer.allowed_uids` is empty. Before, any member of the socket's
  group could call it directly. Set `allowed_uids` if your daemon runs as
  another user.
- The enforcer socket's directory must be owned by root and not writable by
  group or others (the default `/run/warden` is).
- `actuator.nftables` `table` must start with `warden`: reconcile deletes and
  rebuilds the whole table.
- Feed sets refuse prefixes wider than /8 (IPv4) or /16 (IPv6) and anything
  in private, loopback, link-local, multicast or reserved ranges. Downloaded
  lists drop those entries before they are stored.
- A list fetched over plain `http://` to another host can no longer be
  promoted to a feed set (one promoted earlier runs in monitor) or carry an
  API key. `warden doctor` warns about it.
- Under journald, an sshd line counts only when journald says `sshd` or
  `sshd-session` wrote it as root.
- Approved rule drafts start in monitor; promote them with
  `warden ctl rules promote` or the Rules page.

### Platform detection
- `warden doctor` names the platform (`metal`, `vm`, `lxc`, `openvz`,
  `container`, `k8s-pod`, `gvisor`, `wsl`) with its evidence, probes
  nftables, the network namespace and XDP/tc programs, and ends with an
  `enforce` verdict: bans work here, dry-run only here, or run warden on the
  host instead. A container in its own network namespace fails.
- The daemon checks the platform at startup and shows `platform: warn` in
  `warden ctl health` and on the dashboard when bans would not take effect.
- `warden init --target auto|host|docker|kubernetes-ingress|kubernetes-node|detect-only`
  (`WARDEN_TARGET`), default `auto`. Targets are data in
  `/usr/share/warden/catalogue/targets.yaml`. On OpenVZ, gVisor or in a
  container's own network namespace, init writes a detection-only config
  (no `actuator.nftables`) and says why. The policy is still always dry-run.

### Security
- **sshd user-name framing:** a user name such as
  `x from 203.0.113.7 port 22` made warden blame 203.0.113.7. A line that
  names more than one `<address> port <n>` is now dropped and counted.
- **Forged sshd lines:** `logger -t sshd ...` by any local user counted as
  sshd. journald lines are now checked against `_COMM` and `_UID`.
- An IPv6 zone (`2001:db8::5%x`) slipped past never_touch in both
  processes; zoned targets are refused.
- The enforcer checks the peer before decoding a request (a refused peer
  could make it allocate gigabytes), decodes at most two at once, caps
  reconcile at 1M receipts, keeps accepting after `accept` errors, refuses
  link-local and multicast targets, and flushes feed sets left by a previous
  enforcer at start. The daemon reconciles when it sees the enforcer
  restarted.
- Approving a pending ban re-checks it against the current never_touch.
  `systemctl reload warden` also reloads the enforcer.
- Analyst proposals must target a source of their incident; chat proposals
  that cite an incident too. Model-written reasons are labelled on approval
  cards and in notifications. Incident keys and audit finding titles reach
  the model only inside the untrusted block, and answers are checked in code
  for every provider.
- Drafts may not set their own labels and must ban `src_ip`.
- Web: failed token checks are throttled per client (Bearer included), so
  one client can no longer lock everyone out or guess without limit.
- Webhook errors no longer log the URL (Slack and Discord keep the secret in
  it); Slack and Discord text is escaped so report text cannot add links or
  mentions.
- Downloads never follow https to http, and drop key headers on a redirect
  to another host. The EPSS file is capped after decompression.
- `auditor.suid` reports a known name (sudo, passwd) outside system
  directories, scans user-writable places first, and says when it stops
  early. `auditor.sshd` reads `Keyword=value`.
- systemd units: memory and task limits for the enforcer; more sandboxing
  for every unit; the intel and geoip jobs cannot see `warden.db` or
  `rules.d`.

### Performance
- Detector windows stay fast at their key cap (1.34 ms to 0.4 µs per event
  at 100k keys) and with many distinct values per key (43 µs to 0.1 µs).
  Shed keys are counted, and the `detectors` health item warns.
- Bans are applied without holding the engine lock, so a slow enforcer no
  longer stalls status, approvals and `/metrics`. The rate limit is counted
  in memory.
- Store queries use their indexes; writes have their own connection;
  pruning deletes in batches; repeat incident updates are coalesced, and the
  outbox keeps one copy per incident.
- `/v1/status` no longer scans every incident to count the open ones (25 ms
  to 0.01 ms with 200k incidents), the chat budget check uses an index, and
  evidence counts past incidents without decoding them.
- Feed sync keeps each list's split around never_touch and benign ranges
  until the list changes (64 ms to 0.1 ms per sync for a 100k-prefix list).
- The GeoIP enricher and the dashboard share one copy of the databases in
  memory.
- nftables reconcile sends bans in chunks and reads them back; refreshing a
  ban is one batch.
- New opt-in `pipeline.incident_retention` and `pipeline.action_retention`
  (default: keep everything). In v0.4 they are aliases of
  `store.retention.incidents` and `.actions`.
- New metrics: `warden_source_up`, `warden_source_lines_skipped_total`,
  `warden_parser_ambiguous_total`, `warden_parser_untrusted_total`,
  `warden_detector_keys_shed_total`, `warden_store_write_errors_total`,
  `warden_store_prune_errors_total`, `warden_reports_dropped_total`,
  `warden_enforcer_restarts_total`. New health items: `sources`,
  `detectors`.

## v0.3.0 — 2026-11-18

"Threat intel": warden consumes reputation lists and indicator feeds as
whole-list nftables sets (monitor first, then promoted), never bans a CDN or
WAF edge, knows which CVEs are exploited (KEV, EPSS) for incident evidence and
pending updates, ships a Nuclei-derived CVE probe pack, and talks to the rest
of a security stack: scoped keys for SOAR and EDR, a CrowdSec-compatible
decisions stream for proxy bouncers, OCSF export to SIEMs and sightings back
to MISP / OpenCTI. This is also the first release with `install.sh`, `.deb` /
`.rpm` packages, `warden init` and `warden doctor`.

### Upgrading from v0.2.0
- The store migrates itself on first start (migrations 0004–0006: feed sets,
  integration keys, export outbox).
- Your config is not changed. For the new defaults, compare it with
  `deploy/warden.example.yaml`: `enricher.cdncheck`, `enricher.cve`,
  `/usr/share/warden/packs` in `rules.dirs` (the `nuclei-cves` pack), and
  100.64.0.0/10 and fc00::/7 in `never_touch`.
- Behaviour changes:
  - `intel-corroborated` proposes a ban for an address that two or more
    providers list, once you enable lists from two providers.
  - Rules in monitor mode no longer alert or reach the analyst.
  - Weight-1 path-probe patterns count only on 4xx/5xx answers.
  - A second `enricher.iplist` or `enricher.cdncheck` block is refused at
    config load; merge them into one.
  - `policy.max_ttl` above 30 days is capped at 30 days.
- Feed sets stay in monitor mode until you promote them. The enforcer's
  `enforcer.feeds` caps default to 8 sets, 100,000 prefixes per set and
  200,000 in all.

### Moved to v0.4
- I6b: sightings straight to OpenCTI's API, and mark-benign sightings (with
  P0d) ([#98](https://github.com/pax-k/warden/issues/98)).
- X2b: opt-in raw event export ([#86](https://github.com/pax-k/warden/issues/86)).
- I13c: optional vulnx CVE details ([#78](https://github.com/pax-k/warden/issues/78)).

### Threat intel
- Three more built-in reputation lists for `enricher.iplist`, no key:
  `cins-army` (CINS Army), `et-compromised` (Proofpoint Emerging Threats
  compromised hosts) and `greensnow`, confidence 2. None publishes a licence,
  so all three are `no_redistribute` (never served on the decisions stream).
- `intel.count`: how many independent providers list an address (lists of one
  provider, such as abuse.ch's `feodo` and `threatfox`, count once). Lists
  gain a `provider` field; evidence shows the count. New rule
  `intel-corroborated` (rules/intel.yaml): any traffic from an address that
  two or more providers list proposes a ban (confidence 2). **Behaviour change**
  for operators who already enable lists from two providers.
- Keeping lists current:
  - **Shrink guard:** a list download with under `min_ratio` (default 0.5) of
    the previous copy's entries is refused and the last copy stays;
    `warden intel update --allow-shrink` accepts a real shrink once.
  - **`intel` health:** `warden ctl health` and the dashboard warn when a
    list was never downloaded, its reload failed or it is late (two refresh
    intervals plus an hour), and fail when a configured list is no longer
    used (older than `max_age`, or broken with no good copy).
  - **Upstream check:** a weekly `sources` workflow runs
    `scripts/check-sources.sh` against every built-in source without a key
    (IP lists, cdncheck, KEV, EPSS) and opens an issue when one fails or
    falls below its floor. A test keeps `intel.Builtin`, the install guide,
    the example config and the check in step.
- `tor-exits` (Tor Project exit list, hourly) is a label, not a reputation hit:
  it sets `net.anon=tor` and stays out of `intel.lists` / `intel.count`. Any
  list can be a label with `anon: <label>`. Evidence (`network.anon`), the
  analyst prompt, the dashboard and `warden intel lookup` show it.
- `notifier.sighting` (opt-in): sightings for incidents (min severity high)
  and false-positive sightings when the operator rejects a proposal or
  unbans, to MISP (`sightings/add`) or as STIX 2.1 bundles in a JSON-lines
  file (OpenCTI's STIX import). Only address, counts, times and rule ids
  leave the host. Reject / unban notices go only to notifiers that ask for
  them.
- Indicator feeds: list formats `taxii` (TAXII 2.1 collections, paginated;
  also how OpenCTI serves indicators) and `misp` (attribute restSearch).
  Only pure IP-equality STIX patterns and `to_ids` IP attributes become
  entries; revoked and expired indicators are dropped. `warden intel
  pull-rules LIST` turns a collection's Sigma indicators into a draft pack.
- Keyed reputation lists `threatfox` (abuse.ch ThreatFox API, IP IOCs of the
  last day) and `abuseipdb` (AbuseIPDB blacklist, confidence >= 90), off by
  default; each needs the operator's own key in `warden-intel.service`'s
  environment. Lists accept `post_body` (JSON POST) and the
  `threatfox-json` format.
- `enricher.cve` (on in the example config and `warden init`): the CISA KEV
  catalogue and FIRST EPSS scores, fetched daily by `warden intel update`
  (sources `cisa-kev`, `first-epss`; no key; checked, and kept when a
  download shrinks by more than 20%). Evidence lists KEV / EPSS facts for an
  incident's CVE labels (`incident.exploits`), policy rules can match
  `kev: true`, and the analyst and chat agent get a read-only `cve_info` tool.
- `auditor.updates` names the CVEs each pending update fixes and marks the
  known exploited ones (high severity): dnf via `updateinfo --with-cve`,
  Debian via the Debian Security Tracker feed (new source
  `debian-security`, pure-Go dpkg version comparison).
- `enricher.cdncheck` (on in the example config and `warden init`): CDN, WAF
  and cloud ranges from ProjectDiscovery cdncheck v1.4.0 (MIT), bundled and
  refreshed by `warden intel update`. Sets `cdn.kind` / `cdn.provider`, shown
  in evidence as `network.edge`. Policy denies banning a CDN or WAF edge
  unless a rule names it (`match: {edge: ...}`); health warns when most web
  traffic comes through a CDN and the new `trusted_proxies` setting is unset.
- Feed sets ([ADR 0007](docs/adr/0007-feed-derived-blocking.md)): an IP list
  marked `block_set: true` starts in monitor mode ("would have dropped N"),
  and once an operator promotes it (`warden ctl feeds promote NAME` or the
  Rules page) the enforcer drops its addresses in nftables interval sets,
  replaced atomically on every download. never_touch and warninglisted ranges
  are cut out in the daemon and checked again by overlap in the enforcer,
  which also applies its own caps (`enforcer.feeds`) and removes a set whose
  time is up even when the daemon is down.
- `warden intel update` now updates every dataset the configured enrichers
  declare (an `intel.Source` per dataset, offered by modules through
  `intel.Provider`), so new feeds are new modules, not changes to the command.
  IP lists behave as before.
- IP lists accept `key_env` and `key_header` for sources that need the
  operator's account key; the key is read from the environment and never
  stored. List metadata records a SHA-256 of the content.

### Integrations
- Scoped integration keys (ADR 0008): `warden ctl keys create NAME --scope
  …`, list, revoke; also on the dashboard's System page. Stored hashed, rate
  limited, every use recorded; separate from the dashboard token, and no key
  can approve, unban, allowlist or change config or rules.
- Integrations listener (`integrations.listen`, loopback or TLS):
  `POST /v1/proposals` (`proposals:write`) for SOAR `block_ip` proposals,
  attributed to `soar:<key>`, which wait for approval unless a policy rule
  names them; `POST /v1/findings` (`findings:write`) turns EDR / SIEM alerts
  into `integration.finding` events for correlation.
- Decisions stream for proxy bouncers (`decisions:read`): `GET
  /v1/decisions/stream` (startup snapshot, then new / deleted per key) and
  `GET /v1/decisions?ip=`, wire-compatible with the CrowdSec LAPI v1 subset
  bouncers use. Applied bans and promoted feed sets only; lists marked
  `no_redistribute` (AbuseIPDB) are never served.
- SIEM export (`exporters:`): incidents, actions and audit findings as
  OCSF 1.3 records (Detection Finding, Network Remediation Activity,
  Compliance Finding) through `exporter.otlp` (OTLP/HTTP logs),
  `exporter.http` (JSON lines, Splunk HEC, Elasticsearch bulk with ECS
  fields) and `exporter.syslog` (RFC 5424, JSON or CEF). Delivered at least
  once from a store outbox with a cursor per exporter; health warns while an
  exporter keeps failing.

### Rules
- `warden rules import sigma`: converts Sigma detection and correlation rules
  (webserver; Linux sshd / auth / syslog) into a monitor-mode pack, mapping
  conditions and modifiers to `when`, correlation rules to the I1 types and
  fields through a mapping file; anything it cannot translate faithfully is
  reported, not guessed. Rule `when` conditions can read `raw`, the original
  log line.
- `nuclei-cves`, a shipped pack (in `/usr/share/warden/packs`, added to
  `rules.dirs` by `warden init`; monitor mode): 3,046 path-probe patterns for
  2,569 CVEs generated from nuclei-templates v10.5.1 (MIT) by the new offline
  `warden packs gen nuclei`. CVE ids travel as `labels.cve`;
  `nuclei-cves-cve-probe-answered` (critical) fires when a CVE path is
  answered 2xx. `detector.pathprobe` now matches all patterns in one pass
  (Aho-Corasick) and takes `cve` / `ref` per pattern.
- Rules in monitor mode no longer send alerts or reach the analyst; their
  incidents are still recorded.
- `make corpus` adds OWASP CRS regression traffic (v4.30.0, attacks and near
  misses apart) and a crawl of a real WordPress as a benign corpus. `go test`
  now fails if the default rules raise any signal on the benign crawl.
- Fix: a WordPress user opening the login page on a real WordPress site
  (`/wp-login.php`, `/wp-admin/load-*.php`, `/xmlrpc.php?rsd`, all answered 200)
  scored as a path probe and got a block proposal. Weight-1 path-probe
  patterns now count only when the server answered 4xx/5xx (or the status is
  unknown); weight 2 and 3 patterns are unchanged.

### Install
- `install.sh`: one command picks the `.deb`, `.rpm` or tarball, checks the SHA-256
  (and the cosign signature of `checksums.txt` when cosign is installed), installs
  and starts warden in dry-run. Driven by `WARDEN_*` variables for unattended use;
  `--uninstall`.
- `.deb` and `.rpm` packages (amd64, arm64): `/usr/bin/warden`, units in
  `/usr/lib/systemd/system`, rules in `/usr/share/warden/rules`. The config is
  written once by `warden init`, never by upgrades; `apt purge` removes config,
  state and the nftables table.
- `warden init`: detects SSH logs (auth.log, secure or the journal, by what the
  warden user can read), nginx/Apache logs and listening ports, and seeds
  never-touch with private ranges, the metadata address, this host, its gateways
  and everyone logged in. Always dry-run; never overwrites without `--force`.
- `warden doctor`: checks config, user, log readability, never-touch against
  current sessions, services, enforcer socket, daemon health, nftables, other
  firewalls and the clock; exits 1 on failure.
- First boot: `deploy/rarecloud/warden-bootstrap.sh` (Virtualizor recipe or
  cloud-init user-data) and `deploy/rarecloud/cloud-init.yaml`.
- Releases are built by a tag workflow, signed with cosign (keyless) and carry SBOMs.
- `make vm-lab`: a Debian 12 Lima VM that checks the systemd hardening and a real
  ban and unban (docs/vm-lab.md).

### Dashboard
- Incident pages show the code-computed evidence (the same facts the analyst
  reads, with the hash it was assessed on) and rule labels: confidence,
  spoofability, ATT&CK techniques (linked) and CVEs.
- The IP page shows hosting, CDN/WAF edge, reputation-list and warninglist
  badges, with what each means for policy.
- The System page shows every policy matcher (labels and `edge`),
  enrichers, enforcer, rule-pack, audit and reporting settings; Posture shows
  the analyst's audit summary; Rules shows pack expiry, references and file
  hash; the `queued` action status is known everywhere.

### Docs
- [docs/policy.md](docs/policy.md): how a proposal becomes a ban, a question
  or a dry run, in order, with every matcher. README rewritten as an
  onboarding guide.
- [docs/prevention-plan.md](docs/prevention-plan.md) and ADR 0009
  (proposed): the path to in-kernel exec blocking, memory scanning and
  self-protection (K1–K8); new milestone v0.9 Prevention.
- [docs/extensibility-map.md](docs/extensibility-map.md): every engine,
  format, list, provider and backend, what is hardcoded, and phases G1–G10
  scheduling each seam with the roadmap phase that needs it.

### Fixes from the config audit ([docs/config-audit.md](docs/config-audit.md))
- Threshold rules with `count` above 1024 can fire: each key keeps as many
  entries as the rule needs (count is capped at 100,000). `value_count` keeps
  one entry per value, so repeats of one value no longer hide new ones.
- `temporal` and `temporal_ordered` state is capped at `max_keys` (default
  100,000, also for pack rules) and quiet keys are swept.
- `<pack>-cve-probe-answered` fires on 2xx only; a redirect is not evidence
  that the vulnerable software is there.
- `policy.max_ttl` above 30 days is capped at 30 days, as the enforcer does
  and the docs say, instead of falling back to 7 days.
- `policy.escalation` defaults apply per kind: configuring another kind
  keeps the `block_ip` ladder, and `block_ip: []` turns it off.
- `warden init` and the example config ask before blocking on rules that
  label themselves low confidence (`confidence: "<2"`, e.g.
  `http-4xx-flood`), and seed 100.64.0.0/10 and fc00::/7 into `never_touch`.
  Existing configs are not changed.
- Hourly intel lists (tor-exits) no longer skip every other timer run: the
  timer uses `FixedRandomDelay=true` and a list counts as due slightly early.
- Dashboard: the System page shows `kev` conditions on policy rules and
  says what can change without a restart; event and incident log times
  show the local date; the login page names the configured `web.token_env`.

### Fixed
- Incidents below `reporting.alert_min_severity` never reached
  `notifier.sighting`, so its own `min_severity` had no effect below the
  alert threshold. They now go to notifiers that filter for themselves
  (sightings) only; webhook and stdout notifiers are unchanged.
- Release tarballs now include `deploy/warden.example.yaml` and the shipped
  packs (`packs/`); the manual install copies them to `/usr/share/warden/packs`.
- The enforcer refuses an action kind it has no never-touch and TTL checks
  for, at startup and per request; before, any kind other than `block_ip`
  and `block_set` would have passed unchecked (no shipped actuator used one).
- `warden geoip lookup` reads the databases `enricher.geoip` is configured
  with (`files:`) instead of always the DB-IP files.
- A second `enricher.iplist` or `enricher.cdncheck` block is refused at config
  load: feed sets, list health and `warden intel` only ever read the first
  one. One block takes any number of lists.
- The chat agent is no longer offered `draft_rule` or `create_watch` on a
  daemon without rule drafts or watches.
- `exporter.otlp` labels records with the shared OCSF version constant.

## v0.2.0 — 2026-11-18

"More signal": new protection ships as data (rule packs) that proves itself in
monitor mode and in its own tests before it blocks, reloads without a restart,
and models judge evidence computed by code instead of raw log lines. This is
also the first release with the web dashboard and chat agent.

### Rules
- Sigma correlation vocabulary in `detector.threshold`: `type: event_count`,
  `value_count`, `temporal` (any order), `temporal_ordered`, and `match`
  (building blocks referenced by id); `group_by` lists (`[src_ip, user]`);
  `when:` conditions in expr-lang; `timespan`. Rules written for v0.1 keep
  working. Reference: [docs/rules.md](docs/rules.md).
- Labels: `confidence` and `spoofable` (0–3), `attack` (ATT&CK technique ids).
  They travel with signals, proposals and incidents, appear in the evidence,
  and policy rules can match them (`confidence: ">=3"`, `attack: "T1110*"`).
- `ssh-login-after-failures`: a successful login after repeated failures from
  the same address raises a critical incident (notify only).
- `ua_class` in `parser.nginx` (scanner, tool, bot, browser, empty);
  `http-scanner-ua` fires on the first request from sqlmap, nikto, nuclei, ….
- `rules/intel.yaml`: one request from a Spamhaus DROP or Feodo network, or two
  failed SSH logins from any listed address.

### Rule packs
- Packs in `/etc/warden/rules.d`: metadata, threshold rules and path-probe
  patterns, validated one by one (a broken pack fails alone), with expiry dates.
- New packs start in monitor mode: they decide as usual but only record what
  they would have done. Each load backtests the pack over the last 7 days.
  Promote or demote per pack version from the dashboard or API.
- Hot reload on file change, SIGHUP or `warden ctl rules reload`. It is all or
  nothing, and window state is kept for unchanged rules. Reloads are recorded.
- Pack tests: `tests:` with log samples and the signals each rule must raise.
  - `warden rules test --pack FILE --fixtures` runs them offline;
    `--generate` writes the expectations.
  - A pack failing its own tests is not loaded.
  - `warden rules coverage` lists rules without a test. Every shipped rule has one.
- `make corpus` records real scanner traffic (Nuclei templates against a
  throwaway nginx); the default rules catch it on its first request.

### Evidence and the analyst
- Evidence builder: counts, distinct users, success after failures, probed
  path classes, User-Agent classes, network owner and hosting, reputation
  hits, labels, past incidents and ban state, computed by code and hashed. The
  analyst leads with it, quotes raw lines only as fenced extras, and skips
  re-assessment when the evidence has not changed.

### Enrichment and intel
- `enricher.geoip`: country, ASN, network owner and a hosting-provider flag
  from the free DB-IP Lite databases (`warden geoip update`, monthly timer).
- `enricher.iplist` (off by default): Spamhaus DROP (v4/v6), abuse.ch Feodo,
  blocklist.de or your own lists. `warden intel update` runs on an hourly timer
  and validates each download; the daemon reloads lists and keeps the last
  good copy.
- `enricher.warninglist`: bundled MISP warninglists (CC0) for CDNs, crawlers
  and research scanners. An automatic block of such an address becomes `ask`
  unless the rule's confidence is 3.
- `warden intel lists|lookup`; `warden modules` shows data licences.

### Operations
- Failure behaviour as settings: `enforcer.on_unreachable: queue|drop` (a
  bounded retry queue applies bans when the enforcer returns),
  `rules.on_error: keep|fail`, store drop alerts. Health per component in
  `GET /v1/health`, `warden ctl health` and the dashboard. See
  [docs/failure-modes.md](docs/failure-modes.md).
- Web dashboard (`-tags ui`, loopback, token login): live activity, incidents,
  approvals, event search, posture, rules and packs, health.
- Chat agent (`chat.anthropic`, off by default): reads state, proposes blocks,
  drafts rules simulated against stored events, creates watches; never acts on
  its own (ADR 0005).
- New systemd units: `warden-geoip.{service,timer}`, `warden-intel.{service,timer}`.

### Fixes since v0.1.0
- Evidence includes the events that triggered the incident (flush before build).
- Policy reloads drop stale dry-run holds; dry-run decisions no longer count
  toward enforce-mode escalation; enforcer reloads never_touch; peer refusal race.
- Policy read race; exact digest counts; unban and pending queries.

### Known limitations
- Systemd filesystem hardening is still verified only to load (OrbStack's LXC
  test machines override parts of it).
- CI is configured but does not run yet (GitHub Actions start-up failure).
- Pack tests and the corpus cover nginx and sshd. CRS regression traffic,
  keyed intel sources (ThreatFox, AbuseIPDB) and feed-driven set blocking are
  planned for v0.3.

## v0.1.0 — 2026-11-18

First release: a lightweight Linux security daemon that detects attacks in logs,
blocks them with expiring nftables bans, audits the host, and uses an LLM to
triage incidents. Linux amd64/arm64, single static binary, no cgo.

### Detection and response
- Sources: log files (rotation and truncation handled, position persisted), journald, replay.
- Parsers: OpenSSH (incl. `sshd-session`), nginx/Apache combined access logs.
- Detectors: YAML threshold rules (`rules/ssh.yaml`, `rules/http.yaml`) and scanner path probes.
- Correlation of signals into incidents, with severity escalation.
- Policy engine: dry-run/enforce, never-touch list, first-match rules, rate limiting,
  escalating ban lengths (1h, 24h, 7d), human approval (`ask`).
- Privilege separation: unprivileged daemon plus a root enforcer on a unix socket that
  re-checks never-touch, TTL limits and the caller's uid on every action.
- nftables actuator (`table inet warden`, prerouting/raw hook, covers Docker-published ports);
  bans expire in the kernel and are restored from the database after reboot.

### LLM analyst (optional, off by default)
- Claude (`claude-opus-5-5` by default, via the official Go SDK, server-side refusal fallback)
  or any OpenAI-compatible local model (Ollama, llama.cpp, vLLM).
- Read-only tools only; log text is passed as fenced, escaped untrusted data; output is
  schema-validated and sanitized; analyst proposals always require approval.
- Writes incident assessments and short audit summaries.

### Audits
- sshd configuration, unexpected listeners, kernel sysctls, setuid and world-writable files,
  pending (security) updates, optional Lynis report import. Read-only; reports what changed
  since the previous run.

### Operations
- CLI: `daemon`, `enforcer`, `replay`, `rules test`, `audit`, `check`, `modules`,
  `ctl status|incidents|incident|actions|approve|reject|bans|unban|audit|findings`.
- Notifiers: stdout (journal), webhook (Slack, Discord, JSON). Alerts plus a daily digest.
- Prometheus metrics on localhost, hardened systemd units, install guide.

### Verified
- Unit, end-to-end replay (golden) and race tests on macOS and Linux.
- nftables and SO_PEERCRED integration tests in a privileged Linux container (`make itest`).
- Two-process smoke test with real nftables bans (`make smoke`).
- Full install under systemd in a Debian 12 VM attacked from a second VM: dry-run, switch to
  enforce, automatic and approved bans, unban, audit, restart and reboot recovery, live Claude
  incident assessment and audit summary.

### Fixed during release testing
- Reloading the policy now clears stale dry-run holds, so switching dry-run → enforce blocks
  ongoing attackers.
- Dry-run decisions no longer escalate the first enforced ban.
- The enforcer reloads `never_touch` and `max_ttl` on SIGHUP.
- Callers refused by `allowed_uids` now reliably receive the "permission denied" error
  (previously they could see a broken pipe instead).

See [docs/roadmap.md](docs/roadmap.md) for known limitations and what comes next.
