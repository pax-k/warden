# Plan: learning from YARA, OpenCTI, osquery and friends

Status: I1–I3 shipped in v0.2.0 (2026-11-18, #38–#40); I4, I5, I6 and Sigma import shipped in v0.3.0 (#75, #97, #99, #88), with follow-up I6b (#98) now in v0.6; I7 (I7a PR #229, I7b PR #250, I7c PR #255) and I8 (I8a PR #240, I8b PR #243, I8c PR #246) shipped in v0.5.0 (2026-11-19); I9, I10 and I16 (#55, `source.falco`, a milestone-table row only) planned for v0.6. Replanned 2026-11-19: see [MVP plan](mvp-plan.md). Phases are marked I1…I10 and I16 (I11…I15 are in the ProjectDiscovery plan). They extend the
[rule packs plan](rule-packs-plan.md) (R…) and the
[decision-models plan](decision-models-plan.md) (P…), and do not replace them.
ProjectDiscovery tools (cdncheck, Nuclei, vulnx) have their own plan,
[projectdiscovery-plan.md](projectdiscovery-plan.md), with phases I11…I15.
Versions and licences were checked on 2026-11-18; recheck before you depend on any of them.

## Question

Which tools in the host-detection and threat-intel space should warden
integrate with, which should it copy ideas from, and which should it leave alone?
The hard constraints come from the ADRs: pure Go and no cgo (0003), an
unprivileged networked daemon plus a tiny root enforcer (0002), an
advisory-only LLM (0004), and protection that ships as data, is backtested and
starts in monitor mode (rule packs plan).

## Short answer

| Tool / format | Verdict | How |
|---|---|---|
| **Sigma** (spec 2.1 correlation) | **Adopt the semantics** | warden's threshold rules become Sigma correlation types in warden YAML; an offline `sigma import` for Linux/web rules |
| **CrowdSec** (scenarios, hubtest, labels) | **Copy ideas** | per-pack test fixtures, `confidence`/`spoofable`/ATT&CK labels, consensus for the hub |
| **Threat-intel feeds** (Spamhaus DROP, abuse.ch Feodo, blocklist.de…) | **Integrate** | `Enricher` modules with refreshing IP sets; feed bans go through policy in monitor first |
| **MISP warninglists** (CC0) | **Integrate, bundle** | a "never auto-ban from intel" layer next to `never_touch` |
| **OpenCTI / MISP / TAXII 2.1** | **Integrate both ways** | consume IP indicators (TAXII pull or OpenCTI SSE); produce STIX Sightings, including false positives |
| **YARA** | **Integrate, out of the daemon** | file-scan auditor run as a separate one-shot job; pure-Go `yargo` by default, `yr` (YARA-X) optional |
| **osquery** | **Integrate as an optional source** | tail its differential results log; warden never depends on it |
| **Wazuh SCA / Velociraptor artifacts** | **Copy ideas** | declarative "check packs" for auditors, with preconditions and parameters |
| **Nuclei templates / OWASP CRS** | **Use as content and test traffic** | seed path-probe packs; generate replay corpora |
| **cdncheck** (ProjectDiscovery) | **Integrate its data** | CDN / WAF / cloud CIDRs as `cdn.*` fields; never ban a CDN edge; warn when behind a CDN ([I11](projectdiscovery-plan.md#i11-enrichercdncheck-v03-threat-intel-merged-74)) |
| **Nuclei CVE templates, KEV / EPSS, vulnx** | **Integrate as content and evidence** | generated CVE path pack, "probe answered 200" rule, KEV / EPSS facts ([I12, I13](projectdiscovery-plan.md)) |
| **nuclei scanner** | **Integrate, out of the daemon** | allowlisted self-scan job ([I14](projectdiscovery-plan.md#i14-warden-audit-exposure-a-self-scan-with-nuclei-v06-coverage-and-posture)) |
| Falco / Tetragon / Tracee | Design reference for v0.9 Kernel and prevention ([prevention plan](prevention-plan.md)) | lists, macros, exceptions, maturity tags, monitor/enforce modes |
| OCSF / ECS | Field names on export only | sightings, webhooks |
| YARA C / go-yara / YARA-X Go bindings | **No** | all need cgo |
| **Suricata EVE / Zeek JSON** | **Integrate as a source** | the operator's passive IDS is warden's network sensor; virtual patches exported for Coraza ([network plan](network-plan.md)) |
| Coraza / CRS inline WAF | **No** | puts warden in the request path (rule packs plan, out of scope) |
| XCCDF/OVAL, Wazuh 4.x XML | **No** | heavy; keep CIS IDs as metadata only |

The idea that matters most is not a format. warden already has two pieces most of these tools
lack: **stored events to backtest against** and **a policy gate between
detection and action**. Everything below is designed to plug into both, so that YARA hits,
feed entries, osquery rows and imported Sigma rules all become ordinary
events or signals. They are backtested and monitored like rules, and they can only
act through `policy.Decide` and the enforcer.

```
feeds (DROP, TAXII, OpenCTI) ─► Enricher ─► event.Fields[intel.*] ─┐
osquery results log ─► source.file + parser.osquery ─► events ─────┼─► detectors ─► signals ─► correlator
yara scan job ─► findings + file events (over ctl socket) ─────────┘          │
                                                                               ▼
warninglists + never_touch ─────────────────────────────────────────►  policy.Decide ─► enforcer
incidents / operator verdicts ─► notifier.sighting ─► OpenCTI / MISP
```

## What each tool does well (and what it does not)

### Sigma
- Spec 2.1 (2025-08) defines correlation rules with `event_count`,
  `value_count`, `temporal` and `temporal_ordered` types, plus `group-by`,
  `timespan` and `condition: {gte: N, field: x}`. This is warden's
  `count` / `distinct` / `group_by` / `window` nearly one-to-one, plus
  **sequences**. warden already has a two-stage form (`then:`, #24), which shipped P0a ("success after failures").
- About 3,160 SigmaHQ rules exist, but only about 211 target Linux: about 123 are
  process_creation (needs eBPF/auditd), 53 are auditd, and 1 is sshd. Web
  server rules are few (about 13 generic). SigmaHQ ships no correlation rules
  and has no Linux regression data.
- Go evaluators (`bradleyjkemp/sigma-go`, `runreveal/sigmalite`) handle the
  detection section and none of them supports correlation.
- **Lesson:** adopt the semantics and vocabulary, which makes rules familiar and
  portable. Importing the Sigma corpus buys compatibility more than coverage.

### CrowdSec
- It is the closest tool to warden: pure Go, log → leaky bucket → decision with a duration.
- Worth copying:
  - **`cscli hubtest`:** each item ships a log file plus assertions; empty assertions are
    generated; a coverage report shows untested rules.
  - **Scenario labels:** `confidence 0–3`, `spoofable 0–3`,
    `classification: [attack.T1110]`, `remediation`.
  - **A content-addressed hub:** a versioned index with per-item hashes.
  - **Consensus blocklist:** only signals from unmodified, hash-pinned scenarios count,
    a quorum of independent installs is required, and everything expires.
- **Lesson:** this is how a pack is tested and labelled, and how a future
  warden-hub should accept signals (R10).

### Threat-intel feeds, MISP and OpenCTI
- **Free feeds that need no key:**
  - Spamhaus DROP (EDROP merged into it in 2024): JSON; attribution required;
    commercial use goes through Spamhaus.
  - abuse.ch Feodo Tracker and SSLBL: CC0.
  - blocklist.de: entries live 48h; licence unconfirmed.
- **Keyed or non-commercial sources:**
  - abuse.ch ThreatFox and URLhaus: free Auth-Key; non-profit use only since the
    Nov 2025 terms.
  - AbuseIPDB: 1k checks a day.
  - GreyNoise Community: a handful of lookups.
  - Shodan InternetDB: non-commercial.
- **MISP warninglists** (CC0): cloud/CDN ranges, public DNS, benign scanners
  (Shodan, Censys, Shadowserver), crawlers. The JSON is usable without a MISP server.
  This is the missing complement to `never_touch`: not "never ban", but
  "never ban *because a feed said so*".
- **OpenCTI v7:**
  - **Data:** STIX 2.1 indicators with `pattern_type` (stix, sigma, yara, suricata…), a
    score that **decays** over time, and a `valid_until` set from that decay.
  - **Consuming:** a TAXII 2.1 server and a resumable SSE live stream
    (`/stream/{id}`, `last-event-id`).
  - **Producing:** STIX Sightings (`count`, `first_seen`, `last_seen`), plus
    `x_opencti_negative` for false positives.
  - "OpenCTI rules" are its *inference* engine (derived relationships), not a
    detection format.
- **Go libraries:**
  - `TcM1911/stix2` (BSD-2) builds STIX objects.
  - TAXII 2.1 is a few REST calls; no maintained Go client exists.
  - No Go STIX-pattern parser exists, but `[ipv4-addr:value = '…']` and
    `[ipv6-addr:value = '…']` cover almost all IP indicators.
- **Lesson:**
  - A feed entry is an *indicator* with a source, a confidence and an expiry, not a ban.
  - Feeds help most as **evidence** (a fact for rules and the analyst); blocking from
    them comes second.
  - The way warden gives back is sightings, including "this was a false positive".

### YARA
- YARA (C) is in maintenance mode; YARA-X (Rust, 1.0 since 2025-06, v1.23 now)
  is the future. Every Go binding (hillu/go-yara, YARA-X `go/`) uses cgo.
- **sansecio/yargo:**
  - Pure Go, MIT. It does strings, hex patterns and the common conditions, but has no
    modules (pe/elf/hash/math), uses RE2 regex semantics, and is young (24 stars,
    last pushed 2026-10-31).
  - It is built for webshell and source scanning, which is warden's main use case.
  - Its regex runs RE2 through go-re2. Since go-re2 v1.13 (what yargo v0.4.3
    uses) that is WASM translated to Go (wasm2go), not wazero: no cgo and no
    executable memory (checked 2026-11-19, I7a).
- **`yr` CLI:** has `scan -o ndjson`, `--compiled-rules` and `check`/`fmt`. Its
  release binaries are glibc-only, and its JIT needs executable memory.
- **The daemon sets `MemoryDenyWriteExecute=yes`.** wasmtime's JIT in `yr` wants
  `PROT_EXEC` mappings; yargo no longer does. The daemon still never scans: it
  parses and compiles pack rules to check them (I7a), and the job scans.
- **How other tools use it:**
  - Loki-RS and THOR Lite: on-demand sweeps as root.
  - osquery and Wazuh: scans triggered by file-create events.
  - Elastic Defend and Velociraptor: process-memory scans, which need root or
    `CAP_SYS_PTRACE`.
- **Rule sources:**
  - Can be bundled with warden: ReversingLabs and bartblaze (MIT), and
    signature-base (DRL 1.1, where attribution must reach the output).
  - Fetch at runtime only: Elastic protections-artifacts (ELv2, about 248 Linux
    files), YARA Forge packages (core about 5k rules), Malpedia (CC BY-SA),
    YARAify.
- **Lesson:**
  - On a VPS, YARA is about **webshells, miners and dropped tools in webroots,
    upload dirs, /tmp, /dev/shm, cron and systemd paths**.
  - It is a scheduled or triggered scan with hard CPU, IO and time caps, run as
    its own process.
  - Memory scanning is out of scope.

### osquery
- 5.24.1 (2026-10). SQL over virtual tables; scheduled queries log
  **differential results** (`action: added|removed`) as JSON lines.
- Event tables on Linux (`process_events`, `socket_events`, `file_events`) need root
  and clash with a running auditd. The BPF tables are deprecated.
- The shipped packs are marked unmaintained, but their *queries* are a good list of things
  to watch: `authorized_keys`, crontab, systemd units, kernel modules, listening
  ports, startup items.
- `osquery-go` (MIT, pure Go) speaks the extension socket. `modernc.org/sqlite/vtab`
  would let warden expose its own tables to SQL without cgo.
- **Lesson:**
  - Differential results are the right shape for auditors: warden already diffs
    findings, so make the diff an event.
  - If the operator already runs osquery, reading its log costs nothing.
  - Depending on osquery or embedding a SQL engine costs a lot.

### Wazuh SCA, Velociraptor, Falco, Elastic
- **Wazuh SCA** policies are YAML checks: `condition: all|any|none`, typed
  rules (`f:/etc/ssh/sshd_config -> r:^PermitRootLogin\s+no`, `c:` command,
  `p:` process), `rationale`, `remediation`, `compliance: [cis…]`. That is
  most of `auditor.sshd` and `auditor.sysctl`, expressed as data.
- **Velociraptor** artifacts add typed `parameters` and a `precondition` (skip on
  this distro / service absent).
- **Falco** has `list`/`macro`/`exceptions`, `maturity_*` tags, and only stable rules on
  by default. Tetragon has enforcement / monitor modes. Both feed the eBPF design (v0.9 Kernel and prevention).
- **Elastic** detection-rules have `new_terms` (first time this user was seen from
  this ASN), which is a cheap and strong rule type for P1, and `[[rule.threat]]` ATT&CK
  blocks.

## Phases

### I1: rule model on Sigma correlation semantics (v0.2, shipped)

**Already on `main`:**
- `count`, `distinct` and a two-stage `then: {match}` sequence (#24): N
  first-stage events, then a second-stage event, per key within the window.
- `a|b` alternatives in match values.
- Rule packs with metadata, monitor mode and backtest (#29–#31).

**I1 generalizes that model rather than replacing it.**

- `detector.threshold` gains a `type` field: `event_count` (today's `count`),
  `value_count` (today's `distinct`), `temporal_ordered` (today's `then`,
  extended to more than two steps) and unordered `temporal` (all of A, B…
  within the window per key, in any order). The current fields stay as aliases,
  so no existing rule or pack breaks.

  ```yaml
  - id: ssh-success-after-fail
    type: temporal_ordered
    rules: [ssh-fail, ssh-success]   # match-only rules, as in Sigma
    group_by: [src_ip]
    timespan: 30m
    severity: critical
    labels: { confidence: 3, spoofable: 0, attack: [T1110.001] }
    propose: { kind: block_ip }
  ```

- Match-only rules (`kind: match`) so correlation can reference them by id.
- `group_by` accepts a list (e.g. `[src_ip, user]`); a single string still works.
- Optional `when:` condition in **expr-lang/expr** (MIT, pure Go, the
  language CrowdSec uses and pySigma can target). It is compiled at load and limited
  to event fields, with no function calls that touch I/O.
- **Labels** (`confidence`, `spoofable`, `attack`) flow into Signal →
  Incident → evidence (P0b), and policy can match on them
  (`match: {spoofable: ">=2"}` → `ask`). ATT&CK IDs record the version they use (v19 split
  Defense Evasion).
- P0a (success after failures) shipped as a `then` rule. Under I1 it is now
  expressed as `temporal_ordered`, with no change in behaviour.

### I2: pack test fixtures (v0.2, shipped)

**What exists:**
- The backtest on load (#31) replays a pack against the host's last 7 days of
  stored events. `warden rules test --pack FILE --since 7d` does the same
  through the daemon.
- That shows what a pack *would* do here. It does not show that the pack still
  catches the attack it was written for, nor does it work on a fresh host with no
  history.

**What I2 adds: fixtures that travel with the pack.**
- Each pack may carry `tests/` with `log_file`, `log_type` (parser tag) and
  `expect:`: incidents, keys and rule ids, plus counts (Sigma's `match_count`).
- `warden rules test --pack p.yaml --fixtures` runs them through replay,
  offline, with no daemon. CI runs every built-in pack. A reload refuses a pack
  whose own fixtures fail, and the running set stays (as for any reload error).
- `--generate` writes the current output as the expectation (hubtest style);
  `warden rules coverage` lists rules with no fixture.
- Corpora: the existing `testdata/`, plus traffic generated from Nuclei templates
  (MIT) and CRS regression tests (Apache-2.0) against a throwaway nginx
  (`make corpus`).

### I3: intel enrichers and warninglists (v0.2, shipped)

- **Built on the existing module kinds** (#27):
  - `Enricher`, between parse and detect: `Enrich(*Event)` must be fast and do
    no I/O; enriched fields are stored with the event.
  - `Runner`, for background reloads.
  - `enricher.geoip` is the model to follow.
- `enricher.iplist`: one or more lists (plain text, CIDR per line, or
  Spamhaus JSON), each with `url`, `refresh`, `confidence`, `licence_note`.
  - **Download.** A `warden intel update` command, run by a systemd timer like
    `warden geoip update`, downloads each list, checks it (parses, within the
    size cap, not empty unless it was empty before) and swaps the file in
    atomically.
  - **Reload.** The enricher's `Runner` reloads changed files into an immutable
    prefix set (`netipx.IPSet` or a BART table) and swaps it. The last good set
    stays on any error. A per-list max size and max age apply.
  - Sets `intel.lists=spamhaus-drop,feodo`, `intel.confidence=3`.
  - OpenCTI's live stream (I5) is the exception: it is long-running, so it
    runs as a `Runner` inside the daemon.
- Built-in, no-key defaults, all **off** until enabled: Spamhaus DROP,
  Feodo, blocklist.de. Keyed sources (ThreatFox, AbuseIPDB) need the
  operator's key, and their licence is shown in `warden modules`.
- `enricher.warninglist` bundles the MISP warninglists (CC0) as data and sets
  `intel.benign=googlebot|cloudflare|shodan…`.
- **Rules use intel as evidence, not as a verdict:**
  - "Any single request from a DROP-listed address" fires at once.
  - A brute force rule with `intel.lists` present gets a shorter
    count and a higher confidence.
  - The evidence builder (#32) gets an intel section (lists hit, confidence,
    benign class) next to network owner and hosting, so the analyst sees intel
    hits as trusted facts.
- **Policy:**
  - A built-in rule after the operator's rules: proposals whose key is
    `intel.benign`, and whose rule has `confidence < 3`, are `ask`, never `auto`.
  - `never_touch` is unchanged and still checked twice.
  - Every suppression is logged and counted.

### I4: feed-driven set blocking (v0.3 Threat intel, ADR 0007; merged, #75)

- Pre-emptive blocking of whole lists (not per-event bans): action kind
  `block_set` with the list id, content hash and expiry. The enforcer loads it
  into its own nftables **interval** set (`flags interval; auto-merge`) by
  building a new set and swapping it atomically.
- **The enforcer re-checks `never_touch` per prefix, by overlap.** A feed CIDR
  that *overlaps* any never-touch prefix is split around it or rejected. Today
  `block_ip` accepts single addresses only (`internal/enforcer/enforcer.go`
  `validate`), and `policy.Protected` checks whether a point is inside a prefix. A
  prefix action needs a new `Overlaps` check in both the daemon and the enforcer.
- **Lifecycle:**
  - Feed sets start in monitor: the daemon logs "would have dropped N packets / N
    events" from stored events.
  - Promotion is an operator action. Reuse the pack mechanism that already
    exists (`internal/packs` `SetMode`, `POST /v1/packs/{id}/promote`): it is
    kept per id and version, so a new feed version starts in monitor again
    (#31).
  - TTL = a small multiple of the refresh interval, so a dead feed expires.
- Caps are max prefixes per set and max total. Pin and test kernel versions:
  large interval sets hit rbtree regressions on 6.18/6.19 in 2026.

### I5: TAXII 2.1 / OpenCTI / MISP consumer (v0.3 Threat intel)

- `enricher.taxii`: polls a TAXII 2.1 collection with `added_after` and `next`.
  It accepts only Indicators whose pattern is the IP equality subset; everything else is
  counted and ignored.
- `enricher.opencti`: the same through the SSE live stream, resumable with
  `last-event-id`, filtered to IP indicators with `detection=true`. It honours
  `valid_until` and revocation (OpenCTI's decay does the ageing for us).
- `enricher.misp`: MISP feed or event JSON, IP attributes with `to_ids`.
- All of these feed I3's prefix set, carry source, score and expiry per entry,
  and can never bypass I4's monitor → promote flow.
- Non-IP indicators (Sigma, YARA patterns) are **not** auto-loaded. An
  operator command (`warden intel pull-rules`) can turn them into a draft pack
  that goes through the normal review, backtest and monitor path.

### I6: sightings out (v0.3 Threat intel)

- `notifier.sighting`, behind an `opencti` / `misp` / `stix-file` switch:
  - On an incident above a severity threshold, it sends a STIX Sighting
    (indicator or observable → warden's Identity, `count`, `first_seen`,
    `last_seen`, rule id and ATT&CK labels) or MISP `/sightings/add` type 0.
  - When the operator rejects a proposal, unbans, or marks a key benign (P0d), it sends a
    negative sighting (OpenCTI `x_opencti_negative`, MISP type 1).
- **Privacy defaults:** opt-in; only the key (IP), counts, times and rule ids.
  **Never** raw lines, usernames, paths or hostnames, unless each one is turned on
  explicitly.
- STIX objects via `TcM1911/stix2`; field names follow OCSF / ECS on export.

### I7: YARA file scanning (v0.5 MVP, ADR 0006)

Split on 2026-11-19: **I7a** (#52) is the job, yargo, roots/caps/cache, results
to the daemon, the `yara` pack section in monitor, `warden rules check` and a
small pack of our own. **I7b** (#224) is the clean-snapshot backtest.
**I7c** (#247) is the `yr` engine (with the engine interface) and the curated
third-party pack. I7c was split out because it needs a third-party binary
downloaded and run, and third-party rule sets fetched and vendored; an
unattended run waits for the operator to approve those.

How I7a landed (for I7b, I7c and I8):
- The job reads the packs in `rules.dirs` itself (files the operator, the
  daemon or a feed put there; the job fetches nothing) and sends only rule
  ids, paths, hashes, sizes and mtimes. The daemon looks the rule up in its
  own loaded packs and makes the finding (`yara:<rule>:<path>`, auditor
  `scan`) and the `file.yara` event; hits for unknown rules or paths
  outside `scan.roots` are refused.
- On the ctl socket, `ctl.Restrict` lets `ctl:<scan.user>` call only
  `POST /v1/scan`. The unit adds the `warden` group for the socket.
- There is no engine interface yet: yargo is the only engine, in
  `internal/scan`. I7c adds the interface with `yr`.
- yara rules have no fixtures or log backtest; `warden rules coverage`
  skips them. I7b's clean-snapshot backtest is their false-positive check.

- **The scan runs out of the daemon.** `warden scan` is a one-shot job started by a systemd timer
  (`warden-scan.service`, the same pattern as R8):
  - It runs as a dedicated user with group read on webroots, with no network
    (`PrivateNetwork=yes`) and `CPUQuota=`, `IOWeight=` and `Nice=`.
  - `MemoryDenyWriteExecute` stays on: with yargo v0.4.3 the scan needs no
    executable memory. [ADR 0006](adr/0006-one-shot-jobs.md) lets this unit
    drop it, which I7c's `yr` may need.
  - Results go to the daemon over the ctl socket as findings and `file.yara` events.
- **Engines** sit behind one small interface:
  - **`yargo`** (default): pure Go and in the static binary. Rules must stay inside its
    subset, and `warden rules check` rejects the rest.
  - **`yr`** (optional): a pinned, checksum-verified YARA-X binary, used for modules
    (elf, hash, math). It reads rules precompiled with `yr compile` and is invoked as
    `yr scan -o ndjson`.
- **Scope:**
  - Configured roots (webroots, upload dirs, `/tmp`, `/var/tmp`, `/dev/shm`,
    `/etc/cron*`, systemd unit dirs, `~/.ssh` when readable).
  - Caps: file size, per-file timeout, total time budget.
  - An mtime + hash cache, so nightly runs only rescan what changed.
- **Content:**
  - A built-in pack of MIT/DRL rules (curated signature-base webshell and miner rules,
    ReversingLabs Linux, bartblaze), with `meta.author` and the licence kept on every
    finding.
  - Larger sets (YARA Forge core, Elastic Linux) are fetched at runtime through
    the signed-feed path (R10) and never vendored.
- **Rule packs work as for logs:**
  - A new YARA pack starts in **monitor**: its findings are `info` until promoted.
  - Its "backtest" is a scan of a known-clean snapshot of the webroot (or the previous
    clean run), to count false positives on real CMS and plugin code before it
    alerts.
- **As built, I7b (2026-11-19):** the job scans `scan.clean_roots` (known-clean
  copies outside the roots) after the roots and reports their hits apart
  (`Report.Clean`); it marks a hit `unchanged` when the file is as in the
  previous run, which that rule did not match. The daemon keeps one backtest
  per YARA pack version, from the first full scan that has a clean copy or a
  previous run to compare with, and puts it on the pack's info.
- **As built, I7c (2026-11-19):** `engine: yr` on a yara section; the daemon
  reads yr rules' names and meta with a small lexer (`internal/scan/yrmeta.go`)
  and never runs yr. `scan.yr` (`path`, `sha256`, off by default) pins the
  binary; the job runs the copy it hashed, compiles the yr packs (one
  namespace each, kept until yr or the packs change) and scans in batches of 500 with `--scan-list` (one
  exec per file cost ~160 ms under `CPUQuota=25%`), then drops yr's hits for
  any file that changed after the job read it. yr needs a
  `MemoryDenyWriteExecute=no` drop-in (operator's choice; the unit default
  keeps it on). Packs that did not run are in `Report.NotRun`. Vendored by
  `make yara-packs` (pins and archive sha256s in the Makefile): signature-base
  @78d979ee (DRL 1.1, 68 rules; Kinsing and NK miner rules left out, their
  licence not stated on the rule), ReversingLabs @e0a0be54 (MIT, 22 Linux
  rules), bartblaze @5cc871d8 (MIT, 1 rule). Tested with YARA-X v1.23.0.
- **No automatic quarantine or delete.** A hit is a finding and an event. The
  only automatic action stays `block_ip`, via I8.

### I8: correlate files with traffic (v0.5 MVP)

Split on 2026-11-19: **I8a** (#53) is the correlation over stored `file.yara`
and `http.req` events, as rules in monitor. **I8b** (#236) adds
`source.fswatch` and single-path scans through a queue on the ctl socket.
**I8c** (#237) is the chat agent's YARA drafts, after G6b (#195).

How I8a landed: the plan's "a threshold rule can say" does not hold, since
`file.yara` events have no `src_ip` to group by. The join is
`detector.filetraffic`, configured and in monitor by default. A request
matches a flagged file when the file's path ends with the request path (at
least folder and name), or it is the name of a file directly in a webroot.
A looser match would propose bans for anyone loading `/index.php`. The
upload rule dates the file by its mtime, because the scan runs hours later.

How I8b landed: `source.fswatch` (inotify through golang.org/x/sys) emits
names only, and `parser.fswatch` makes `file.created`. The daemon queues
paths under `scan.roots` (1,000 at most, deduplicated). The "queue on the
ctl socket" option was chosen over socket activation:
`warden-scan-queue.timer` runs `warden scan --submit --queue` each minute,
which takes up to 100 paths (`POST /v1/scan/queue`, allowed to the scan
user). An empty queue exits before any pack is built. Single-path reports
carry `paths`, and the daemon merges their findings into the last full
run's. The nightly scan and the queue runs share the cache under a `flock`.

How I8c landed: G6b's drafts compile to one detector. A YARA draft is a data
draft (`section.Draft.Data`): no detector, and a pending result
(`simulate.Result.Scope` `files`), because the daemon never scans. The
nightly job takes the pending drafts (`GET /v1/scan/drafts`, allowed to the
scan user), runs them next to the packs (their pack ids are `draft:<id>`; the
cache key includes them), and reports per-draft match counts. The daemon
stores those on the draft. I7b's clean-snapshot backtest can replace this
"current roots" clean scan later. Approving writes `packs.d/<rule>.yaml`; the
pack reloader watches it.

- This is something warden can do that standalone scanners cannot. `file.yara`
  events land in the same store as nginx events, so a threshold rule can say:
  - Requests to a path that a YARA rule flagged → `critical`, keyed by the
    requesting `src_ip` → `block_ip` (policy decides).
  - A file flagged in an upload dir after a POST to an upload endpoint from the same
    IP within 10 min → `critical`.
- **Triggered scans:**
  - `source.fswatch` (inotify, pure Go) on upload and tmp dirs emits `file.created`.
  - The daemon asks the scan unit to scan just that path, through a socket-activated
    unit or a queue on the ctl socket. The daemon itself still never scans.
- The chat agent may **draft** YARA rules (e.g. from a suspicious file the
  operator points at). Drafts go through the same review and clean-scan simulation as rule
  drafts (ADR 0005); the agent cannot promote them.

### I9: osquery as an optional source (v0.6 Coverage and posture)

- `parser.osquery` for `osqueryd.results.log` (read through `source.file`; it
  needs read access to the log, not root).
  - Each differential row becomes an event: `kind: osquery.<query name>`,
    `fields.action: added|removed`, plus the columns.
  - Snapshot rows are supported but noisier.
- A shipped **osquery pack** (`deploy/osquery/warden.conf`) for things warden's logs
  cannot see: `authorized_keys`, crontab, systemd units, kernel modules,
  listening ports, new SUID files, users and groups. A matching warden rule pack
  turns `added` rows into signals. Example: a new authorized key plus an SSH success
  from a new IP within 1h → `critical`.
- Not done: no dependency on osquery, no embedded osquery, and no audit or BPF
  event tables (root, and they clash with auditd). The osquery-go extension that exposes
  warden's bans and incidents as tables is a later nice-to-have for Fleet users.
- The same queries are worth writing natively later as auditors whose findings
  diff into `added` / `removed` events. That is the osquery idea without osquery.

### I10: check packs for auditors (v0.6 Coverage and posture)

- Declarative audit checks as data, modelled on Wazuh SCA, plus Velociraptor
  preconditions and parameters:

  ```yaml
  pack: { id: ssh-baseline, version: 1, compliance: [cis-debian-12] }
  checks:
    - id: ssh-no-root-login
      title: SSH does not allow root login
      precondition: { file_exists: /etc/ssh/sshd_config }
      condition: all
      rules:
        - file: /etc/ssh/sshd_config
          regex: '^\s*PermitRootLogin\s+(no|prohibit-password)'
      severity: high
      rationale: …
      remediation: …
  ```

- Rule types: `file` + `regex`, `dir`, `command` (allowlisted binaries only;
  the auditor stays read-only), `process`, `sysctl`, `listener`.
- The existing Go auditors stay for checks that need code. CIS and ComplianceAsCode
  IDs are metadata only; there is no XCCDF / OVAL parser.

### Sigma import (v0.3 Threat intel; any time after I1)

- `warden rules import sigma <dir> --out pack.yaml`: an **offline**
  converter, not a runtime engine.
  - Supports `product: linux` with `service: sshd/auth/syslog`, and
    `category: webserver`.
  - A field mapping file translates Sigma names to warden event fields (the
    Chainsaw idea).
  - Correlation rules map to I1 types.
- Unsupported modifiers or logsources are reported, not guessed. The output is
  a normal pack, so it gets tests, backtest and monitor like any other.
- This is worth doing for portability (operators bring their own Sigma, and
  OpenCTI holds Sigma indicators), not for the volume of SigmaHQ Linux rules.

## Order and milestones

Replanned on 2026-11-19 ([MVP plan](mvp-plan.md)): the milestones after
v0.3 Threat intel were renamed and reordered (see the
[roadmap](roadmap.md)).

| Milestone | Phases (issues) | Depends on |
|---|---|---|
| v0.2 More signal (released) | I1 #35, I2 #36, I3 #37 | built on R1–R3, P0a, P0b and the Enricher kind (#24–#32) |
| **v0.3 Threat intel** (new) | I4 #42, I5 #43, I6 #45, Sigma import #46, I11 #64, I12 #65, I13 #66; keyed sources #44 and CRS corpus traffic #47 (left over from I3 and I2) | I3; I4 needs ADR 0007 |
| v0.4 Production on RareCloud | groundwork from the [extensibility map](extensibility-map.md#scheduling): G1 generic parsers #128 | |
| v0.5 MVP | I7 #52 (split into I7a, I7b #224, I7c #247), I8 #53 (split into I8a, I8b #236, I8c #237); groundwork: G6 pack-section registry #134 | ADR 0006 (lands with I7); I8 needs I7 and `source.fswatch`; I7 packs need G6 #134 |
| v0.6 Coverage and posture | I6b #98 (OpenCTI API sightings, mark-benign), I9 #54, I14 #67, I16 `source.falco` #55, I10 #59; groundwork: G2 intel source registry #129, G3 per-IP lookups #130 | I6b: P0d #4; I9 packs need G6 #134; I9 and I16 use G1's `parser.json`. I16's phase picks between a dedicated `source.falco` module and a catalogue profile on `source.file` with `parser.json` |
| v0.7 Runtime exploits | — | |
| v0.8 Autonomous agent and decision models | — | |
| v0.9 Kernel and prevention | Falco / Tetragon ideas feed the design | |
| v1.0 Fleet | I15 #68; hub consensus (CrowdSec-style): hash-pinned packs, quorum, expiry; never redistribute feeds whose terms forbid it (#62) | R10, I6 |

ADR 0008's X1–X3 (#48–#50) shipped in v0.3.0, X2b (#86, opt-in raw event export) is in v0.6 and X4 (#57) in v0.9; see the [roadmap](roadmap.md).

Start with I1 and I2: they improve every later phase.

## ADRs this needs

- [ADR 0006](adr/0006-one-shot-jobs.md) (also needed by R8): jobs that run
  outside the daemon (container audit, YARA scan), each with no network and its own systemd
  hardening. It also covers the scan unit's exec-memory exception.
- [ADR 0007](adr/0007-feed-derived-blocking.md): feed-derived blocking
  (`block_set`), the prefix-overlap never-touch check, set size caps, and the
  monitor → promote flow for feeds.
- An amendment to ADR 0006 point 2 for I14: the Nuclei self-scan job may reach
  the host's own addresses, and nothing else
  ([ProjectDiscovery plan](projectdiscovery-plan.md#adrs-this-needs)).

## Out of scope

- **cgo YARA bindings** (go-yara, YARA-X Go): ADR 0003.
- **Process-memory scanning in the daemon or the enforcer.** It needs root or
  `CAP_SYS_PTRACE` against every process, the opposite of a small enforcer. It is
  planned as a one-shot job instead: K2 in the [prevention plan](prevention-plan.md).
- **A full STIX pattern engine.** Only IP equality is supported; everything else becomes a draft pack.
- **Running osquery's audit or BPF tables, or bundling osquery.**
- **Inline WAF (Coraza / CRS in the request path).**
- **Redistributing feeds** whose terms forbid it (abuse.ch derivatives without
  consent, Spamhaus commercial use, ELv2 rules). Fetch these at runtime with the
  operator's own key and acceptance.

## Sources

- Sigma correlation spec 2.1: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md
- CrowdSec scenarios and hubtest: https://docs.crowdsec.net/docs/log_processor/scenarios/format , https://docs.crowdsec.net/docs/cscli/cscli_hubtest
- CrowdSec community blocklist: https://docs.crowdsec.net/docs/central_api/community_blocklist
- OpenCTI streams, feeds, decay: https://docs.opencti.io/latest/reference/streaming/ , https://docs.opencti.io/latest/usage/feeds/ , https://docs.opencti.io/latest/usage/indicators-lifecycle
- MISP warninglists and sightings: https://github.com/MISP/misp-warninglists , https://circl.lu/doc/misp/sightings/
- Spamhaus DROP terms: https://www.spamhaus.org/drop/terms/ ; abuse.ch terms: https://abuse.ch/terms-of-use/
- YARA-X: https://virustotal.github.io/yara-x/ ; yargo: https://github.com/sansecio/yargo ; YARA Forge: https://github.com/YARAHQ/yara-forge
- osquery: https://osquery.readthedocs.io/en/latest/deployment/process-auditing/ ; osquery-go: https://github.com/osquery/osquery-go
- Wazuh SCA: https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/
- Velociraptor preconditions: https://docs.velociraptor.app/docs/artifacts/preconditions/
- nftables sets: https://wiki.nftables.org/wiki-nftables/index.php/Sets
