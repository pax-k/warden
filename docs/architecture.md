# Architecture

## Design principles

1. **Stable core, pluggable edges.** The pipeline, data model, policy engine and
   store are core. Anything that touches the outside world is a module: sources,
   parsers, detectors, actuators, analysts (LLM providers), notifiers, auditors.
2. **Fast path and slow path are separate.** Rules block in milliseconds. The
   LLM only sees correlated incidents and never sits in the blocking path.
3. **Proposals, not commands.** Detectors and the analyst *propose* actions,
   the policy engine *decides*, and only the privileged enforcer *executes*.
4. **Everything can be rolled back and replayed.** Every action is stored with
   its undo information. Any log file can be replayed through the pipeline in
   dry-run mode; that is also the main test harness.
5. **Privilege separation from day 1.** Same binary, two processes.
6. **Backpressure never blocks a source.** When queues are full, drop and
   count. A log flood must not stall the defender.

## Domain model

```
RawRecord ──parse──► Event ──detect──► Signal ──correlate──► Incident
                                          │                     │
                                          │ (rule proposes)     │ (analyst assesses)
                                          ▼                     ▼
                                       Proposal ◄────────── Assessment
                                          │
                                     policy.Decide
                                          ▼
                              Decision {auto | ask | deny | dryrun}
                                          ▼
                                   Action ──► Receipt (undo info, expiry)
                                          ▼
                                       Report ──► Notifiers
Auditor ──► Finding ──► Report
```

Types live in `pkg/model`. `Event.Raw` is **untrusted**: it is stored and
quoted, never interpreted.

## Processes

```
┌──────────────────── warden daemon (unprivileged, has network) ─────────────────────┐
│ Sources ─► raw ch ─► Parsers ─► Detectors ─► Correlator ─► Incidents                │
│   (drop+count when full)  │                      │              │                   │
│                           └─► Store (SQLite)     │ rule          ▼                  │
│                                                  │ proposals   Analyst queue (LLM)  │
│                                                  ▼              │                   │
│                                             POLICY ENGINE ◄─────┘                   │
│ Scheduler ─► Auditors ─► Findings ─────────► Reporter ─► Notifiers                  │
└──────────────────────────────────────────────────┬─────────────────────────────────┘
                                                   │ unix socket, one JSON request and response per connection
┌──────────────────── warden enforcer (root, no network) ───────▼────────────────────┐
│ Ping / Apply / Revert / Reconcile  ─► re-checks never_touch ─► Actuators (nftables) │
└────────────────────────────────────────────────────────────────────────────────────┘
```

Why two processes: the code that reads attacker-controlled data and talks to
an LLM over the network should not be root. The enforcer is small enough to
audit by eye. Even if the daemon is compromised or prompt-injected, the worst it
can do is request TTL-limited bans, which the enforcer re-validates against its
own never-touch list.

Two more kinds of process sit outside this picture. One-shot jobs such as
`warden scan` are a third kind; see
[Intel, feed sets and file scanning](#intel-feed-sets-and-file-scanning).
`warden hub serve` is a separate mode of the same binary that collects many
hosts; see the thin hub under [Dashboard and chat agent](#dashboard-and-chat-agent).

## Module system

Modules register at compile time (like `database/sql` drivers):

```go
func init() { module.Register("parser.sshd", func() module.Module { return new(Parser) }) }
```

`cmd/warden/modules.go` blank-imports the built-in modules. Linux-only modules
use `//go:build linux`. Each module implements `module.Module`
(`ID`, `Provision`) plus one kind interface: `Source`, `Parser`, `Enricher`,
`Detector`, `Analyst`, `Scorer`, `Actuator`, `Auditor`, `Notifier`. A module with background
work also implements `Runner`. See `pkg/module`.

Out-of-process plugins (hashicorp/go-plugin or exec+JSON) can be added later
behind adapters implementing the same interfaces.

## Execution flows

**Startup**: load config → provision modules (fail on unknown IDs) → open
store and migrate → connect to enforcer and `Reconcile(activeReceipts)`
(nftables sets do not survive reboot; the DB is the source of truth) → start
goroutines → ready.

**Hot path** (per line, target < 1 ms):
```
source ─► raw ch (bounded; drop+count) ─► parser ─► Event ─► store (batched)
       ─► detectors ─► Signal ─► correlator ─► Incident
       ─► each Proposal ─► policy.Decide
            auto   ─► enforcer.Apply ─► Receipt ─► store
            ask    ─► pending approval (warden ctl approve <id>)
            deny   ─► logged
            dryrun ─► logged "would have …"
```

**Correlation**: a signal joins the open incident with its key, updated
within `correlation.window`. If there is none, it joins the one open incident
that holds an entity it shares (`internal/correlate`), and the incident
records the link (`Incident.Links`, and `linked` in the evidence):

- an exec (E5) whose working directory is the folder of a file that
  `detector.filetraffic` tied to a requester (not a webroot, where other
  scripts run), or whose program is that file;
- a fault signal (E2) that counted the crash of a process an exec in the
  incident ran from or started.

Entities come only from what warden derived itself (the scanner's file path,
process ids from auditd and the crash logs), are compared whole and never
read from a key, so an attacker-chosen `|src_ip:` inside a key merges
nothing. Links stay with one attacker. A flagged file and its folder follow
the newest upload tie (the requester's upload POST, with the file's
SHA-256): a second attacker uploading to the same path takes them, and a
later request for the file never does. A crash finds an exec's pid only when
the crashed process was alive at that exec: it started before it (from
PHP-FPM's `after N seconds from start`) and crashed after it. PHP-FPM's
timestamps are read in the daemon's local time zone, so a PHP-FPM that logs
in another zone places its crashes wrong and they link nothing (or the
wrong exec). A crash with no start time, or one whose process ran execs for
two open incidents, links nothing; so does a folder where two requesters
uploaded different files. Each link records its reason. A link is recorded once per key, rule
and entity, and the first one notifies and reruns the scorer as an
escalation would. Otherwise a signal opens its own incident.

**Slow path** (per incident): severity ≥ threshold, not yet assessed, budget
OK → analyst queue (dedup by key, bounded concurrency, daily budget) →
`Analyst.Assess` with a read-only toolbox → structured verdict + proposals →
policy (analyst and chat proposals are always `ask`; [policy.md](policy.md)) → report.

**Scorer path** (J1, shadow): severity ≥ `scorer.min_severity` → evidence →
the scorer state (`evidence.Scorer`: the key's type only, durations not
times, classes not strings) → cache by state hash, else `Scorer.Score`
(`scorer.jev`: typed questions with probabilities) → decision log and
`Incident.Scores`. Nothing reads them yet: no decision, proposal,
notification or analyst call depends on a score until the cascade (J3).

**Audit path**: scheduler → auditors → findings → diff vs previous run →
optional LLM summary → report.

**Housekeeping**: an expiry sweeper marks expired receipts; retention prunes
old events and, when `store.retention` sets windows, old history, then
checkpoints the WAL and vacuums incrementally; SIGHUP reloads rules/policy; SIGTERM cancels, drains and flushes.

**Start and setup** (v0.4.0): at start the correlator reloads incidents
updated within `correlation.window`, so an attack across a restart stays one
incident. The daemon and the enforcer load the same layered config (the
`base` profile, the profiles `warden.yaml` names, `conf.d/*.yaml`, then
`warden.yaml`). `warden init` fingerprints the host and proposes that config
in dry-run; `warden doctor` detects the platform, probes nftables and the
network namespace, and says whether bans work there. Both run as the operator,
outside the daemon.

## Prompt-injection posture

- The analyst gets warden's own **evidence** first: facts computed in code
  from stored events (counts, success after failures, path and User-Agent
  classes, network owner, ban state), bucketed and hashed
  (`internal/evidence`). Never ask a model for what code can compute. An
  incident whose evidence hash is unchanged is not sent again.
- Raw log text is placed inside a clearly delimited, escaped data block, and
  only a few lines are quoted at all. So are the incident key (built from
  log fields such as a user name) and audit finding titles (which can quote
  file names local users chose).
- The model must answer with JSON whose shape warden checks in code, for
  every provider: unknown fields, a proposal without a target or a TTL
  outside 1-168h make the answer invalid, and it is dropped.
- The analyst toolbox is read-only. There is no tool that allowlists, unbans
  or disables a rule.
- Every analyst proposal goes through the same policy engine as rule
  proposals, and only for an address that is a source of the incident. A
  model-written reason is quoted and labelled on approval cards and in
  notifications.
- Rules a model drafts start in monitor after approval, cannot set their own
  labels, and can only ban the event's `src_ip`.
- **Planned (v0.7, [ADR 0015](adr/0015-model-autonomy-under-policy.md)):**
  an analyst or agent proposal may be `auto`, but only under an operator
  policy rule that names it, for a model `warden eval` measured on the
  host. Hardcoded ceilings bound what an injected model can do: `block_ip`
  on the incident key only, TTL ≤ 24h, no spoofable, benign or edge target,
  its own rate limit, and a breaker after three operator reversals. Chat
  proposals stay `ask`.

## Trusting log sources

Rules count events per source address, so the parser must never take the
address from text the attacker writes.

- sshd logs the client's user name verbatim, spaces included. An sshd line
  with more than one `<address> port <n>` is dropped and counted
  (`warden_parser_ambiguous_total`), never attributed.
- Any local user can write a syslog line tagged `sshd` (`logger -t sshd`).
  Under journald, warden reads the fields journald sets itself (`_COMM`,
  `_UID`) and accepts sshd lines only from `sshd`/`sshd-session` running as
  root. A plain `auth.log` has no such fields, so prefer journald on hosts
  with untrusted local users.

## Intel, feed sets and file scanning

See the [integrations plan](integrations-plan.md),
[ADR 0006](adr/0006-one-shot-jobs.md) (accepted 2026-11-19) and
[ADR 0007](adr/0007-feed-derived-blocking.md) (accepted).

```
feeds / TAXII / OpenCTI / MISP ─► Enricher ─► event.Fields[intel.*] ──┐
osquery results log ─► source.file + parser.osquery ─────────────────┼─► detectors ─► correlator ─► policy
warden scan (one-shot job, no network) ─► ctl socket ─► file.yara ───┘
incidents + operator verdicts ─► notifier.sighting ─► OpenCTI / MISP
```

- **Intel enrichers** (shipped: `enricher.iplist`, `enricher.warninglist`,
  `enricher.cdncheck`, `enricher.cve`) are `Enricher` modules next to
  `enricher.geoip`. The `Enricher` kind sits between parse and detect: fast,
  no I/O, and a `Runner` handles reloads. Data is downloaded by a timer
  (`warden intel update`, like `warden geoip update`): each enricher declares
  its datasets as `intel.Source`s, so a new feed is a new module. Intel is
  evidence for rules and the analyst. It never makes a ban automatic by
  itself: warninglists turn automatic bans into questions, cdncheck refuses
  bans of CDN/WAF edges, and policy rules may match `kev` ([policy.md](policy.md)).
- **One-shot jobs** are a third kind of process next to the daemon and the enforcer:
  no network, least privilege, results only over the ctl socket, never act.
- **Feed sets** (`block_set`, shipped) start in monitor, check never-touch by
  prefix overlap in both processes, are swapped atomically into nftables
  interval sets, and expire with their feed.
- **Shipped in v0.3.0:** TAXII 2.1 / OpenCTI / MISP indicators as intel list
  formats (`taxii`, `misp`; I5) and sightings out to MISP or STIX files
  (`notifier.sighting`; I6).
- **Shipped in v0.5.0:** one-shot jobs (`warden-runtime` for
  `auditor.runtime`, `warden-scan` and `warden-scan-queue` for YARA with
  yargo or a pinned `yr`; I7, E1a), `detector.filetraffic` tying YARA hits
  to web requests and `source.fswatch` queueing new files (I8). osquery
  (I9) and sightings through OpenCTI's API (I6b) are not built yet.

## Deployment model and SIEM / SOAR / EDR

See [ADR 0008](adr/0008-deployment-model-and-integrations.md) (accepted).
warden stays out of the traffic path. It changes state in datapaths that already
exist and hands conclusions to other tools.

```
                      ┌─ enforcer ─► nftables sets (kernel)
daemon ─ decisions ───┤
                      └─ decisions stream (bouncer API) ─► nginx / Traefik / Caddy / edge bouncers
daemon ─ store cursor ─► Exporters (OTLP, HTTP: HEC / Elastic / Sentinel, syslog) ─► SIEM   [OCSF]
SOAR ─ proposals:write ─► policy.Decide (by: soar:<key>, ask unless matched)
EDR  ─ findings:write ─► untrusted events ─► correlation
```

Shipped (X3): the integrations listener (`internal/integrations`,
`integrations.listen`, loopback or TLS) with scoped, hashed, rate-limited keys
and the two write routes, and the decisions stream for proxy bouncers (X1,
`GET /v1/decisions/stream`, CrowdSec LAPI v1 subset), and SIEM exporters (X2:
OCSF 1.3 over `exporter.otlp`, `exporter.http` and `exporter.syslog`, at least
once from a store outbox). Planned: opt-in raw event export (X2b, #86, v0.6).

## Planned: kernel sensor and prevention

See the [prevention plan](prevention-plan.md) and
[ADR 0009](adr/0009-in-kernel-prevention.md) (proposed). A fourth process,
`warden sensor`, loads BPF programs and holds the kernel policy; the daemon
compiles operator-promoted rule sets; the kernel applies them.

```
                ┌──── warden sensor (root, BPF caps only, no network) ────┐
syscalls ──►  BPF LSM hooks ── policy maps ◄── checks never-deny, caps, lease ◄── rule set (daemon)
(exec, mmap,    │ allow / audit / deny in-kernel                           │
 ptrace, bpf)   └── ring buffer ─► typed events ───────────────────────────┴──► daemon ─► store, backtest
daemon ─ suspicious process ─► warden scan memory (one-shot job) ─► findings ─► daemon
```

- **Same split as for bans.** The daemon proposes, the operator promotes, a
  small root process checks its own never-deny list before anything is
  enforced. The kernel only looks up decisions; it never runs a model.
- **Monitor first.** Exec and memory rules start in audit mode in the kernel
  and are backtested on stored process events before anyone promotes them.
- **Self-protection** hooks guard warden's own processes, files and BPF
  objects; lowering them takes a maintenance window signed with an operator
  key kept off the host.

## Dashboard and chat agent

See [ADR 0005](adr/0005-web-ui-and-chat-agent.md).

```
browser ──HTTP (loopback, session cookie)──▶ internal/web ──▶ control API (internal/ctl)
                                                  │                 ├─ queries, stats, approve/reject/unban
                                                  │                 ├─ /v1/stream   ◀── core.Bus (live updates)
                                                  │                 ├─ /v1/drafts   ── internal/drafts (simulate, review, load)
                                                  │                 └─ /v1/chat     ── internal/chat ──▶ module.Chat (one model call)
```

- **Live updates.** The engine publishes events, incidents, actions, audits and
  per-second rates on an in-process bus. Publishing never blocks the pipeline:
  a subscriber that falls behind is told it lagged and re-fetches.
- **Same API, two transports.** The unix socket serves the control API to
  `warden ctl` under file permissions; the web listener serves the same handler
  behind login, Host and Origin checks.
- **Types.** The dashboard's TypeScript types are generated from the Go structs
  the API serializes (`tygo.yaml`, `make gen-types`); `make check-types` fails when they drift.
- **GeoIP.** `internal/geo` optionally reads a local MaxMind-format database to
  place source addresses on a map. It is display-only and offline.
- **Chat.** `internal/chat` owns the loop: which tools exist, input validation,
  the per-message cap on proposals, the turn limit and the daily token budget.
  History is stored append-only as the provider returned it and replayed
  verbatim. Everything the agent proposes takes the path rule and analyst
  proposals take: policy decides, and `chat:` proposals always wait for the
  operator.
- **Rule drafts.** `internal/drafts` replays stored events through a candidate
  rule (windows follow event time, so the result matches what would have
  happened live) and reports what policy would decide for each proposal. An
  approved draft is attached to the running pipeline and written to
  `data_dir/rules.d/`.
- **Thin hub.** `warden hub serve` (W1–W3, shipped in v0.5.0; W1 and W2
  were already in the v0.4.0 tag; not enabled by the package) collects one
  customer's hosts. Hosts push incidents and
  actions with `exporter.http` and, with `hub.url` set (W2, off by default),
  pull shared bans, which arrive as `hub:` proposals that policy always turns
  into `ask`. The hub never connects to a host and cannot ban anything
  ([ADR 0013](adr/0013-thin-hub.md)). The hub serves the dashboard in a
  read-only fleet mode (W3). See the [hub plan](hub-plan.md).
- **Hardening fixes.** sshd and sysctl findings carry a typed fix, and
  `warden harden plan` shows the lines warden would write and changes nothing
  (F1, already in the v0.4.0 tag). Only `sudo warden harden apply` (F2), run
  by the operator, writes, with a backup, `sshd -t`, a read back and a
  self-rollback window. Both shipped in v0.5.0
  ([harden plan](harden-plan.md)). The daemon,
  the enforcer and jobs never write those files
  ([ADR 0012](adr/0012-operator-applied-hardening.md)).
- **Proactive agent and scorer.** Already in the v0.4.0 tag, verified in v0.5.0
  (`make demo-mvp` with live models), off, idle without a key or in shadow by
  default: the agent core, inbox and jobs (A1a, A1b, A2a, A2b, A3a, A4),
  `scorer.jev` in shadow (J1), `warden eval` (P2a) and the cascade (J3, off
  while `scorer.shadow` is true). A3b, A5 and J4–J6 are planned. The [agent plan](agent-plan.md)
  ([ADR 0010](adr/0010-proactive-agent.md), accepted 2026-11-19) moves the analyst and
  chat onto one `internal/agent` with code-triggered jobs that fill an
  operator inbox, with the same authority as today. The [Jev plan](jev-plan.md)
  adds a `module.Scorer` between evidence and the LLM: typed questions with
  calibrated probabilities, no IPs or raw lines in its input, and no say over
  enforcement until `warden eval` and a new ADR.
