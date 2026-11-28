# Plan: console (settings, usage and cost, and warden's own state in the dashboard)

Status: scheduled. M1–M4 are in v0.6 Coverage and posture, approved with the
[v0.6 brief](milestones/v0.6-coverage.md) on 2026-11-28; M5 (#284) is not
scheduled. See [Order and milestones](#order-and-milestones).
Issues #279–#284. Phases are marked M1…M5. H8 (warden's own state on
the System page) is planned in the [host coverage plan](host-coverage-plan.md#h8-wardens-own-state-on-the-system-page).
They build on T2 (#145, rollups), Q5 (#265, LLM accounting) and Q10 (#270,
dashboard query states).

## Question

The dashboard shows what warden saw and decided. It does not show:
- what warden is configured to do, or how to change it;
- what it processed, decided and spent per day, in tokens and an estimated
  cost;
- how much memory and CPU the daemon uses.

An operator asked for a Settings page, a Stats page, and more about the host
on the System page (2026-11-19). What can the dashboard show and change,
safely?

## Short answer

The console is read-only and computed by the daemon. It writes no config
and holds no new authority, so no ADR is needed. It ships in an order that
avoids rework:
- **M1:** the daemon's own memory, CPU, goroutines and file descriptors.
- **M2:** LLM tokens and an estimated cost per day and per model, from a
  dated price table that moves out of `internal/eval`.
- **M3:** activity per day (events, incidents, bans, decisions). It waits
  for T2's rollups instead of aggregating the raw event log on every page
  load.
- **M4:** a read-only Settings page. It shows each setting, the file it
  came from, whether a reload or a restart applies it, and a snippet to
  copy. It waits for Q10's query states.
- **M5:** the real write path, a root CLI `warden config set` that the
  Settings page links to. It is not scheduled.

Discovery of the host's services, logs and ports is already H1 and H2 (#148,
#149). Warden's own timers, data files and hub link go on the System page as
H8.

Nothing new is on by default except read-only pages, and no setting can be
changed from the browser.

## What warden has today

Checked on origin/main 5e463e4, 2026-11-19.

**Config**
- `GET /v1/config` is a hand-built map of chosen values. It skips every
  module's `config:` body, so webhook URLs and keys never reach the
  dashboard ([internal/ctl/routes.go:362,465](../internal/ctl/routes.go)).
- The daemon cannot write `/etc/warden`: `warden.service` has
  `ProtectSystem=strict` and `ReadWritePaths=/var/lib/warden /run/wardend`
  ([deploy/systemd/warden.service:29,44](../deploy/systemd/warden.service)).
- SIGHUP re-reads the config and applies the policy, then reloads the rule
  packs. Everything else needs a restart
  ([cmd/warden/main.go:270-281](../cmd/warden/main.go)).
- `Config.Layers` names the files merged.
- The merge records a source per YAML node, keyed by node, not by path
  (`Merged.origin`, [internal/config/merge.go:131,163](../internal/config/merge.go)).
- `ParseLayers` drops the merge result after decoding, and a single-layer
  config never merges, so the running daemon keeps no origins
  ([internal/config/config.go:383](../internal/config/config.go)).
- Defaults have no node, so they have no origin.

**Runtime switches**
- Runtime switches already live in the store's key-value table
  (`Store.SetState`, [internal/store/store.go:686](../internal/store/store.go)):
  - pack modes (`pack_mode:<id>@<version>`)
  - feed modes (`feed_mode:<name>@<sha>`)
  - `agent.paused`
- Keys and watches have their own tables.
- Each switch has its own place in the dashboard today: Rules, System,
  Agent, Live.

**Metrics**
- The metrics registry is hand-rolled, with about 50 counters and gauges.
  It has no Go runtime or process metrics
  ([internal/metrics/metrics.go](../internal/metrics/metrics.go)).
- Counters reset on restart.
- `Status.Counts` holds current totals only
  ([internal/store/store.go:736](../internal/store/store.go)).

**Tokens and prices**
- Tokens are stored in `chat_messages`, `agent_runs` and `decision_log`.
- `agent_runs` and `decision_log` name the model. `chat_messages` has no
  model column ([internal/store/migrations/0002_web.sql:12-23](../internal/store/migrations/0002_web.sql)).
- The token ledger reseeds today's counts from these tables at start
  (f9484e8).
- Prices exist only in `internal/eval`, as USD per million tokens, "checked
  2026-11-19" ([internal/eval/metrics.go:25-31](../internal/eval/metrics.go)):
  - `jev-1.13.0` and `jev-1.14.0`: 0.042 in, 0 out
  - `claude-opus-5-5`: 4 in, 20 out
- `Usage` adds cache reads and writes into input tokens
  ([modules/internal/claude/claude.go:110-112](../modules/internal/claude/claude.go)),
  so any cost from them is high where caching is used. Q5 (L6) splits them.

**History**
- The event chart is computed live from the `events` table, per bucket
  ([internal/store/store_web.go:50](../internal/store/store_web.go)).
- Nothing per-day is stored, and retention prunes events.
- T2 (#145) adds per-minute rollups.

**Health**
- Health items already cover scan, runtime, intel, hub, host id, platform,
  agent, rules, store, faults, export and incidents (`RegisterHealth` calls
  in `internal/core`, `internal/agent`, `internal/packs`, `cmd/warden`).
- The GeoIP files have no health item.

**Doctor**
- `warden doctor` loads the config from a file and asks the daemon for its
  health over the ctl socket ([internal/setup/doctor.go:51,436](../internal/setup/doctor.go)).
- It runs `systemctl` and `journalctl`, and probes nftables.
- So it belongs to the CLI, not to the daemon, which runs with
  `ProtectProc=invisible` ([warden.service:51](../deploy/systemd/warden.service)).

## M1: daemon process stats

- **New gauges** in `/metrics`, read in pure Go (no cgo):
  - `warden_process_resident_bytes`
  - `warden_process_heap_bytes`
  - `warden_process_goroutines`
  - `warden_process_cpu_seconds_total`
  - `warden_process_open_fds`
  - `warden_process_start_time_seconds`
- **Sources:**
  - `runtime/metrics` for the heap and goroutine figures
  - on Linux, `/proc/self/stat` and `/proc/self/fd`
  - a `!linux` stub reports only the Go runtime figures
- **Health item `process`:** `ok` with the current figures. `warn` when
  `/proc/self` cannot be read.
- **Stats page:** a new page with a Process panel showing the same figures
  and uptime. The enforcer is a separate process and is not shown. It
  stays tiny and gets no new RPC.

Failure modes: `/proc/self` cannot be read → `warden_process_read_errors_total`,
health `process: warn`, a line in failure-modes.md.

Tests: parsing of a fixture `/proc/self/stat`; the stub on macOS; the health
item on a read error.

Proof: on `make dev-live`, Stats shows a resident size within 10% of
`ps -o rss= -p <pid>`, and `curl /metrics` lists the `warden_process_*` gauges.

Files: `internal/metrics` (or a new `internal/procstat`), `internal/core/health.go`,
`web/src/pages/Stats.tsx` (new), `web/src/router.tsx`, `web/src/components/Shell.tsx`,
`docs/failure-modes.md`, `CHANGELOG.md`.

Needs nothing. Gates: none.

## M2: LLM usage and cost per day

- **A price package.** `internal/llmprice` holds the price table, moved
  from `internal/eval`, which then imports it.
  - The table carries its "checked" date, and the dashboard shows it.
  - Models match by exact ID. A model not in the table shows "no price",
    never $0.
  - There is no config key: prices are a dated table in code, listed in
    the extensibility map.
- **A model column for chat.** `chat_messages` gets a `model` column (the
  next migration), filled by `internal/chat` from the provider's answer.
  Older rows show "unknown model".
- **A usage API.** `GET /v1/stats/llm?days=N` (at most 90, default 30)
  returns, per UTC day, per consumer and per model:
  - calls
  - tokens in and out
  - the estimated cost (null when there's no price)

  The consumers are `chat`, `agent:<job>`, `analyst` and `scorer`. The data
  comes from `chat_messages`, `agent_runs` and `decision_log`. Closed days
  are cached in memory, since they don't change; today is computed on each
  request. The query has a 5-second timeout.
- **Stats page:** tokens and cost per day, per consumer and per model, plus
  today's total against `llm.daily_tokens` and `agent.daily_token_budget`.
  The Agent page's token tile uses the same numbers.
- **Until Q5 lands,** the cost is labelled "approximate: cache tokens are
  counted as input".

Failure modes: a query error or timeout → `warden_stats_errors_total{kind="llm"}`,
health `stats: warn` (it clears on the next successful query), a line in
failure-modes.md. The page shows the error.

Tests:
- sums per day, consumer and model over fixture rows, against SQL written
  by hand;
- the closed-day cache: a closed day is served from the cache and today is
  not;
- an unknown model gives a null cost;
- the migration on a v0.5 store.

Proof: on `make dev-live` with the Claude agent and Jev, the Stats page's
tokens per model for today equal the `sqlite3` sums over the three tables,
and the cost equals the tokens times the table's prices.

Files: `internal/llmprice` (new), `internal/eval`, `internal/store`
(migration, `store_chat.go`, a stats role in `roles.go`), `internal/chat`,
`internal/ctl`, `web/src/pages/{Stats,Agent}.tsx`, `web/src/api`,
`docs/extensibility-map.md`, `docs/failure-modes.md`, `CHANGELOG.md`.

Needs nothing to ship tokens. Q5 (#265) makes the cost exact. Gates:
recheck the prices and record the date checked.

## M3: activity per day

- **A trend API.** `GET /v1/stats/activity?days=N` returns, per UTC day:
  - events by kind
  - incidents by severity
  - actions by status (applied, pending, rejected, reverted)
  - decisions per decision maker and verdict
  - operator labels (right, wrong, benign, malicious)

  Events come from T2's rollups. The incident, action, decision and label
  tables are small and are counted directly, with the same closed-day
  cache and timeout as M2.
- **Stats page:**
  - one chart per series
  - the store's size and the free space in `data_dir` now (history is an
    open question)

Failure modes: as M2, with `kind="activity"`.

Tests: day buckets across a UTC midnight; the sums over T2's rollup fixture
match the raw rows.

Proof: after a `warden replay` of the sample logs, the per-day event counts
on the Stats page equal `SELECT kind, COUNT(*) … GROUP BY day`.

Files: `internal/store` (reads T2's rollups), `internal/ctl`,
`web/src/pages/Stats.tsx`, `docs/failure-modes.md`, `CHANGELOG.md`.

Needs T2 (#145). Gates: none.

## M4: read-only Settings page

- **Origins kept at load.** Loading the config keeps a map from each chosen
  path to the layer that set it (`Config.Origins`, not read from YAML).
  - A single-layer config gets its file as the origin of every value it sets.
  - A value no layer sets shows "default".
- **A settings API.** `GET /v1/settings` returns, for the values `GET
  /v1/config` already shows:
  - the value
  - the origin
  - how it applies: `reload` (policy and rule packs, with `systemctl
    reload warden`) or `restart`
  - a YAML snippet for `/etc/warden/conf.d/90-local.yaml` that sets it

  It also returns:
  - the layers in merge order
  - **"edited on disk, restart pending"**, from a SHA-256 of each layer
    taken at load and checked again on request
- **The secret rule.** Origins and snippets are built only for the chosen
  paths, never by walking the merged tree, and never for anything under a
  module's `config:`. A canary test puts a secret value in a notifier's
  `config:` and checks the response bytes do not contain it.
- **Runtime switches in one place.** The Settings page gathers what already
  changes at runtime: pack and feed modes, agent pause, watches and keys.
  It uses the existing routes, so their policy checks stay where they are.
- **No setting changes from the browser.** The page shows the snippet and
  the command. M5 is the write path.

Failure modes: a layer that can't be read again when checking for a pending
restart → `warden_settings_layer_errors_total`, health `config: warn`
("can't tell if a restart is pending"), a line in failure-modes.md.

Tests:
- origins for a merged, a single-layer and a default value;
- the apply mode for policy, rule and other keys;
- the pending flag after a layer changes;
- the secret canary.

Proof: on the dev stack, Settings shows `analyst.module` from
`tmp/dev-cfg/warden.yaml` and `scan.roots` from `conf.d/10-host.yaml`, both
"restart". After `sed -i` on `10-host.yaml`, the page says "edited on disk,
restart pending".

Files: `internal/config`, `internal/ctl` (with `configView`),
`web/src/pages/Settings.tsx` (new), `web/src/router.tsx`, `web/src/components/Shell.tsx`,
`docs/install.md`, `docs/failure-modes.md`, `CHANGELOG.md`.

Needs Q10 (#270) for the shared query states. Coordinate with H2 (#149),
which also shows config snippets: one helper writes both. Gates: none.

## M5: `warden config set` (not scheduled)

- **Commands:** `warden config set KEY VALUE` and `warden config unset KEY`,
  run as root, write `/etc/warden/conf.d/90-local.yaml`.
- **Order of steps:**
  1. keep a copy of the old file;
  2. check the result with `config.Load` on a copy of the tree;
  3. write the file;
  4. print `systemctl reload warden` or `systemctl restart warden`,
     depending on what the key needs.
- **Limits:**
  - It never restarts warden itself.
  - It refuses the "Keep hardcoded" items and anything under a module's
    `config:`.
- **Settings page:** it shows the exact `warden config set` line for each
  value.

Failure modes: none in the daemon. The command fails before writing, and
says why.

Tests: set and unset round-trips; a value that doesn't validate leaves the
file as it was; refused keys.

Proof: on the VM lab, `sudo warden config set analyst.min_severity high`
then `systemctl restart warden` makes Settings show `high` from
`90-local.yaml`.

Files: `cmd/warden`, `internal/config`, `docs/install.md`, `CHANGELOG.md`.

Needs M4. Gates: decide whether a second config writer beside `warden init
--write` needs an ADR (open question).

## Invariants

- **No writes from the daemon or the browser.** The daemon writes no
  config. Only M5's root command writes `conf.d`, and the operator runs it.
- **ADR 0005 keeps its line.** The dashboard displays and asks. It gains no
  new authority, and the runtime switches use their existing routes.
- **Keep hardcoded.** Nothing on the list becomes a setting. The price
  table is added to the list.
- **No secrets.** The settings and config views stay curated, and M4's
  canary test proves it.
- **The enforcer stays tiny.** It gets no new RPC, and its process isn't
  shown.
- **No cgo.** Process stats come from `runtime/metrics` and `/proc/self`.
- **Every failure path has a signal.** Each new one has a metric, a health
  item and a line in failure-modes.md (M1, M2, M3, M4).
- **Defaults.** No new key is turned on. `llm.prices` is deliberately not
  added.

## Alternatives considered

- **B: tighten-only runtime overrides and a daily stats table.**
  - The shape: the dashboard could change a short list of settings, stored
    like pack modes, and only toward safer values (budgets down, agent
    level down, senders off). A new `daily_stats` table would keep history.
  - Why it lost:
    - it needs an ADR for dashboard authority over config;
    - it creates two sources of truth for the config;
    - every key needs its own proof that it can only tighten;
    - its table duplicates T2's rollups.
- **C: outside tools for stats, a CLI for config.**
  - The shape: process and token counters in `/metrics`, a shipped Grafana
    dashboard, a `warden stats` CLI, and `warden config set` as root.
  - Why it lost: most small-VPS operators run no Prometheus, and cost per
    model maps badly onto counters. Its root writer is kept as M5.
- **The review's sequencing was adopted.** An independent review ranked A
  first and asked for the order used here:
  - M3 after T2, so the raw event log is not aggregated twice;
  - M2's cost marked approximate until Q5;
  - M4 after Q10;
  - H8 reusing health items instead of running doctor inside the daemon.

## Order and milestones

| Phase | Issue | What | Needs | Milestone |
|---|---|---|---|---|
| **M1** | #279 | daemon process stats, Stats page | — | v0.6 Coverage and posture |
| **M2** | #280 | LLM tokens and cost per day and model | — (Q5 #265 for exact cost) | v0.6 Coverage and posture |
| **H8** | #281 | warden's own state on System, GeoIP age | — | v0.6 Coverage and posture |
| **M3** | #282 | activity per day | T2 (#145) | v0.6 Coverage and posture, late |
| **M4** | #283 | read-only Settings page | Q10 (#270) | v0.6 Coverage and posture, late |
| **M5** | #284 | `warden config set` as root | M4 | not scheduled |

M1, M2 and H8 share no files, so they can run in parallel. M2 and M4 both
touch `web/src/router.tsx` and `Shell.tsx`, so they are best merged one
after the other.

## Open questions

- **Store growth history.** Keep a daily size sample (in T2's rollups, or a
  key-value entry)? This plan shows the current size only.
- **Who can read the stats.** Should an integration key be able to read
  them? This plan assumes the dashboard and `warden ctl` only, because
  spend is sensitive.
- **An ADR for M5.** Does a second config writer need one? This plan
  assumes no, because it works like `warden init --write`: run as root by
  the operator, and checked before writing.
