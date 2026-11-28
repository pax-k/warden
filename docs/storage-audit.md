# Storage audit: what warden keeps, what grows, what to change

Audited 2026-11-18 on `main` at `03286b0` (v0.3.0 plus the v0.4 brief). It
covers every store, file and in-memory table warden keeps: which ones it
starts with, which grow while it runs, and which cost more disk, RAM or CPU
as they grow. The fixes are phases T1–T3 (#144–#146): T1 and T3 shipped in v0.4.0
(PRs #189, #192; [v0.4 Production on RareCloud](roadmap-released.md#v04-production-on-rarecloud--released-as-v040)), T2 in
[v0.6 Coverage and posture](roadmap.md#v06-coverage-and-posture). Replanned
2026-11-19: see [MVP plan](mvp-plan.md).

Line numbers were checked against the code when this was written and
rechecked on `main` at 47fc02e. PR #156, merged after the audit, fixed several
findings; they are marked **Fixed (#156)** below. Query plans
come from `EXPLAIN QUERY PLAN` on a replayed store. The bytes per event come
from replaying `testdata/corpus/nuclei-nginx.log.gz` and `crs-attack.log.gz`
(15,884 nginx lines, 3.07 MB) into a fresh store: the result was 11.5 MB after
a WAL checkpoint.

## Summary

- **The data model is not unified.** Data sits in one SQLite file, an intel
  directory with a different format per source, mmdb files, YAML, and a few
  stray files. A good part of the SQLite data is JSON in text columns.
- **The event log is the only large thing**, at about **720 bytes per nginx
  event**, 3.7 times the raw log. With the default 7-day retention:
  - 10 requests/s is about 4.4 GB;
  - 100 requests/s is about 44 GB.
- **Six tables are never pruned:** incidents, actions, findings, audit runs,
  chat and rule drafts. The database file never gives space back. Since #156,
  closed incidents and finished actions can be pruned with the opt-in
  `pipeline.incident_retention` and `pipeline.action_retention`.
- **Event queries skip their indexes.** The filters are written so that SQLite
  cannot use `events_src_ip` or `events_kind`. Lookups by address, watches and
  dashboard charts therefore scan by time and filter each row. **Fixed
  (#156).**
- **Some drops are not counted**, which breaks the backpressure invariant:
  - detector window shedding (counted since #156);
  - the reporter queue (counted since #156);
  - live-stream lag;
  - backtest queue overflow.

## What warden starts with (bounded)

| Data | Where | Size | In RAM |
|---|---|---|---|
| Binary | `/usr/bin/warden` | about 38.5 MB | — |
| cdncheck snapshot | embedded, `modules/enricher/cdncheck/snapshot.json.gz` | 291 KB gzip, 2.5 MB JSON, 124,894 CIDRs | per-provider and merged IPSets |
| Warninglist | embedded, `modules/enricher/warninglist/lists.json` | 50 KB, 14 lists, 1,790 CIDRs | 14 IPSets |
| Built-in packs | embedded `pathprobe/pack.yaml`, `uaclass/pack.yaml` | 4.5 KB, 2.4 KB | compiled at every pack build |
| CVE path pack | `/usr/share/warden/packs/nuclei-cves.yaml` | 359 KB, 3,046 patterns | an Aho-Corasick matcher with a Go map per state, plus its own 100k-key window |
| Default rules | `/usr/share/warden/rules/*.yaml` | 28 KB | threshold windows |
| Dashboard | embedded with `-tags ui` | 1.2 MB | — |

## Downloaded, replaced whole (bounded)

All of these are written by `warden intel update` (an hourly timer) or
`warden geoip update` (monthly), atomically, as the `warden` user. The daemon
only reads them.

| Data | File | Cap | Loaded |
|---|---|---|---|
| IP lists | `intel/<name>.txt` + `.meta.json` | `max_bytes`, 32 MiB per list | one IPSet per list; a changed list is rebuilt while the old one is live (2× briefly) |
| TAXII / MISP lists | the same files | `max_bytes`; the whole collection is paged on every update, with no cursor | — |
| cdncheck refresh | `intel/cdncheck.json` + meta | 32 MiB | stored **uncompressed**, although the embedded copy is gzip ([cdncheck.go:284](../modules/enricher/cdncheck/cdncheck.go)) |
| CISA KEV | `intel/cisa-kev.json` | 32 MiB | a map |
| FIRST EPSS | `intel/first-epss.csv.gz` | 64 MiB | a sorted slice, about 300k rows × 16 B |
| Debian tracker | `intel/debian-security.zlib` | 64 MiB download, 256 MiB inflated | only during the daily audit |
| GeoIP / ASN | `geoip/*.mmdb` | 512 MiB inflated | read fully into RAM on purpose, so an in-place copy cannot crash the process ([geo.go:71](../internal/geo/geo.go)). The enricher ([geoip.go:81](../modules/enricher/geoip/geoip.go)) and the dashboard ([web.go:52](../cmd/warden/web.go)) each opened their own set, so the files were in memory twice. **Fixed (T1):** both use one shared set (`geo.Shared`) when they read the same files. |

## Written while running

### SQLite: `/var/lib/warden/warden.db`

The database runs in WAL mode with `synchronous=NORMAL`, 4 read connections
and one write connection ([store.go:63-74](../internal/store/store.go)). One
writer goroutine batches events, up to 512 every 250 ms
([store.go:164-165](../internal/store/store.go)).

| Table | Grows with | Pruned |
|---|---|---|
| `events` | every parsed line; `raw` and `fields` JSON both stored | after `pipeline.retention` (7 d), hourly, in batches since #156 ([store.go:672-674](../internal/store/store.go)) |
| `incidents` | every incident; `data` holds the signals (at most 200, [correlate.go:11](../internal/correlate/correlate.go)) and the assessment | **never** by default; closed ones after the opt-in `pipeline.incident_retention` since #156 ([store.go:681](../internal/store/store.go)) |
| `actions` | every proposal | **never** by default; finished ones after the opt-in `pipeline.action_retention` since #156 |
| `audit_runs`, `findings` | a full set of findings per audit (daily) | **never** |
| `chat_conversations`, `chat_messages` | chat use; `raw` is the provider's JSON | **never** |
| `rule_drafts` | drafts | **never** |
| `kv` | pack modes (per version), full backtest results, cursors, module baselines | never; small |
| `feed_sets` | feed list versions | after 7 d unless in use |
| `outbox` | incidents, actions and findings while exporters are configured | behind the slowest exporter, at most 7 d |
| `rule_reloads` | each pack reload | keeps the last 500 |
| `api_keys`, `watches` | operator actions | small |

The schema has no `auto_vacuum`, so pages freed by pruning are reused but the
file never shrinks.

### Other files that grow

| File | Growth |
|---|---|
| `notifier.sighting` `stix-file` target | Append-only JSONL, with no size cap or rotation ([sighting.go:229](../modules/notifier/sighting/sighting.go)). |
| `intel/`, `geoip/` | Files for sources removed from config are never deleted. |
| `/etc/warden/warden.yaml.bak-*` | One per `warden init --force`, never pruned. |
| `data_dir/rules.d/*.yaml` | One file per approved draft, removed on retire. |
| Logs | JSON to stderr, so into the journal. journald's own limits apply. |

The enforcer persists nothing. After a reboot it is rebuilt from `actions`
and `feed_sets`.

## Bytes per event

Replaying 15,884 nginx lines gave the following:

| Part | Bytes | Per event |
|---|---|---|
| `raw` | 3,058,318 | 193 |
| `fields` JSON | 4,326,594 | 272 |
| id, source, kind, src_ip, user | 857,956 | 54 |
| Indexes (PK, time, src_ip+time, kind+time) | 1,949,696 | 123 |
| Database file | 11,489,280 | 723 |

The fields JSON is larger than the raw line it was parsed from, because it
repeats the user agent, the URI, the referer and the path. Each row also
writes four index entries. The ULID primary key and the address are both
stored as text.

## Is the data model unified?

No. There are five families, each with its own format, writer and reload:

1. **SQLite**, partly relational. Incidents, signals and assessments share one
   JSON blob, and `kv` holds unrelated JSON values.
2. **The intel directory**, with a different format per source (plain text,
   JSON, gzip CSV, zlib, uncompressed cdncheck JSON) and a `.meta.json` each.
3. **mmdb** files for GeoIP.
4. **YAML**: config, rules and packs. Approved drafts are kept both in
   `rule_drafts` and as files.
5. **Loose files**: the sightings JSONL, `warden.env` and the config backups.

In memory, every source has its own reload loop:
- iplist, cdncheck and geoip check every 5 min, and cve every 10 min.
- Feed sync runs every 5 min and re-parses every block_set list file without
  caching ([feeds.go:217](../internal/core/feeds.go)).

## What gets slower as data grows

Each finding was checked in the code. The query plans were checked on the
replayed store.

1. **Event filters defeat the indexes.** `eventWhere` always wrote
   `(?='' OR src_ip=?) AND (?='' OR kind=?) …`. SQLite plans this as a range
   scan of `events_time` that filters every row. With `src_ip=?` written only
   when it is set, the same query uses `events_src_ip`. Affected:
   - `/v1/ips/{addr}`: no start time, so the whole table;
   - watches: up to 20, each counted every minute, and again every 30 s
     while the dashboard is open;
   - chat tools, which look back up to 30 days;
   - dashboard charts and top sources;
   - `/v1/events`, whose default start time is 0.

   **Fixed (#156):** `eventWhere` writes only the filters that are set
   ([store.go:268](../internal/store/store.go)).
2. **`SourceCounts` scans every retained event.** It runs every 5 min while any
   feed is in monitor mode. The plan is `SCAN events USING COVERING INDEX
   events_src_ip`, which ignores its time bound. **Fixed (#156):** it reads
   through `events_time` ([store_feeds.go:65-67](../internal/store/store_feeds.go)).
3. **`/v1/status` counts everything.** The dashboard polls it every 15 s, and
   each call runs `COUNT(*)` over `events` plus a scan of `incidents` for
   `state='open'`, which has no index
   ([store.go:723,728](../internal/store/store.go)). Since #156 the
   full-table totals are cached for 30 s; the `state='open'` scan still runs
   on every call.
4. **JSON and full decodes:**
   - `RuleHits` runs `json_each` over every signal of a week of incidents
     ([store_web.go:144](../internal/store/store_web.go)).
   - Evidence decodes up to 1,000 past incidents only to count them
     ([evidence.go:211](../internal/evidence/evidence.go)).
   - `PastIncidents` walks incidents from time zero
     ([store.go:392](../internal/store/store.go)).
   - `ChatTokensSince` has no index on `created`
     ([store_chat.go:146](../internal/store/store_chat.go)).

   **Fixed (T1):** evidence counts past incidents in SQL
   (`CountPastIncidents`), and `incidents(state)` and
   `chat_messages(created)` have indexes.
5. **Every signal rewrites its incident.** `onSignal` saves the whole incident
   JSON (up to 200 signals) on the pipeline goroutine under the engine lock
   ([engine.go:467](../internal/core/engine.go)). It adds a second copy to the
   outbox when exporters are configured. **Fixed (#156):** repeat signals
   within a second are coalesced into one write
   ([engine.go:544-555](../internal/core/engine.go)), and the outbox keeps only
   an incident's latest unsent copy.
6. **Detector windows have a CPU cliff.** A window that reaches its 100k-key
   cap sweeps every key on every following event, and drops new keys without
   counting them. A distributed spray is exactly what fills it. **Fixed
   (#156):** a full map is swept at most once per `window/16` (at least 1 s),
   and shed keys are counted as `warden_detector_keys_shed_total`
   ([window.go:63,104-117](../modules/detector/internal/window/window.go)).
7. **Feed sync** re-parses each list and splits it around never-touch and the
   warninglist every 5 min. The enforcer repeats the split on each apply.
   **Fixed (T1):** the daemon caches each list's split by its content hash
   and the cut (64 ms to 0.1 ms for an unchanged 100k-prefix list). The
   enforcer's own split stays.
8. **Backtests and draft simulations** replay up to 2M events or 20 s over 7
   days, or up to 90 days through the API. A pack's backtest runs again only
   when its hash changes.

### Drops that nothing counts

The [backpressure invariant](milestone-blueprint.md#invariants-every-phase-keeps)
says to drop and count. These drop and do not count:

| Where | What happens |
|---|---|
| `window.Windows` and threshold temporal state | New keys at the cap are shed. **Fixed (#156):** counted as `warden_detector_keys_shed_total`. |
| pathprobe's `answered` map | Soft cap of 10k, which can be exceeded. **Fixed (#156):** a hard cap of 50k; new pairs past it are shed and counted. |
| The reporter | Counted drops in a field nothing read. **Fixed (#156):** exported as `warden_reports_dropped_total` ([report.go:59](../internal/report/report.go), [engine.go:238](../internal/core/engine.go)). |
| Live-stream clients | Updates lost while a client is marked lagged. **Fixed (T1):** counted as `warden_live_updates_lost_total`. |
| The backtest queue | Overflow waits for the next reload. **Fixed (T1):** counted as `warden_backtests_deferred_total`. |

## Where each kind of data should live

| Data | Home | Why |
|---|---|---|
| Events (hot, high volume, short-lived) | **Its own SQLite file**, `events.db` | Pruning and vacuuming the log never touches bans, incidents or keys. Backups of the durable state stay small. G5's `store.Events` role makes it a wiring change. |
| Raw lines | `events.db`, with their own shorter retention | They are the bulk of the bytes and may contain personal data (X2b). Typed fields carry what detection needs. |
| Aggregates (per-minute counts) | `events.db` rollup tables | Charts and long-range history without keeping raw events. P1 needs the same series. |
| Incidents, signals, actions, decision log, labels, agent runs | `warden.db`, as real tables | Signals appended per row; assessments in P0c's decision log. |
| Module state, cursors, modes | `warden.db` `kv` | Small. Backtest results could get their own table. |
| Intel lists, KEV, EPSS, cdncheck, the Debian tracker | **Files**, as now | They are written by a separate timer process; making that a second writer to `warden.db` would add lock contention. G2 should still give them one meta format and compression. |
| GeoIP | mmdb files, loaded once | A binary format built for this. |
| Config, rules, packs | YAML | Operator-edited and kept in git. |

No other engine: every embedded columnar option needs cgo, which
[ADR 0003](adr/0003-no-cgo.md) rules out. SQLite (modernc) with the changes
below covers the load.

## Phases

### T1: store fast paths and counted drops

Issue #144, shipped in v0.4.0 (PR #189). Behaviour-neutral. #156 already did the
`eventWhere`, `SourceCounts`, `Counts()` and window-sweep items, and counts
window, pathprobe and reporter drops.

- `eventWhere` writes only the filters that are set, with plan tests.
- `SourceCounts` reads only its window.
- `Counts()` is cached briefly.
- Indexes on `incidents(state)` and `chat_messages(created)`.
- Evidence counts past incidents with SQL.
- One GeoIP set for the enricher and the dashboard.
- Feed sync caches parsed lists by meta hash.
- Windows sweep at most once per interval when full.
- Every drop in the table above is counted, with health items and
  failure-modes rows.
- A store-size metric and a free-space health item.

### T2: event log layout

Issue #145, v0.6 (after G5, G1 and T1). Order in v0.6: Q14 (#274) rewrites
the migration runner first, then T2 adds its migration, then Q16 (#276)
moves action and incident writes off the engine lock on top of T2's layout.

- `events.db` behind `store.Events`. An upgrade from v0.5.0 keeps existing
  events, incidents and bans.
- `pipeline.raw_retention`, defaulting to `pipeline.retention`, so nothing
  changes until the operator sets it.
- G1's well-known fields as columns, and the address as a 16-byte blob.
- An `incident_signals` table.
- Per-minute rollups.
- The target is to report bytes per event before and after on the same corpus.
  The baseline is 723 B: the 11,489,280-byte database file in
  [Bytes per event](#bytes-per-event) divided by 15,884 events, measured on
  2026-11-18 at `03286b0` (v0.3.0). Issue #145 rounds it to 720 B. T2
  measures the "before" again on v0.5.0, since nothing has re-measured it
  since v0.3.0.

### T3: retention and disk

Issue #146, shipped in v0.4.0 (PR #192), before T2, which touches the same files. #156 already added batched
prunes (no WAL checkpoint yet) and opt-in retention for closed incidents and
finished actions (`pipeline.incident_retention`, `pipeline.action_retention`).

- `store.retention` per table. It is **off by default**: nothing is deleted
  until the operator sets a window. A health item fires once the store passes
  `store.warn_bytes`. Rows behind an active ban or a referenced incident are
  never deleted.
- Batched prunes and a WAL checkpoint after each.
- `auto_vacuum=INCREMENTAL` for new stores, and `warden store vacuum` for
  existing ones.
- Sightings file rotation.
- The decision log (`decision_log`, `decision_labels`, P0c) is not pruned
  yet: one row per analyst call, bounded by `analyst.daily_budget`. T3
  decides whether `store.retention` covers it; labels are eval data, so a
  window for them should be long or off.
- `warden doctor` lists orphaned intel, geoip and temp files.
- cdncheck's refreshed copy stored gzip.

**Done (T3):** as listed, with these choices. `store.retention` folds in
`pipeline.incident_retention` / `action_retention` (aliases for v0.4) and
every window defaults to 0; `warden init` writes suggested windows as
comments only (operator, 2026-11-19). `store.retention.decisions` prunes
decision-log rows without a label; labels are never pruned. Approved drafts
are kept (a live rule follows their mode). New stores are created with
`auto_vacuum=INCREMENTAL` through a VACUUM of the empty file, since the WAL
pragma has already written the header. On a store with 90 days of
incidents, a 30-day window took it from 5.4 MiB to 2.0 MiB.

## Open questions

- **Rollup granularity.** Per-minute rollups by (kind, service) are cheap.
  Per-source rollups have attacker-controlled cardinality, so they need a
  top-N or hourly bound.
- **Retention defaults.** Off by default follows the safe-defaults rule. The
  question is whether `warden init` should propose windows, for example 90
  days for incidents and 30 days for chat.
- **Event log migration.** Copy the old `events` rows into `events.db` on
  upgrade, or read both until the old rows age out?
