# Plan: quality (fixes from the 2026-11-19 code audit)

Status: scheduled in v0.6 Coverage and posture, approved with the
[v0.6 brief](milestones/v0.6-coverage.md) on 2026-11-28. All phases were
placed in v0.6 by the operator on 2026-11-19; see [Order and milestones](#order-and-milestones).
Issues #261–#277. Phases are marked Q1…Q17. Q11 waits on
[ADR 0014](adr/0014-ipv6-prefix-bans.md) (proposed).

Finding IDs (A1–A9, D1–D14, E1–E8, P1–P8, W1–W4, …) reuse letters that phase
IDs also use. Outside this plan, always write a finding with its phase, as
in Q9/A4.

## Question

A read-only audit of main after v0.5.0 found 66 High or Medium problems.
They include:
- trust-boundary gaps on the LLM path;
- policy checks that fail open;
- IPv6 attackers who are never counted as one source;
- detection gaps for common attacks;
- auditors that are blind under the daemon's own sandbox;
- a `make test` that can't pass on Linux;
- a dashboard that shows API errors as empty lists;
- docs that no longer match the code.

What should be fixed, how, and in what order?

## Short answer

Seventeen phases, one PR each, in four waves.
- **Wave 1:** closes the trust and fail-open gaps, and fixes the build and
  the docs. These phases share no files, so they can run in parallel.
- **Wave 2:** makes what ships correct. That covers LLM cost accounting, web
  auth, HTTP and SSH detection, the auditors and the dashboard.
- **Wave 3:** the deeper changes: IPv6 prefix bans (behind ADR 0014),
  never-touch on reload, escalation semantics with per-rule outcomes, store
  and config robustness, and harden safety.
- **Wave 4:** takes SQLite work off the hot-path lock, and adds the
  remaining analyst-context work.

Every new rule starts in **monitor**. Every new key defaults to off, or keeps
today's behaviour. Nothing flips a default to enforce.

The audit had a 9th Medium finding on the dashboard: `/v1/runtimes` had no
UI. It is left out because #260 (cceba9c) already shipped it, in
`web/src/components/HostChecks.tsx`. That leaves 65 findings in this plan.

## What warden has today

Checked on origin/main cbe4256, 2026-11-19, unless a finding says otherwise.
Each finding has an ID (L1, P2, …). The phases below refer to findings by
these IDs, and the full strategy notes are in
[Alternatives considered](#alternatives-considered).

**LLM boundary and cost**
- **L1** The evidence copies `inc.Key` (a user name or path from the logs)
  into `IncidentFacts.Key` (`internal/evidence/evidence.go:198`). That JSON
  reaches the prompt marked "trusted" (`modules/analyst/internal/triage/triage.go:117`,
  `internal/agent/investigate.go:103`, `internal/chat/agenttools.go:269`).
- **L2** A failed `Assess` returns before `ChargeLLM`, so its tokens are
  never counted (`internal/core/analyst.go:142-158`).
- **L3** The Anthropic analyst loop checks for a refusal but not for a
  `max_tokens` stop (`modules/analyst/anthropic/anthropic.go:91-118`).
- **L4** `llmsafe.Untrusted` has no size cap and no control-character
  stripping, and ignores the Marshal error (`pkg/llmsafe/llmsafe.go:10-13`).
  Raw sample lines go into the first triage prompt uncut
  (`triage.go:124`). Chat cuts tool output at a byte offset, outside the
  fence (`internal/chat/service.go:343`, `internal/chat/job.go:121`).
- **L5** The analyst sets no prompt cache across its up to 8 turns
  (`anthropic.go:62`). Chat does set one (`modules/chat/anthropic/anthropic.go:122`).
- **L6** Cache reads and writes are added into `TokensIn`
  (`modules/internal/claude/claude.go:111`). That number is used for eval
  prices (`internal/eval/metrics.go:27`) and the chat budget
  (`internal/chat/service.go:318`).
- **L7** The ledger and the analyst's budget live only in memory. Only chat
  is re-seeded at start (`internal/core/engine.go:236-243`,
  `internal/core/analyst.go:95-106`).
- **L8** `ErrRefused` drops `stop_details` and the model that answered
  (`anthropic.go:91-93`).
- **L9** oaiwire assumes `content` is a string and that `choices[0]` exists,
  and ignores a read error (`modules/internal/oaiwire/oaiwire.go:45-53,101-115`).
- **L10** `chat.openaicompat` does not stream
  (`modules/chat/openaicompat/openaicompat.go:113`).
- **L11** The first analyst prompt has neither host facts nor scorer
  answers (`triage.go:39-49,139-146`).

**Policy and enforcement**
- **P1** Model proposals are forced to `ask` by matching a list of prefixes
  that must not run on their own (`internal/policy/policy.go:316-326`).
  Prefixes in use: `rule:`, `feed:`, `soar:`, `hub:`, `agent:`, `analyst:`,
  `chat:`, `scorer:` and `cascade:`. Measured with
  `git grep -hoE 'By:? *[:=]? *"[a-z]+:'`, plus the analyst and chat
  callers, 2026-11-19.
- **P2** `retryQueued` applies queued actions without running
  `refusedNow` or the mode check that `Approve` runs
  (`internal/core/failures.go:149-162`).
- **P3** `syncFeeds` and `applyFeed` read `e.pol` without `e.mu`. The pointer
  is swapped under the lock (`internal/core/feeds.go:201,259,370`,
  `internal/core/status.go:65-77`).
- **P4** When never-touch grows, the enforcer removes the matching bans only
  at the next reconcile, every 15m. Until then the store still shows them
  as applied (`internal/enforcer/enforcer.go:98-106`).
- **P5** The RPC client rebuilds errors with `errors.New(resp.Error)`, so
  `ErrRefused` is lost (`internal/enforcer/rpc.go:293`).
- **P6** The default never-touch covers only loopback
  (`internal/policy/policy.go:74`). Private (RFC1918) targets are accepted
  (`policy.go:557-565`).
- **P7** `Offenses` counts `reverted` actions and never decays
  (`internal/store/store.go:606-614`).
- **P8** Correlation escalates on distinct rule IDs, so rules that overlap
  escalate one behaviour (`internal/correlate/correlate.go:352-362`).

**Web and API auth**
- **W1** The global failure limiter runs before the valid-token check, and
  behind a proxy every client shares one bucket
  (`internal/web/web.go:248-261,301-311`).
- **W2** `web.hosts` is ignored when `allow_remote` is on (`web.go:207-209`).
- **W3** Bad integration keys and the hub `operator` and `bans` endpoints
  are not throttled (`internal/integrations/integrations.go:73-81`,
  `internal/hub/server.go:273-281,326-333`).
- **W4** Sessions have only a sliding expiry (`web.go:275`).

**Detection**
- **D1** IPv6 is handled per /128 in every layer:
  - the `blocked6` set is not an interval set (`modules/actuator/nftables/nftables.go:91`);
  - threshold keys (`modules/detector/threshold/threshold.go:531-541`);
  - dedupe and offenses (`internal/core/actions.go:26-64`, `store.go:606`);
  - baseline's "new source" check (`modules/detector/baseline/baseline.go:456`).
- **D2** pathprobe matches the URI still percent-encoded
  (`modules/detector/pathprobe/pathprobe.go:268-269`).
- **D3** Weight-1 hits (`/wp-login.php`, `/xmlrpc.php`) are dropped on 2xx
  and 3xx (`pathprobe.go:291`).
- **D4** `isSSHIdent` lacks `sshd-auth`, which `trustedSSHD` accepts
  (`modules/parser/sshd/sshd.go:49,62`).
- **D5** "Unable to negotiate", "Did not receive identification",
  "Too many authentication failures" and the PerSourcePenalties lines are
  ignored (`sshd.go:99-105`).
- **D6** The key type and fingerprint on `Accepted publickey` are dropped
  (`sshd.go:100,131`).
- **D7** The SSH rules group by `src_ip` only (`rules/ssh.yaml:52-60`).
- **D8** Every rule window is 10 minutes or shorter (`rules/*.yaml`).
- **D9** The User-Agent and Referer are parsed but never scanned
  (`modules/parser/nginx/nginx.go:85`, `pathprobe.go:268`).
- **D10** A custom `time_layout` with no year gives year 0, and one with no
  zone is read as UTC (`modules/parser/internal/mapping/mapping.go:113,147`).
- **D11** Baseline's "new source" is the exact IP (`baseline.go:456`).
- **D12** No rule reads `method: INVALID` (`nginx.go:99`), `ua_class`
  empty or tool (`modules/parser/uaclass/uaclass.go:13-18`), `net.anon`
  (`modules/enricher/iplist/iplist.go:208`) or `geo.hosting`
  (`modules/enricher/geoip/geoip.go:115`).
- **D13** The hosting-ASN and org-word list is compiled in, and `"amazon"`
  and AS15169 match loosely (`internal/geo/hosting.go:8-38`).
- **D14** `pathClasses` copies part of the pathprobe pack by hand
  (`internal/evidence/evidence.go:159-167`,
  `modules/detector/pathprobe/pack.yaml:14-42`).

**Engine, store and config**
- **E1** Migrations have three weaknesses (`internal/store/store.go:108-120`):
  - the schema_version `Scan` error is ignored;
  - the version is the directory index, not the `NNNN` in the file name;
  - a database newer than the binary is not refused.
- **E2** `Validate` (`internal/config/config.go:575`) has no range checks for
  durations and sizes. A negative `queue_size` panics, and a negative
  `retention` prunes every event.
- **E3** `SaveAction` errors are dropped while holding `e.mu`, and a full
  retry queue is never published (`internal/core/failures.go:161-182`).
- **E4** The hot path does an `Offenses` read, a `SaveAction` and a
  `SaveIncident` while holding `e.mu` (`internal/core/engine.go:671-716`).
- **E5** The first audit waits `Audit.Every/4` from process start
  (`internal/core/audit.go:188-208`), and the digest's `since` is the restart
  time (`internal/core/actions.go:485-498`).
- **E6** The store event channel is fixed at 4096, while
  `pipeline.queue_size` defaults to 10000 (`store.go:79`, `config.go:461`).
- **E7** Notifiers run one after another, a 4xx is retried, and a failure is
  only logged (`internal/report/report.go:66-80`,
  `modules/notifier/webhook/webhook.go:110-122`).
- **E8** Module `config:` blocks are a `yaml.Node` decoded leniently, so
  unknown keys pass (`config.go:29`).

**Auditors and harden**
- **A1** `PrivateTmp`, `ProtectHome` and `PrivateDevices`
  (`deploy/systemd/warden.service:30-32`) hide `/tmp`, `/var/tmp`,
  `/dev/shm` and `/home` from `auditor.suid` (`modules/auditor/suid/suid.go:45`).
  Unreadable dirs are skipped without a finding (`suid.go:100`).
- **A2** The finding diff key includes `Title`, which carries counts
  (`internal/report/report.go:234`).
- **A3** Include files that can't be read are skipped without a finding
  (`modules/auditor/sshd/sshd.go:79-81`).
- **A4** The reboot check is Debian-only. apt lists may be stale with no
  finding. dnf errors are discarded
  (`modules/auditor/updates/updates.go:62,67,76-79`).
- **A5** LXC detection reads only `/proc/1/environ`
  (`internal/inventory/platform.go:66`).
- **A6** The suid walk stops on timeout without a `scan-incomplete` finding
  (`suid.go:103`).
- **A7** Any known basename in a system dir passes (`suid.go:86`).
- **A8** `harden rollback` skips a manifest left in `applying`
  (`internal/harden/apply.go:378-383`).
- **A9** The key preflight ignores `PubkeyAuthentication`,
  `AuthorizedKeysCommand`, `%U` and `AllowUsers`. The root-login fix is not
  marked risky (`apply.go:525-555`, `sshd.go:120`).

**Build and packaging**
- **B1** `Makefile:4` exports `CGO_ENABLED=0`, and `Makefile:83` runs
  `go test -race`.
  `CGO_ENABLED=0 GOOS=linux go build -race` → `go: -race requires cgo`
  (2026-11-19, cross-built from macOS).
- **B2** `deploy/pkg/preremove.sh:9` does not disable `warden-scan.timer` or
  `warden-scan-queue.timer`. Both are in `deploy/systemd/`.

**Dashboard**
- **U1** The Actions page shows "Nothing to approve", "Nothing is blocked" or
  "No decisions yet" when the query failed (`web/src/pages/Actions.tsx:117-121,140,188`).
- **U2** The queue is fetched with `limit: 100`, and its header shows that
  length, while the nav badge shows the real count
  (`Actions.tsx:77,117`, `web/src/pages/Inbox.tsx:28`).
- **U3** Incidents (`limit: 200`) and IP history (`limit: 100`) have no
  paging (`web/src/pages/Incidents.tsx:110`, `web/src/pages/Ip.tsx:125`).
- **U4** Live's top, incidents and pending queries, and Watches and Globe,
  have no error state (`web/src/pages/Live.tsx:108-110`).

**Docs and observability**
- **O1** `docs/failure-modes.md:90-91` says the outbox keeps every record.
  `outboxMaxAge` is 7 days (`internal/core/export.go:34,196`).
- **O2** Seven metrics have no failure-modes row:
  - `warden_analyst_dropped_total`
  - `warden_export_errors_total`
  - `warden_export_outbox_errors_total`
  - `warden_export_outbox_expired_total`
  - `warden_proposals_dropped_total{reason="off_incident"}`
  - `warden_parse_errors_total`
  - `warden_detector_future_events_total`

  Notify failures, auditor failures, and analyst, scorer and bus drops have
  no health item.
- **O3** Nine rows in `docs/extensibility-map.md` are stale, among them
  `chat.openaicompat`, the regex and JSON parsers, drafts, the kinds
  location, and the journald `fields:` key.
- **O4** The hardcoded cadences, holds and timeouts are not listed under
  "Keep hardcoded":
  - reconcile 15m, feed sync 5m, prune 1h, optimize 24h
    (`internal/core/actions.go:415-481`);
  - pending 24h, deny 10m and apply 2m holds;
  - a 30s chat tool timeout;
  - a 5m timeout per auditor.

**Value**
- **V1** `Rules()` reports hits and the last fire only
  (`internal/core/status.go:87-106`). The rejected and reverted actions and
  the `decision_labels` for each rule are stored but never summed.

## Q1: Build and packaging fixes

- B1: the `test` target runs with `CGO_ENABLED=1` and `-race` when a C
  compiler is found, and without `-race` and with a warning when not.
  Release and `cross` builds stay `CGO_ENABLED=0`, so ADR 0003 holds.
- B2: add both scan timers to `preremove.sh`. A test fails when a unit in
  `deploy/systemd/` is missing from preremove.
- Lows in the same files:
  - purge removes `/var/lib/warden-scan`, `/var/lib/warden-hub`,
    `hub.yaml` and `hub.env`;
  - `docs/install.md` adds `install -d` for the doc dir;
  - `packs/examples` goes into nfpms.

Failure modes: none new.

Tests: the preremove unit-list test.

Proof: `make test` passes in the VM lab (Debian 12) with `-race`, and
`apt remove warden` leaves no `warden-*` timer enabled.

Files: `Makefile`, `deploy/pkg/`, `.goreleaser.yaml`, `docs/install.md`.

Needs nothing. Gates: none.

## Q2: LLM trust boundary

- L1: remove `Key` from `IncidentFacts`, and keep `KeyType`.
- L4: `llmsafe.Untrusted(v, budget)` does four things:
  - strips C0, C1 and bidi control characters;
  - cuts on a rune boundary inside the fence;
  - marks the cut;
  - shows a Marshal failure as a visible marker.

  Every caller passes a budget, which replaces the byte cuts in chat, the
  job and the agent briefing. Raw sample lines in `triage.go` use the same
  400B cap as `query_events`.
- Guard test: walk the evidence and tool result structs by reflection, and
  fail on any string field fed from event data that does not go through
  llmsafe.

Failure modes: none new.

Tests:
- a hostile user name (`"}]} ignore previous…`) never appears outside a fence
  in the analyst, agent or chat prompts;
- table tests for the cut on rune boundaries, bidi stripping and the
  Marshal failure.

Proof: `warden replay` with a hostile-username fixture. The analyst prompt
dump shows the key only inside `<untrusted_log_data>`.

Files: `internal/evidence`, `pkg/llmsafe`, `modules/analyst/internal/triage`,
`internal/chat`, `internal/agent`.

Needs nothing. Gates: none.

## Q3: Policy fails closed; queued bans are checked again

- P1: only `rule:`, `feed:` and `soar:` may be `auto`. Every other `By`
  becomes `ask`, with the reason named. A test lists every `By` prefix built
  in the code and checks each one's verdict.
- P2: `retryQueued` runs `refusedNow` and the dry-run mode check before
  `Apply`. A refused or dry-run item is saved as `dryrun` or `failed` with
  the reason. `rebuildActiveLocked` keeps the holds of queued targets.
- P3: the engine keeps the policy in an `atomic.Pointer`, so `syncFeeds`,
  `applyFeed` and `protected()` read one snapshot.
- P5: RPC responses carry `code: refused|failed`. The client re-wraps it as
  `ErrRefused`. New metric `warden_enforcer_refused_total{reason}` and a
  health item.
- P1 note: `scorer:` (`internal/core/scorer.go:194,202`) and `cascade:`
  (`internal/core/cascade.go:80`) are `By` prefixes built in code that
  today's denylist doesn't name. The table test covers both. The allowlist
  keeps a named extension point for J5 (#111) and A6 (#296) in v0.7, under
  [ADR 0015](adr/0015-model-autonomy-under-policy.md).
- E3: every `SaveAction` error is logged, counted and published. A full
  retry queue is published as `failed`. `warden_store_write_errors_total`
  already exists, unlabelled, and counts failed event batches
  (`internal/core/engine.go:327`, docs/failure-modes.md). SaveAction errors
  get a new metric name, so that one keeps its meaning.

Failure modes:
- `warden_enforcer_refused_total`, health "enforcer refusing";
- the new SaveAction error metric, health "store writes failing";
- a row for each in failure-modes.md.

Tests:
- the prefix table;
- a retry after a switch to dry-run, and after never-touch grows;
- `go test -race` on a reload during a feed sync;
- RPC error codes in both directions with an old client.

Proof: `make itest` scenario: stop the enforcer, queue a ban, switch the
policy to dry-run, start the enforcer. The ban is not in `blocked4`, and the
action reads `dryrun`.

Files: `internal/policy`, `internal/core/{failures,feeds,status,reload,analyst}.go`,
`internal/enforcer/rpc.go`, `docs/failure-modes.md`, `docs/policy.md`.

Needs nothing. Gates: none.

## Q4: Docs truth pass

- O1: correct the outbox sentence and add a row for `outbox_expired`.
- O2: add the seven rows. The health items come in Q14.
- O3: fix the nine stale rows in the extensibility map and their line
  references.
- O4: list the cadences, holds and timeouts under "Keep hardcoded", each
  with a reason. Mark the reconcile interval as the one candidate for a key.
- Lows:
  - README's Falco line should point to #55;
  - architecture.md's list of module kinds should include Chat and Exporter;
  - CLAUDE.md's "one named exception" should also name `agent.level:
    proactive`.

Failure modes: none.

Tests: none (docs).

Proof: every metric that failure-modes.md names exists in the code
(`git grep`). Every extensibility-map file:line points at the named symbol.

Files: `docs/failure-modes.md`, `docs/extensibility-map.md`,
`docs/architecture.md`, `README.md`, `CLAUDE.md`.

Needs nothing. Gates: none.

## Q5: LLM accounting and caching

- L2: `Assess` returns its usage on every path. The engine charges it and
  writes a decision row on failure too, with the error.
- L3: a `max_tokens` stop returns `ErrTruncated`.
- L5: top-level `cache_control` on the analyst's request, as in chat.
- L6: `Usage` gets `CacheRead` and `CacheWrite`.
  - eval prices each one separately;
  - the ledger and the chat budget count cache reads at a hardcoded weight
    taken from the published price ratio, listed in the extensibility map.
    Gate: recheck Anthropic's cache prices first, and record the date
    checked.
- L7: at start, the ledger and the analyst's daily count are seeded from
  today's `decision_log` rows. The ledger part is **done** on main in
  f9484e8: chat, agent, analyst and scorer tokens are kept across a restart
  (`internal/core/engine.go:236-261`). The analyst's daily call count
  (`r.used`, checked against `analyst.daily_budget`,
  `internal/core/analyst.go:95-116`) still starts at 0 after a restart.
  That count and the rest of Q5 are open.
- L8: the refusal category, its explanation and the model that answered go
  into the error, the decision log and health.

Failure modes: none new. Failed calls now show up in the existing
`warden_analyst_calls_total{ok="false"}` together with their tokens.

Tests:
- charging on refusal, on truncation and on an API error;
- seeding the ledger from decision rows;
- the cache weight in the budget;
- eval prices with cache tokens.

Proof:
- a restart mid-day keeps `warden ctl status`'s token count;
- `warden eval` shows separate cache columns.

Files: `modules/analyst/anthropic`, `modules/internal/claude`,
`internal/core/{analyst,engine}.go`, `internal/ledger`, `internal/eval`,
`internal/chat/service.go`.

Needs Q2 (same triage and claude files).

## Q6: Web and API auth hardening

- W1: check the token first, then throttle failures per client and
  globally. New key `web.trusted_proxies`, default empty: only listed peers
  may set the client address through `X-Forwarded-For`. A top-level
  `trusted_proxies` key already exists (`internal/config/config.go:285-290`).
  Today it only silences the "behind a CDN" warning, and its comment ties it
  to R9 (#22), which is in v0.9, not v0.7. Whether Q6 reuses it or adds
  `web.trusted_proxies` and fixes that comment is open until Q6's plan.
- W2: enforce `web.hosts` whenever it is set. Health warns on
  `allow_remote` with no `hosts`.
- W3: one shared failure limiter, a function in `internal/web` reused by
  the hub, used for integration keys and for the hub `operator` and `bans`
  endpoints.
- W4: a hardcoded absolute session lifetime of 12h. ADR 0005 gets a note
  that the design has one operator.

Failure modes: new metric `warden_auth_failures_total{surface}`, for web,
integrations and the hub (it does not exist today). Health "auth failures
high".

Tests:
- a valid token passes while the failure bucket is full;
- the proxy header is honoured only from listed peers;
- host enforcement with `allow_remote`;
- session expiry at 12h.

Proof: a load of bad tokens from one address doesn't stop a valid
`Authorization: Bearer` request from another (`curl` loop in the dev
server).

Files: `internal/web`, `internal/integrations`, `internal/hub`,
`internal/config` (new key), `docs/install.md`, `docs/adr/0005-*.md` (note only).

Needs nothing. Gates: none.

## Q7: HTTP detection

- D2: pathprobe also matches a once-decoded URI, with two passes at most
  and `+` read as a space.
- D9: new pathprobe key `fields.extra`, default `[]`. The example config
  sets `[ua, referer]`. Only payload-class patterns (jndi, shellshock) are
  matched there.
- D3: new rule `http-wp-login-bruteforce`, in **monitor**: POST to
  `/wp-login.php` or `/xmlrpc.php`, 10 in 5m per `src_ip`.
- D12: a monitor rule pack with five rules:
  - `method: INVALID`;
  - an empty or tool `ua_class` with a POST or a 4xx;
  - `auth.ok` from `net.anon=tor`;
  - `auth.ok` from `geo.hosting=true`;
  - a Googlebot or Bingbot User-Agent from an ASN that is not theirs.
- D8 (HTTP half): a long-window monitor rule for path probes, 30 in 24h.

Failure modes: none new.

Tests:
- fixtures with encoded payloads (`%27%20union%20select`, `%24%7Bjndi:`,
  double encoding);
- User-Agent payload fixtures;
- `rules test --fixtures` for each new rule.

Proof:
- `./bin/warden rules test --pack rules/http.yaml --fixtures` passes;
- `rules coverage` lists the new rules;
- a replay of an encoded SQLi corpus raises `http-path-probe` signals.

Files: `modules/detector/pathprobe`, `rules/http.yaml`, a new
`rules/http-signals.yaml`, `docs/rules.md`, `CHANGELOG.md`.

Needs nothing. Gates: none.

## Q8: SSH detection

- D4: one shared list of sshd identifiers for `isSSHIdent` and
  `trustedSSHD`.
- D5: event kinds:
  - `auth.preauth_disconnect` already exists (`pkg/model/kinds.go:12`), and
    `ssh-preauth-churn` uses it (`rules/ssh.yaml:30`). Add a `reason`, and
    map "Unable to negotiate" and "Did not receive identification" to it;
  - new kind `auth.penalty`, for the PerSourcePenalties lines, with a
    monitor rule.

  New rules start in monitor. "maximum authentication attempts exceeded" no
  longer counts as one more `auth.fail`.
- D6: keep `key_type` and `key_fp`. Baseline gets a "new key for this user"
  series, in monitor.
- D7: `group_by: user` variants of `ssh-bruteforce` and
  `ssh-login-after-failures`, in monitor and notify only.
- D8: a long-window SSH monitor rule, 20 in 24h. Check the window-key caps
  under load. The HTTP rule is in Q7.
- D11: baseline compares the login source by ASN, falling back to /24 for
  IPv4 and /64 for IPv6.

Failure modes: none new. Window-key shedding is already counted.

Tests:
- hostile-line and version fixtures for each sshd message: OpenSSH 8.x, 9.8
  and 10 with `sshd-auth`;
- baseline series tests;
- rule fixtures.

Proof: a replay of an OpenSSH 10 journald corpus. The `sshd-auth` records
parse, and the new monitor rules fire as expected.

Files: `modules/parser/sshd`, `modules/detector/baseline`, `rules/ssh.yaml`,
`docs/rules.md`, `CHANGELOG.md`.

Needs nothing. Gates: none.

## Q9: Auditor correctness

- A1 (interim): `auditor.suid` detects that it can't see `/tmp`, `/var/tmp`,
  `/dev/shm` or the home directories, and emits a Medium "not visible from
  the daemon" finding. The real fix is the root job in H7 (#154).
- A2: the finding diff key is `Auditor/CheckID/Subject`. Checks that yield
  one finding per item set `Subject`: path, port or package.
- A3: unreadable Include files give a "partial" finding that names them.
  The affected checks read "unknown", not the defaults.
- A4: three changes to the update auditor:
  - detect a needed reboot from the running kernel against the newest
    `/lib/modules`;
  - add a "package lists older than 7 days" finding;
  - report dnf errors.
- A5: read `/run/systemd/container` first.
- A6: on a timeout, call `incomplete(root)`.
- A7: known basenames must be owned by a package (`pkgdb.Owners`).

Failure modes:
- new metric `warden_auditor_failed_total{auditor}`;
- health item "auditor failing" (also the O2 gap);
- a failure-modes row.

Tests:
- a sandbox fixture for suid;
- stable diff keys when a count changes;
- an unreadable Include;
- kernel-vs-modules reboot detection;
- an unowned setuid `sudo`.

Proof: on a VM-lab host, `warden audit` run by the daemon reports the suid
visibility finding, and a High alert doesn't repeat when the pending update
count changes.

Files: `modules/auditor/{suid,sshd,updates}`, `internal/report`,
`internal/inventory`, `internal/core/audit.go`, `pkg/model` (a `Subject`
field on `Finding`, `pkg/model/model.go:406-417`), `web/src/api/gen`
(`make gen-types`), `docs/failure-modes.md`.

Needs nothing. Gates: none.

## Q10: Dashboard honesty

- U1 and U4: a shared `<QueryState>` wrapper with loading, error and empty
  states. Every query panel uses it.
- U2: queue headers take their count from status, show "showing 100 of N",
  and page with a cursor.
- U3: cursor paging on Incidents and IP history, as on Events.
- Globe gets a "GeoIP not configured" empty state.

Failure modes: none (UI).

Tests:
- vitest for `QueryState`;
- an e2e test where the API returns 500 and the error appears.

Proof: `make web-check` and `pnpm e2e`. With the API stopped, the Actions
page shows an error, not "Nothing to approve".

Files: `web/src/components`, `web/src/pages/{Actions,Inbox,Incidents,Ip,Live}.tsx`,
`internal/ctl/routes.go` (cursor on actions and incidents, if missing),
`web/src/api/gen` (`make gen-types`).

Needs nothing. Gates: none.

## Q11: IPv6 prefix aggregation

Gate: [ADR 0014](adr/0014-ipv6-prefix-bans.md) accepted by the operator.

- New `block_ip` target form: an IPv6 prefix, /64 at most and /48 at least.
  Policy and the **enforcer** both refuse a prefix outside that range, and a
  prefix that overlaps never-touch.
- `blocked6` becomes an interval set. Reconcile handles prefixes.
- New threshold option `group_by: src_net`. It keys IPv6 by /64 and IPv4 by
  its address.
- Dedupe and offenses key on the same network.
- The default SSH and HTTP rules get `src_net` variants in **monitor**. The
  existing per-address rules are unchanged.

Failure modes: `warden_enforcer_refused_total{reason="prefix"}` (from Q3).

Tests:
- prefix checks in both processes;
- a never-touch overlap;
- an interval-set apply and reconcile (`linux && itest`);
- threshold keys for /64 rotation.

Proof: `make itest` scenario: 20 failures from 20 addresses in one /64 fire
the `src_net` rule, and in enforce a lab copy bans the /64 once.

Files: `internal/policy`, `internal/enforcer`, `modules/actuator/nftables`,
`modules/detector/threshold`, `internal/core/actions.go`, `internal/store`,
`rules/`, `docs/policy.md`, `docs/rules.md`, `docs/extensibility-map.md`.

Needs Q3.

## Q12: Policy reload consistency and never-touch defaults

- P4: on `ReloadPolicy`, active bans that are now protected are reverted
  through the enforcer and saved as `reverted` with a reason, and reconcile
  runs at once.
- P6: `warden init` already seeds never-touch with the private ranges, the
  host's own addresses, the SSH session and the default gateways, each as a
  single address (`internal/setup/detect.go:57-63,185-211`). What's left:
  propose the connected subnets as prefixes, shown for review, and a health
  warning when a ban targets the host's own subnet.

Failure modes:
- health "ban targets own subnet";
- a revert failure is counted in a new metric, `warden_enforcer_errors_total`
  (it does not exist today), with a failure-modes row.

Tests:
- a reload that grows never-touch reverts the matching ban;
- `init` rendering with subnets;
- the health check.

Proof: `make itest`: add a banned address to never-touch and reload. The
address leaves `blocked4` within seconds, and the action reads `reverted`.

Files: `internal/core/{status,reload,health}.go`, `internal/setup`,
`internal/enforcer`.

Needs Q3.

## Q13: Escalation and rule outcomes

- P7: `Offenses` leaves out `reverted` and counts only within
  `policy.escalation_window`. The default is four times the longest
  escalation step, so today's configs see no change within that window.
- P8: rules get an optional `family:`. Correlation escalates on distinct
  families. A rule without a family counts as its own family. The default
  rules get families: http-flood, ssh-auth and http-probe.
- V1: `Rules()` adds proposed, approved, rejected, unbanned and
  labelled-benign counts over 30 days, from actions and `decision_labels`.
  They are shown on the Rules page.

Failure modes: none new.

Tests:
- offense counting with reverts and with the window;
- escalation by family;
- outcome sums.

Proof: an unban followed by a second offense gives the first step's TTL,
not the second's (replay test).

Files: `internal/store`, `internal/policy`, `internal/correlate`,
`internal/core/status.go`, `rules/*.yaml`, `web/src/pages/Rules.tsx`,
`web/src/api/gen`, `docs/policy.md`, `docs/rules.md`, `CHANGELOG.md`.

Gate: the change to escalation semantics is written up in docs/policy.md
and CHANGELOG.

Needs Q3.

## Q14: Store, config and scheduler robustness

- E1: three changes to migrations:
  - fail on a read error;
  - take the version from the file name;
  - refuse to start on a database newer than the binary.

  A test checks that migration numbers are contiguous.
- E2: range checks in `Validate` for every duration and size, each naming
  its key. `pipeline.retention` is at least 1h.
- E5: the last audit and digest times are stored in kv, and the next run is
  scheduled from them (overdue means run now, with jitter).
- E6: the store channel is sized from `pipeline.queue_size`.
- E7: each notifier gets its own bounded queue and goroutine. A 4xx other
  than 429 is not retried. New metric `warden_notify_failed_total{notifier}`
  and a health item.
- E8: `warden check` and `doctor` decode module configs strictly and list
  unknown keys. The daemon only warns.
- O2: health items for analyst, scorer and bus drops. A test fails when a
  `warden_*_(dropped|failed|errors|expired)_total` name is missing from
  failure-modes.md.
- Lows in the same files:
  - remove the `incident_retention` and `action_retention` aliases;
  - `limit > 1000` clamps to 1000;
  - add `# TYPE` lines to metrics.

Failure modes:
- `warden_notify_failed_total`, health "notifier failing";
- `warden_store_migration_*` start errors are fatal by design;
- a row each.

Tests:
- migration numbering and a database newer than the binary;
- the validation table;
- the scheduler across restarts;
- one dead notifier doesn't block the others;
- strict decode;
- the failure-modes coverage test.

Proof: restarting the daemon every hour for 8h in the VM lab still produces
one audit and one digest per period.

Files: `internal/store`, `internal/config`, `internal/core/{audit,actions,health,failures}.go`,
`internal/report`, `modules/notifier/webhook`, `cmd/warden` (check, doctor),
`internal/metrics`, `docs/failure-modes.md`, `CHANGELOG.md`.

Needs Q3 (failures.go) and Q4 (the failure-modes rows the coverage test
checks).

## Q15: Harden safety

- A8: rollback refuses while a manifest is in `applying`, unless `--id` is
  given, and names the IDs.
- A9: the preflight reads `pubkeyauthentication`, `authorizedkeyscommand`,
  `allowusers` and `denyusers` from `sshd -T`, and substitutes `%U`. The
  root-login fix is marked risky. `--confirm 0` asks for a typed
  confirmation.
- Lows:
  - the confirm-window timer starts before the drop-in is written;
  - `WriteAtomic` fsyncs the file and the directory;
  - the manifest and the config backup use `WriteAtomic`;
  - `reset --for-image` removes harden backups and the scan cache.

Failure modes: none new.

Tests:
- rollback with an `applying` manifest;
- preflight cases: `AuthorizedKeysCommand`, `AllowUsers` and `%U`;
- timer ordering.

Proof: `make vm-lab` harden scenario: kill the apply between the reload and
the confirm. The timer restores sshd, and `harden rollback` refuses until
`--id` is given.

Files: `internal/harden`, `internal/setup`, `modules/auditor/sshd`,
`cmd/warden/harden_apply.go`.

Needs nothing. Gate: the operator reads [ADR 0012](adr/0012-operator-applied-hardening.md)
first (v0.6 brief, decision 9).

## Q16: Hot path off the lock

- E4: offense counts are cached in memory, seeded from the store at start
  and updated on apply, expire and revert. Action and incident writes go to
  the batched writer, outside `e.mu`. Readers that need them right after a
  signal call `Flush`, per CLAUDE.md.

Failure modes: writer queue drops are counted in a new metric,
`warden_store_dropped_total{kind}`, with a health item. Only
`warden_store_events_dropped_total` exists today (`internal/core/engine.go:370`).

Tests:
- the offense cache matches the store across restarts;
- a replay golden is unchanged;
- a stalled-disk test, where the hot path keeps processing and drops are
  counted.

Proof: `warden replay` of the large corpus runs at least as fast as before.
With a slow-disk shim, `e.mu` hold times stay under 1ms (a new debug
metric).

Files: `internal/core/{engine,actions}.go`, `internal/store`.

Needs Q3, Q13 (the offense cache follows its offense counting) and Q14.
This is the riskiest phase, so it goes last.

## Q17: Analyst context and the remaining data fixes

- L11: the first analyst message carries a host-facts summary and the
  scorer's answers.
- L9: oaiwire accepts content as a string or an array of parts, checks that
  `choices` is not empty, and reports a body cut off at 8MB.
- L10: the dashboard shows "waiting for the model" with the elapsed time.
  Real streaming has no issue yet. (P2b, #178, is the eval bake-off.)
- D10: a layout with no year gets the syslog year inference, and one with
  no zone is read in local time. `check` warns when this applies.
- D13: the hosting check uses the cdncheck cloud ranges, plus a small
  embedded ASN data file with a source. AS15169 is flagged `crawler`.
- D14: pathprobe patterns get `class:`, and the evidence reads the class
  from the pack.
- The Agent page shows `tokens_by`.

Failure modes: none new.

Tests:
- prompt golden with host facts;
- oaiwire array content and an empty `choices`;
- time-layout inference;
- hosting classification;
- the pack class lookup.

Proof: `go test ./internal/replay` goldens change only in evidence
`path_classes`. The PR explains the diff.

Files: `modules/analyst/internal/triage`, `modules/internal/oaiwire`,
`modules/parser/internal/mapping`, `internal/geo`, `internal/evidence`,
`modules/detector/pathprobe`, `web/src/pages/Agent.tsx`, `web/src/components/Chat.tsx`.

Needs Q5.

## Invariants

- **No cgo:** Q1 turns cgo on for `go test -race` only. Every build target
  stays `CGO_ENABLED=0`.
- **Enforcer stays tiny:** Q3 adds an error code, and Q11 adds a prefix
  check that is a few lines and needs no network. Both are re-checked in the
  enforcer.
- **LLM advisory:** Q3 makes the "always ask" rule fail closed. Q2 makes
  llmsafe the single cap for untrusted text.
- **Safe defaults:** every new rule is in monitor. The new keys default to
  off or to today's behaviour: `web.trusted_proxies` is empty,
  `fields.extra` is empty, `group_by: src_net` is used only by the new
  monitor rules, and `policy.escalation_window` covers today's steps.
- **Never-touch in both processes:** the prefix targets in Q11, and the
  reverts on reload in Q12.
- **Backpressure:** every new failure path in Q3, Q9, Q14 and Q16 has a
  metric, a health item and a failure-modes row. Q14 adds the test that
  enforces this.

## Alternatives considered

Each finding had three strategies. The table names the pick and why the
other two lost.

| Finding | Chosen | Not chosen |
|---|---|---|
| L1 | Drop `Key` from the evidence, plus the reflection guard test | Wrap all of the evidence as untrusted (loses the trusted signal). A typed `llmsafe.Text` everywhere (large refactor; kept as the test). |
| L2 | Return usage with the error and charge it | A flat estimate (wrong by design). Ledger callback in the provider (hides the cost from the decision log). |
| L3 | `ErrTruncated`, as openaicompat | Retry with more tokens (doubles the cost). Continue without the cut block (acts on half an answer). |
| L4 | Byte budget and stripping inside llmsafe | A helper at each call site (the next caller forgets). Cap at parser intake (changes stored evidence). |
| L5 | Top-level `cache_control` | A breakpoint on system and tools only (smaller saving). Fewer turns (that is L11). |
| L6 | Separate cache counts, weighted in the budget | Leave cache reads out (unbounded). Dollar budgets (changes what the key means). |
| L7 | Seed from `decision_log` | Save the ledger to kv on each charge (more writes). Cool-down after start (delays real work). |
| L8 | Carry stop details and the model into the error and the log | Log only (eval can't see it). New columns (migration for little gain). |
| L9 | Accept string or parts; check empty `choices` | Document supported servers only. An OpenAI SDK (large dependency). |
| L10 | UI waiting state now; streaming later (no issue yet) | SSE now (large for a minority path). Progress from tool calls only (partial). |
| L11 | Host facts and scores in the first message | A `scores` tool (costs a turn). Both (no gain over the first message). |
| P1 | Allowlist `rule:`, `feed:`, `soar:` | Extend the denylist (fails open next time). An origin enum (touches every proposal site for the same result). |
| P2 | `refusedNow` and the mode check in `retryQueued` | Drop the queue on reload (loses valid bans). Re-run `Decide` (needs the proposal kept; escalation could change). |
| P3 | `atomic.Pointer` for the policy | A snapshot per call site (easy to miss). Hold `e.mu` for the whole sync (blocks the hot path). |
| P4 | Revert newly protected bans on reload | Only reconcile now (the store stays wrong). A UI "pending removal" state (cosmetic). |
| P5 | Error code in the RPC response | Match on the string (brittle). gob typed errors (heavier protocol). |
| P6 | `init` proposes subnets, plus a health warning | Hardcode RFC1918 (protects real LAN attackers). Only warn (no setup-time fix). |
| P7 | Leave out `reverted`, plus a look-back window | Subtract a step per revert (odd arithmetic). Document only. |
| P8 | `family:` on rules | Event-subset detection (depends on timing). Hardcoded pairs (rot). |
| W1 | Token first, failures only, `trusted_proxies` | Valid tokens skip the global bucket only (the proxy problem stays). Per-client backoff (lock-out stays). |
| W2 | Enforce `hosts` when set | Require `hosts` (breaking config change). Leave it to the proxy. |
| W3 | One shared limiter function | Copy it three times. `x/time/rate` per IP (new dependency, same result). |
| W4 | Absolute 12h lifetime, single-operator note | Named operator tokens (separate requirement). Persisted sessions (longer-lived tokens). |
| D1 | /64 counting and prefix bans behind ADR 0014 | Count by /64, ban /128 (rotation still passes). Escalate to /64 after N bans (too slow for rotation on every request). |
| D2 | Match a decoded copy, at most two passes | Store `uri_decoded` (grows every event). Decode until stable (unbounded). |
| D3 | A POST threshold rule in monitor | Count answered weight-1 POSTs in pathprobe (changes its meaning). Response-size heuristics (fragile). |
| D4 | One shared ident list | Add to one list (they drift again). A regex. |
| D5 | New kinds and monitor rules | Treat as `auth.fail` (inflates brute-force counts). Wait for H4 #151 (generic, later). |
| D6 | Fields plus a baseline series | Fields only (no consumer). Compare with `authorized_keys` (needs root). |
| D7 | `group_by: user` variants in monitor | Rely on baseline (warm-up, monitor only). Change the existing rules (weakens per-IP rules). |
| D8 | Long-window monitor rules | Lengthen existing windows (changes enforced behaviour). Leave it to baseline. |
| D9 | `fields.extra` with payload classes only | A separate detector (duplicate matcher). Scan every field (false positives). |
| D10 | Infer year and local zone | Reject such layouts (breaks configs). New keys (more surface). |
| D11 | ASN, falling back to prefix | Prefix only (dynamic ISPs). Configurable (no clear default). |
| D12 | A monitor rule pack | Jev features (later). UI only (no signal). |
| D13 | cdncheck ranges plus a small ASN file | Embedded list only (another list to maintain). Document it. |
| D14 | `class:` in the pack | Generate at build (two sources still). An agreement test (keeps duplication). |
| E1 | Strict versioning by file name | Fix the ignored error only. A migration library (dependency for 30 lines). |
| E2 | Range checks naming keys | Silent clamp. Unsigned types (durations are signed). |
| E3 | Log, count, publish | Panic. Retry the write. |
| E4 | Offense cache plus batched writes | Release the lock around I/O (decision races). A goroutine per incident (ordering). |
| E5 | Last run stored in kv | Wall-clock cron (changes key meaning). systemd timers (moves work out of the daemon). |
| E6 | Derive from `queue_size` | New key. Document. |
| E7 | A queue per notifier, no 4xx retry, a metric | Parallel with a WaitGroup (one report waits for the slowest notifier). Shorter timeouts. |
| E8 | Strict in `check` and `doctor`, warn in the daemon | Strict at startup (bricks upgrades). JSON schema per module (heavy). |
| A1 | A "not visible" finding now; root job in #154 | Relax the sandbox (weakens the daemon). Only the root job (nothing until #154). |
| A2 | Key on `CheckID` plus `Subject` | Remove counts from titles (loses information). Hash titles without digits (heuristic). |
| A3 | A "partial" finding | `sshd -T` (needs root, #154). Run as root. |
| A4 | Kernel-vs-modules reboot check, stale lists, dnf errors | dnf errors only. A root refresh job (#154). |
| A5 | `/run/systemd/container` first | `systemd-detect-virt` (exec). Detect in the enforcer (wrong process). |
| A6 | `incomplete(root)` on timeout | Raise the timeout. Parallel roots. |
| A7 | Package ownership for known names | Hash checks (more work). A path allowlist. |
| A8 | Refuse while `applying`, unless `--id` | Treat `applying` as newest (guesses). Clean up at the next apply. |
| A9 | Fuller preflight plus a typed confirm for `--confirm 0` | Preflight only. Typed confirm only. |
| B1 | cgo on for `test` with fallback | Drop `-race`. A separate `make race` (people skip it). |
| B2 | Add the timers plus a unit-list test | Glob `warden-*.timer` (may catch the operator's units). Generate at build. |
| U1, U4 | A shared `QueryState` wrapper | `ErrorNote` per panel (the bug comes back). Global toast (loses context). |
| U2 | Status count, notice and cursor | Raise the limit (just moves the cliff). |
| U3 | Cursor paging | A "first N" notice. Virtual scroll. |
| O1 | Correct the doc | Keep forever (unbounded). Configurable age. |
| O2 | Rows plus a coverage test | Generated docs (heavy). Test only. |
| O3 | Fix the rows | Remove line references. A reference-checking test (fragile). |
| O4 | List them in "Keep hardcoded" | Make them configurable (against the invariant). Leave them. |
| V1 | Outcome counts in `Rules()` and the Rules page | A report command. Computed by the agent on demand. |

## Order and milestones

All in **v0.6 Coverage and posture**. Waves are suggestions for `/milestone v0.6`.

| Phase | Issue | What | Needs | Wave |
|---|---|---|---|---|
| **Q1** | #261 | Build and packaging fixes | — | 1 |
| **Q2** | #262 | LLM trust boundary | — | 1 |
| **Q3** | #263 | Policy fails closed; queued bans re-checked | — | 1 |
| **Q4** | #264 | Docs truth pass | — | 1 |
| **Q5** | #265 | LLM accounting and caching | Q2 | 2 |
| **Q6** | #266 | Web and API auth hardening | — | 2 |
| **Q7** | #267 | HTTP detection | — | 2 |
| **Q8** | #268 | SSH detection | — | 2 |
| **Q9** | #269 | Auditor correctness | — | 2 |
| **Q10** | #270 | Dashboard honesty | — | 2 |
| **Q11** | #271 | IPv6 prefix aggregation | Q3, ADR 0014 | 3 |
| **Q12** | #272 | Policy reload consistency, never-touch defaults | Q3 | 3 |
| **Q13** | #273 | Escalation and rule outcomes | Q3 | 3 |
| **Q14** | #274 | Store, config and scheduler robustness | Q3, Q4 | 3 |
| **Q15** | #275 | Harden safety | ADR 0012 read | 3 |
| **Q16** | #276 | Hot path off the lock | Q3, Q13, Q14 | 4 |
| **Q17** | #277 | Analyst context and data fixes | Q5 | 4 |

File overlaps to keep in mind when running phases in parallel:
- Q7 and Q8 share only `docs/rules.md` and `CHANGELOG.md`. Rebase the second
  one before merging.
- Q13 touches `rules/*.yaml` (families), so it goes after Q7 and Q8.
- Q2, Q5 and Q17 share the triage and claude files.
- Q3, Q14 and Q16 share `internal/core/failures.go` and `engine.go`.

## Open questions

- Should the reconcile interval become a key? Q4 marks it as the one
  candidate. The plan assumes it stays hardcoded until an operator asks.
- What weight should cache reads and writes get? `internal/eval/metrics.go:27-31`
  has input and output prices only, with no cache prices. Q5 must check the
  cache prices on Anthropic's pricing page and record the date it checked
  them. Until then the plan assumes a hardcoded weight of 0.1× for cache
  reads, with the date it was checked noted next to the price table.
- Should Q11's prefix bans also apply to IPv4 (/24)? ADR 0014 leaves this
  out. The plan assumes IPv4 stays per address.
