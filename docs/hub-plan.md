# Plan: thin hub (one customer's hosts in one view, bans shared as questions)

Status: W1 (PR #228), W2 (PR #233) and W3 (PR #249) shipped in v0.5.0
(2026-11-19). Shaped 2026-11-19 by `/shape #61 --auto` under the v0.5 brief's
Autonomy grant. [ADR 0013](adr/0013-thin-hub.md) is accepted under the same
grant and has not been read by a human. Phases are marked W1…W3 and are
placed in v0.5 MVP, the milestone #61 is in. Issues #208–#210; #61 closes
with W3. The rest of fleet (consensus,
findings, a second store backend) is #183 and G9 #137 (v1.0).

## Question

An operator with several warden hosts for one customer wants them in one
view, and wants a ban they approve on one host to be offered on the others.
How thin can the hub be while each host stays the only one that decides what
it blocks?

## Short answer

The hub is `warden hub serve`: the same binary, its own unprivileged unit
and its own SQLite file. Hosts **push** to it with the `exporter.http` they
already have (OCSF incidents and actions, json_lines, one bearer key per
host, the outbox's at-least-once delivery). Hosts **pull** shared bans from
it. Each ban arrives on a host as a proposal `by: hub:<origin>`, which policy
always turns into `ask`. The host's never_touch and policy still apply, and
nothing is banned until that host's operator approves. Only the host opens
connections to the hub; the hub never reaches a host. Everything is off until
`hub.url` is set and an exporter is pointed at the hub.

## What warden has today

Checked on origin/main fcaa831, 2026-11-19.

- `exporter.http` posts OCSF records as json_lines with a bearer token read
  from `token_env` (`modules/exporter/http/http.go:28-34`). Its sends label
  is "host" (`http.go:24`).
- The engine writes incidents and actions to a store outbox
  (`internal/core/export.go:55-80`). Exporters follow it with a cursor, so
  delivery is at least once and survives a restart. Drops and errors are
  counted (`warden_export_outbox_errors_total`).
- The OCSF mappers are `export.Incident`, `export.Action` and `export.Finding`
  (`internal/export/ocsf.go:59,116,142`). Each record carries the host name.
- Each host has a stable id in `data_dir/host-id` (`internal/hostid/hostid.go:24-43`, D5).
- Proposals from outside warden already go through policy:
  - `ProposeFromKey` attributes them `soar:<key>` (`internal/core/keys.go:118-134`).
  - Policy turns `soar:` into `ask` unless a rule names it (`internal/policy/policy.go:326-329`).
  - Model proposals (`analyst:`, `chat:`, `agent:`) are always `ask` (`policy.go:310-322`).
- The integrations server already has key auth, TLS, body limits and rate
  limits (`internal/integrations/integrations.go:195-215`).
- The integrations server already speaks a decisions stream for bouncers:
  `GET /v1/decisions/stream?startup=true` returns a snapshot, and later calls
  return what is `new` and `deleted` since that key's last call
  (`internal/integrations/decisions.go:12-31`, CrowdSec LAPI v1 shape).
- The exported action record carries `by` and `decision`, but not who
  approved it (`internal/export/ocsf.go:116-138`).
- Nothing hub-shaped exists. G9 (#137, v1.0) is the backend-neutral core.

## W1: the hub server and the fleet API

- `warden hub serve -c /etc/warden/hub.yaml`: listen address (loopback by
  default; `tls_cert` / `tls_key` to listen beyond it), `data_dir`, and a
  `customer` name shown in the UI.
- Its own SQLite file (`hub.db`) with its own small schema in `internal/hub`:
  `hosts` (id, name, key hash, first and last seen), `incidents` and
  `actions` (the latest OCSF record per host and id), and `bans` (derived:
  applied `block_ip` actions, with origin host, target, TTL and when).
- Host keys: `warden hub key add <host>` prints a key once and stores its
  hash. `key list` and `key revoke` manage them. One key per host, and the
  key names the host, so a host can only write as itself.
- `POST /hub/v1/ingest`: json_lines from `exporter.http`.
  - Bodies are capped at 4 MiB and lines at 64 KiB, with a per-key rate
    limit.
  - Only incident and action records are kept; others are counted and
    dropped.
  - The record's own host field is ignored: the key decides the host.
  - Records are deduped on (host, record id), so the outbox's retries
    store nothing twice.
- Keys have two scopes, `ingest` and `bans:read`.
- TLS is required on any address but loopback, with an optional pinned CA on
  the host side.
- Approval provenance on the host side: the exported action record gains
  `approved_by` and `approved_at`, an additive unmapped OCSF field. They are
  set when an operator approved a pending action (P0d records the actor).
- `GET /hub/v1/hosts`, `/hub/v1/incidents`, `/hub/v1/bans`: the fleet API,
  read with an operator token (`hub.token_env`).
- A systemd unit `warden-hub.service`: its own `warden-hub` user, no
  capabilities, `ProtectSystem=strict`, the data dir writable.
- `sends:` the hub sends nothing off its host.

Failure modes:
- bad key, revoked key or rate limit → 401 or 429, and the host's outbox
  retries;
- oversize body or line, or a malformed record → 400, counted per host;
- hub store write fails → 500, and the host's outbox retries.

Metrics on the hub (`/metrics` on loopback): `warden_hub_ingest_total{result}`.
docs/failure-modes.md gets a hub section.

Tests: ingest from an `exporter.http` pointed at an `httptest` hub; key
auth, scopes, revoke, host spoofing (the record says another host), replays
of the same batch, caps and malformed lines; the bans view derived from
actions.

Proof: two hosts' `exporter.http` push to a hub; `GET /hub/v1/hosts` lists
both with their last-seen time, and their incidents show under each.

Files: `internal/hub` (new), `cmd/warden/hub.go` (new), `internal/export`
(the approval fields),
`deploy/systemd/warden-hub.service`, the goreleaser archives and nfpms entries
and install.md (all three for the unit), docs/failure-modes.md, CHANGELOG.

### As built (2026-11-19)

As planned, with these details: the hub listens on `127.0.0.1:9480` by
default; key and record limits are constants in `internal/hub` (120
requests a minute per key, 4 MiB bodies, 64 KiB lines); a batch with a
malformed line is refused whole (`400`) so the host's outbox retries it
unchanged; `/hub/v1/bans` also accepts a host key with `bans:read` (for W2);
`/metrics` needs the operator token (a local TLS proxy would make every
caller look like loopback). Failed authentications are limited to 30 a
minute per address, record ids are kept for a week for dedup, and
`/hub/v1/incidents` takes `limit` (at most 1,000) and says `more`. Keys look like `whk_<64 hex>`;
`warden hub key add` runs as `warden-hub` so `hub.db` keeps its owner.

## W2: shared bans as `ask` proposals

- **What is shared:** an applied `block_ip` action that an operator
  approved (`approved_by` set) and whose `by` does not start with `hub:`.
  Bans a rule applied on its own are not shared in v0.5: they would turn every
  brute force on one host into questions on all the others. The hub dedupes on
  (target, origin) while the ban is active, and keeps its `expires_at`.
- **The wire:** `GET /hub/v1/bans/stream` in the decisions-stream shape the
  integrations server already speaks. `?startup=true` returns a snapshot;
  later calls return `new` and `deleted` since this key's last call. A
  host's own bans are never returned to it. At most 500 per answer.
- **Host config `hub:`** (default: empty `url`, which turns it off): `url`,
  `token_env` (the host's key), `pull_every` (default 1m).
- **`internal/hubclient`** (a core-side package, not a module) pulls and
  turns each `new` ban into a `block_ip` proposal.
  - Attribution: `by: hub:<origin-host>`, with the reason "approved on
    <origin> by <actor>".
  - TTL: what is left until `expires_at`, capped by the host's own policy
    `max_ttl`. Expired entries are skipped.
  - Address check: `policy.CheckBanAddr` runs before proposing.
  - A `deleted` entry (an unban or expiry at the origin) withdraws a hub
    proposal that is still pending: it is rejected, with "withdrawn at
    <origin>". A ban already approved locally stays until its own TTL: only
    the host's operator unbans on that host.
  - At most 100 `hub:` proposals may be pending at once (hardcoded). Past
    that, new ones are dropped and counted.
  - The stream position lives on the hub, per key. If the hub was restored
    and has forgotten it, the host asks for a fresh snapshot and dedups
    against its own pending and applied actions.
- **Policy:** `hub:` proposals are always forced to `ask`, like model
  proposals, whatever the rules say (a hardcoded limit, policy step 4). The
  enforcer re-checks never_touch as for every ban.
- **No loop:** the hub never shares a ban whose `by` starts with `hub:`, so
  a ban approved from a hub proposal is never offered again.
- **Health `hub`:** ok, `warn` after pulls have failed for 10 minutes, or
  off.
- **Metrics:** `warden_hub_pulls_total{ok}`, `warden_hub_bans_received_total`,
  `warden_hub_bans_refused_total{reason}` (invalid, never_touch, duplicate)
  and `warden_hub_asks_dropped_total`.
- **Doctor and `sends:`:** the pull sends the host's key and nothing else
  (`sends: own`), and doctor lists the hub URL.

Failure modes:
- hub down or unreachable → pulls fail, counted, `hub: warn`; detection and
  local bans are unaffected, and the push side's outbox keeps its own count
  of what it couldn't deliver;
- a ban that is invalid or in never_touch → refused and counted;
- too many pending `hub:` asks → dropped and counted.

Tests:
- a scripted hub stream:
  - proposals land as `pending` `hub:x` actions with the remaining TTL;
  - never_touch denies one, and an expired one is skipped;
  - a `deleted` entry withdraws a pending one;
  - the cap drops and counts;
  - a hub that forgot the position sends a snapshot, and the host dedups;
- on the hub: a `hub:` ban or a rule-only ban is not shared, and a host never
  gets its own;
- the policy test: a catch-all `auto` rule still gives `ask` for `hub:`.

Proof:
- On two lab VMs, a ban an operator approves on host 1 arrives on host 2 as
  an `ask` proposal. Host 2's never_touch denies it when it matches.
- Unbanning it on host 1 withdraws host 2's pending proposal.
- With the hub stopped, both hosts keep detecting and banning, host 2 shows
  `hub: warn`, and host 1's exporter counts the failed deliveries.

### As built (2026-11-19)

As planned, with these details:
- The hub keeps each action's `by` (`proposed_by`), what it sent each host
  (`delivered`) and whether it knows the host's position (`positions`). A
  host with no position gets a snapshot, so a restored hub.db needs nothing
  from the operator.
- A pending `hub:` proposal holds no target: a local rule that fires on the
  same address still decides at once. The hub client dedups against the
  store instead (pending or applied ban on the target).
- A withdrawal is `Engine.Withdraw`, not a reject: no rejection feedback and
  no false-positive review. Refusals are counted with `reason` `invalid`,
  `never_touch`, `expired` or `duplicate`; never_touch is checked before
  proposing, and the enforcer re-checks as for every ban.
- Withdrawals are counted in `warden_hub_bans_withdrawn_total`; the hub
  counts `warden_hub_stream_total{result}`.

Files: `internal/hubclient` (new), `internal/hub` (the stream),
`internal/config`, `internal/policy`, `cmd/warden` (wiring),
`internal/setup` (doctor), docs/install.md, docs/policy.md,
docs/failure-modes.md, CHANGELOG.

## W3: the fleet view

- `warden hub serve` serves the dashboard bundle in a hub mode: a Fleet page
  (hosts, last seen, open incidents and recent bans per host, shared bans
  pending per host), behind the hub's own login token. The host-only pages
  are hidden in hub mode (`/api/session` says which mode it is in).
- No write actions in the fleet view: approvals stay on each host's own
  dashboard. Each host row links to that host's dashboard URL, which comes
  from the hub config.

Built (2026-11-19): the dashboard's only API is `GET /api/v1/fleet` (also
`GET /hub/v1/fleet` with the token); the links come from `dashboards:` in
hub.yaml; the login token is `WARDEN_HUB_TOKEN`. The e2e data is the
exporter.http batches of two replayed hosts in `testdata/hub`, served by
`scripts/e2e-hub.sh` with the hidden `warden hub serve --now`.

Failure modes: none new (read only). A token under 16 characters: no
dashboard, a warning in the log, the API unchanged.

Tests: Vitest for the fleet table helpers; `pnpm e2e` against a hub serving
replayed data from two hosts.

Proof: the fleet view shows both lab hosts with their incidents, and a ban
from host 1 shows as pending on host 2.

Files: `web/` (Fleet page, hub mode), `internal/hub` (serving the bundle),
`web/src/api/gen`, docs/install.md, CHANGELOG.

## Invariants

- **Each host decides.** Shared bans are proposals with `by: hub:`, always
  `ask`, through the host's policy and never_touch, and the enforcer
  re-checks them as usual. The hub cannot ban anything (ADR 0013).
- **Out of the traffic path.** The hub is a separate process; hosts reach it
  only through the outbox exporter and a periodic pull. A dead hub costs
  nothing but counted retries.
- **Least privilege and reach.** The hub runs as its own user without
  capabilities. Connections go host → hub only.
- **Safe defaults.** No `hub.url`, no pull; no exporter pointed at a hub, no
  push.
- **One customer per hub.** Keys are per host, and the docs say a hub is never
  shared across customers. Nothing crosses hubs.
- **Outbound data (ADR 0011).** The push is `exporter.http` (sends: host).
  The pull sends only the key and the cursor; doctor lists it.

## Alternatives considered

- **B: the hub pushes bans to hosts through the integrations API**
  (`soar:` proposals with a key per host). It lost on three counts:
  - every host would open an inbound port;
  - the hub would hold a key that writes to every host, and would need to
    reach each one;
  - `soar:` proposals can be promoted to `auto` by a policy rule, so "always
    ask" would depend on configuration.
  A stolen hub would be a proposal cannon aimed at the fleet.
- **C: no hub, ban lists as feeds.** Each host publishes its bans, and the
  others consume them as an `enricher.iplist` feed. It lost because feeds
  become block sets, which run automatically once promoted, not per-address
  `ask` proposals that the operator approves, and there is no fleet view. It reuses the most, but it doesn't
  meet the requirement.

## Order and milestones

| Phase | Issue | What | Needs | Suggested milestone |
|---|---|---|---|---|
| **W1** | #208 | hub server, keys, ingest, fleet API, unit | ADR 0013 | v0.5 MVP |
| **W2** | #209 | shared bans pulled as `ask` proposals | W1 | v0.5 MVP |
| **W3** | #210 | fleet view (hub mode of the dashboard) | W1 | v0.5 MVP |

The cut order if v0.5 runs late (MVP plan) drops the hub first: W3, then
W2, then W1.

A critique agent (2026-11-19) ranked A, C, B. Its fixes are in W1 and W2:
- the ban loop and the share rule (operator-approved only);
- origin from the key, replay dedup, approval provenance;
- retraction through `deleted`, the remaining TTL, the ask cap;
- cursor rewind, and the missing metrics.

## Open questions

- Should bans a rule applied automatically be shared too, as an opt-in per
  origin host? Assumed no for v0.5 (the flood case above).

- Should a host be able to opt out of offering its bans? Assumed no for v0.5:
  a host that shouldn't share doesn't point an exporter at the hub.
- Should shared bans ever be `auto` under a named policy rule, like `soar:`?
  Assumed no: always `ask` until the decision models (P2–P5) show it is
  safe, and that would need an amendment to ADR 0013.
- Does the fleet view need per-user accounts? Assumed no: one hub token, the
  same model as the host dashboard (ADR 0005).
