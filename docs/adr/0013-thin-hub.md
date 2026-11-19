# ADR 0013: A thin hub that hosts push to and pull shared bans from

**Status:** accepted (2026-11-19, under the v0.5 brief's Autonomy grant; not read by a human). Proposed 2026-11-19 by `/shape #61 --auto`. Extends ADR 0002, ADR 0008 and ADR 0011.

**Context.** Operators with several warden hosts for one customer want one
view of them, and want a ban approved on one host offered on the others
(#61, [hub plan](../hub-plan.md)). warden protects customer VMs, so a hub
belongs to one customer. Each host today decides alone: its detectors and
models propose, its `policy.Decide` decides, and its enforcer acts. A hub
must not become a second place that decides, nor a path from one host's
compromise or mistake to bans on every other host.

**Decision.**

1. **A separate process.** `warden hub serve` runs as its own unprivileged
   user and systemd unit, with no capabilities, its own SQLite file and no
   access to any host's enforcer.
2. **Hosts push, hosts pull; the hub never connects to a host.** Hosts send
   incidents and actions with the `exporter.http` they already have (the
   outbox, at least once). They fetch shared bans with a periodic `GET` that
   carries only their key and a cursor. Hosts open no port for the hub.
3. **One key per host.** The key names the host, with two scopes (`ingest`,
   `bans:read`). The hub ignores the host field inside records and files each
   one under the key's host, so a host can only write as itself. Records are
   deduped per host, so retries change nothing. Keys are stored hashed and
   can be revoked. Beyond loopback the hub requires TLS. The fleet view has
   its own operator token.
4. **What the hub stores:** hosts, the latest copy of each host's incident
   and action records (OCSF, as exported), and the bans derived from applied
   `block_ip` actions. No raw log lines are sent: the exported records are
   what leaves a host, as with any SIEM (ADR 0011, `sends: host`).
5. **Shared bans are always questions.** Only bans an operator approved on
   their origin host are shared. A ban fetched from the hub becomes a
   `block_ip` proposal with `by: hub:<origin-host>`, for the TTL left at the
   origin, capped by the host's policy. At most 100 such proposals wait at
   once; more are dropped and counted. A ban removed at the origin withdraws
   the proposals still pending elsewhere.
   Policy turns every `hub:` proposal into `ask`, whatever the rules say (a
   hardcoded limit, like model proposals). The host's never_touch, policy and
   enforcer checks all apply. Nothing is banned until that host's operator
   approves.
6. **No loops, no relay.** The hub never offers a ban whose `by` starts with
   `hub:`, and never returns a host's own bans to it.
7. **One customer per hub.** The hub has no notion of tenants. A second
   customer gets a second hub. Nothing is exchanged between hubs.
8. **Off by default.** Without `hub.url` a host pulls nothing; without an
   exporter pointed at the hub it pushes nothing.

**Consequences.**

- An operator sees all of one customer's hosts in one place and gets each
  shared ban as a pending approval with its origin. A host's own decisions
  are unchanged.
- A compromised hub can make every host *ask* about attacker-chosen
  addresses. It cannot ban them, and never_touch still denies the ones that
  matter. A compromised host can do the same through its own key; revoking
  that key stops it.
- A hub outage costs counted retries in each host's outbox and a `hub: warn`
  health item. Detection and enforcement on each host are unaffected.
- Automatic shared bans (`auto` for `hub:` under a rule), consensus across
  hosts and shared state beyond SQLite need a new ADR (#62, #183, G9 #137).
