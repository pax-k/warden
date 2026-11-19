# Policy: how warden decides

Nothing in warden acts on its own. Rules, the analyst, the chat agent, SOAR
scripts and promoted feeds only **propose**; the policy engine
(`internal/policy`) **decides**; the root enforcer **executes**, after checking
never-touch and TTL limits again on its own. This page describes the middle
step: the `policy:` section of `warden.yaml` and the order in which a decision
is made.

```yaml
policy:
  mode: dryrun                 # dryrun | enforce
  never_touch: [10.0.0.0/8, 203.0.113.7]
  rate_limit: { max_actions: 60, per: 1h }
  max_ttl: 168h
  escalation:
    block_ip: [1h, 24h, 168h]
  rules:                       # first match wins
    - match: { kind: block_ip, by: "rule:*", confidence: "<2" }
      decide: ask              # low-confidence rules ask first
    - match: { kind: block_ip, by: "rule:*", max_ttl: 24h }
      decide: auto
  default: ask
```

## Verdicts

| Verdict | Meaning |
|---|---|
| `auto` | Sent to the enforcer and applied at once. |
| `ask` | Waits for an operator: `warden ctl approve <id>` / `reject <id>`, or the dashboard's Actions page. |
| `deny` | Refused and logged with the reason. |
| `dryrun` | Recorded as "would have …" and never sent to the enforcer. |

## Who proposes: `by`

Every proposal carries who made it. Policy rules match it with a glob.

| `by` | Source | Notes |
|---|---|---|
| `rule:<id>` | a detection rule (`detector.threshold`, `detector.pathprobe`, rule packs) | |
| `analyst:<name>` | the LLM analyst | never `auto` today; from v0.7, `auto` only under a rule that names it ([ADR 0015](adr/0015-model-autonomy-under-policy.md)) |
| `agent:<job>` | the proactive agent's jobs (`agent:investigate`) | never `auto` today; from v0.7, `auto` only at `agent.level: act` and under a rule that names it (ADR 0015) |
| `chat:<name>` | the dashboard chat agent | never `auto` (ADR 0005) |
| `hub:<host>` | a ban an operator approved on another host, shared through warden-hub | never `auto` (ADR 0013) |
| `soar:<key>` | a SOAR or script with a `proposals:write` integration key | `ask` unless a rule names it (below) |
| `feed:<list>` | a promoted feed set (`block_set`) | the promotion is the decision (below) |

Operator actions (approve, reject, unban, promote) are not proposals; they are
recorded with the actor that made them.

## Decision order

For a `block_ip` proposal:

1. **Target.** Not an IP address → `deny`. Inside `never_touch` → `deny`
   ("target is in never_touch"). Not a unicast address → `deny`. Loopback and
   the unspecified addresses are always in `never_touch`.
2. **TTL.** The proposal's TTL is raised to the escalation step for this
   target's previous offenses (1h, then 24h, then 7 days by default; dry-run
   decisions made before you switched to enforce do not count), then capped
   at `max_ttl`. A `hub:` proposal is not escalated: it keeps the time left
   at its origin, capped at `max_ttl`. `max_ttl` itself is
   capped at 30 days. A ban always has a TTL.
3. **Rules.** The first rule whose `match` fits sets the verdict; if none
   fits, `default` (default `ask`).
4. **Hard limits**, applied after the rules whatever they say:
   - `analyst:`, `chat:` and `agent:` proposals are turned from `auto` into `ask`,
     and so are `hub:` proposals, which another host's operator approved.
     Planned for v0.7 ([ADR 0015](adr/0015-model-autonomy-under-policy.md)):
     `analyst:` and `agent:` stay `auto` when the matching rule's `by` names
     them and the model was measured, within hardcoded ceilings;
   - `soar:` proposals are turned from `auto` into `ask` unless the matching
     rule's `by` itself starts with `soar:`; a catch-all rule or the default
     never makes them automatic;
   - an address on a bundled warninglist (CDN, crawler, research scanner;
     `enricher.warninglist`) is turned from `auto` into `ask` unless the rule's
     `labels.confidence` is 3;
   - a **CDN or WAF edge** (`enricher.cdncheck`) is denied unless the matching
     rule has an `edge:` condition. Banning an edge blocks its real users and
     misses the attacker behind it.
5. **Monitor mode.** A proposal from a rule pack that has not been promoted
   becomes `dryrun` ("rule in monitor mode"). Its incident is still recorded.
6. **Rate limit.** More than `rate_limit.max_actions` automatic actions within
   `rate_limit.per` → `dryrun`, so a flood of detections cannot ban the
   internet.
7. **Global mode.** With `mode: dryrun` every verdict except `deny` becomes
   `dryrun`.

A `notify` proposal skips step 1 and the TTL. A `block_set` (a promoted feed,
[ADR 0007](adr/0007-feed-derived-blocking.md)) skips rules, escalation and the
rate limit, because promoting the feed was the operator's decision: it is
denied if any of its prefixes overlaps `never_touch`, its TTL is capped at
`max_ttl`, and global dry-run still applies.

The enforcer repeats the never-touch and TTL checks with its own copy of the
list, so a compromised daemon still cannot ban your addresses.

## Match fields

All conditions in a `match` must hold. Empty conditions match anything.

| Field | Matches | Example |
|---|---|---|
| `kind` | action kind, glob | `block_ip` |
| `by` | who proposed it, glob | `rule:ssh-*`, `soar:playbooks` |
| `max_ttl` | only if the TTL after escalation is at most this | `24h` |
| `confidence` | the proposing rule's `labels.confidence` (0–3) | `">=3"` |
| `spoofable` | `labels.spoofable` (0–3) | `">=2"` |
| `attack` | any ATT&CK technique id in `labels.attack`, glob | `"T1110*"` |
| `kev` | a CVE in `labels.cve` is (true) or is not (false) on the CISA KEV list (`enricher.cve`) | `true` |
| `edge` | the target is a CDN/WAF edge, `kind:provider` glob; the only way to let an edge ban through | `"waf:cloudflare"` |

`confidence` and `spoofable` take `>=`, `<=`, `>`, `<`, `=` or a plain number.
A proposal without labels matches no rule that has a label condition. Labels
come from the rule that fired; see [rules.md](rules.md#labels).

## Recipes

```yaml
policy:
  rules:
    # Ask before banning anything whose source could be forged.
    - match: { kind: block_ip, spoofable: ">=2" }
      decide: ask
    # Probes for known exploited CVEs: block at once.
    - match: { kind: block_ip, by: "rule:nuclei-cves-*", kev: true }
      decide: auto
    # A SOAR playbook may ban for up to a day without asking.
    - match: { kind: block_ip, by: "soar:soar-playbooks", max_ttl: 24h }
      decide: auto
    # Short automatic bans from rules; long ones (third offense) ask.
    - match: { kind: block_ip, by: "rule:*", max_ttl: 24h }
      decide: auto
  default: ask
```

## Seeing and testing decisions

- `warden rules test --repeat 5 '<log line>'` shows the verdict a line would
  get, with the reason, without a daemon.
- `warden replay -c CONFIG LOGS…` runs whole log files through the pipeline
  and lists every decision.
- `warden ctl actions --status dryrun|pending|applied|denied` lists what the
  running daemon decided; every decision carries its reason (`rule 2; mode=dryrun`).
- The dashboard's System page shows the policy as loaded, with every matcher.

Policy changes apply with `systemctl reload warden`; changes to `never_touch`
or `max_ttl` also need `systemctl reload warden-enforcer`, which keeps its own
copy.
