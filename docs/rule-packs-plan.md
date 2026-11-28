# Plan: rule packs, profiles and container coverage

Status: R0–R5 shipped in v0.2.0 (2026-11-18), R6 in v0.4.0 (PR #191), R7 in v0.5.0 (PR #241); R8 (v0.6), R9 (v0.9) and R10 (v1.0) planned. Phases are marked R0…R10 in the
[roadmap](roadmap.md). Replanned 2026-11-19: see [MVP plan](mvp-plan.md). Ideas come from reviewing GoodBoy Guard, an
in-container runtime firewall: what fits a host daemon that reads logs, and
what does not.

**Progress:** R0–R5 shipped in v0.2.0 (#25, #28–#31, #33); see the
[roadmap](roadmap.md) for what each delivered. R6 shipped in v0.4.0 (#19, PR #191). R7 shipped in v0.5.0 (#20, PR #241). R8–R10 are open (#21–#23). Pack tests,
which complement the backtest, shipped as I2 in the [integrations plan](integrations-plan.md) (#39).

## Principle

New protection should ship as **data, not a release**. A rule pack is a file:
it is checked against stored events before it goes live, it starts in
**monitor** mode, and it reloads without a restart. Setup should start from what
is actually running on the host, not from a blank config. Containers on the
host are covered as far as a host daemon can honestly reach, and no further.

```
rule pack (file / feed) ─► validate ─► backtest on stored events ─► monitor
      ─► operator promotes ─► enforce          (hot reload; old set kept on error)
fingerprint host ─► profiles (merged) ─► proposed config ─► operator reviews
```

## What existed when this plan was written (v0.1)

| Piece | State |
|---|---|
| Threshold rules | YAML; `rule_files` globs, loaded at startup only |
| Path probes | Patterns compiled into `modules/detector/pathprobe` (`extra_patterns` in config) |
| Reload | SIGHUP reloads **policy** only (`cmd/warden/main.go`) |
| Live rules | Approved chat drafts attach at runtime via `Engine.AddDetector` / `RemoveDetector` and are written to the rules dir |
| Backtest | `drafts.Simulate` replays rules against stored events |
| Monitor per rule | Possible but manual: global `mode: enforce` plus a policy rule `{match: {by: "rule:<id>"}, decide: dryrun}` |
| Containers | nftables chain hooks prerouting at raw priority, so bans also cover Docker-published ports |
| Behind a CDN | No real-client-IP handling; bans hit the CDN edge address or nothing |

## R0: docs, where warden fits

- README section: where warden fits next to fail2ban, CrowdSec, Falco, an edge
  WAF and in-app security. One table: where it runs, what it sees, what it
  can block.
- Attack walkthrough doc: before disclosure / at disclosure / during attacks /
  if it lands, mapped onto warden's pipeline (rules, rule pack, policy,
  enforcer, analyst, audit).
- State plainly that bans cover Docker-published ports, and that behind a CDN
  they don't work yet (R9).

## R1: rule packs

- A pack is one YAML file with metadata and rules for any detector that
  takes rules:

  ```yaml
  pack:
    id: cve-2026-12345
    version: 3
    description: Payloads for the FooCMS template injection
    references: [https://nvd.nist.gov/vuln/detail/CVE-2026-12345]
    mode: monitor            # monitor | enforce; default monitor
    expires: 2027-03-01      # optional; pack goes inactive after this date
  threshold:
    - id: cve-2026-12345-probe
      match: { kind: http.req, path: "*/foo/render*" }
      ...
  pathprobe:
    - { contains: "{{constructor", weight: 3 }
  ```

- Move `pathprobe.DefaultPatterns` into a built-in pack (`go:embed`), so the
  defaults use the same format as everything else. Config `patterns` /
  `extra_patterns` keep working.
- Loaded from `rules.d/*.yaml` (the existing `rule_files` globs keep working).
- Pack and rule ids must be unique; a clash fails validation for that pack only.
- `warden rules list` shows packs, versions, mode and source file.

## R2: hot reload

- Watch the rules directories (fsnotify, pure Go) and debounce; SIGHUP also
  reloads rules, not just policy; `warden ctl rules reload`.
- Build and validate the new rule set completely, then swap it in with
  `AddDetector` / `RemoveDetector`. If anything fails, keep the old set, log
  the error and show it in the dashboard.
- Window state of unchanged rules survives a reload; changed rules start
  fresh.
- Reloads are recorded (pack id, version, file hash, who / what triggered it)
  and published on the live bus so the dashboard updates.

## R3: monitor mode and backtest per pack

- `mode: monitor` on a pack or rule becomes a policy override `dryrun` for
  `by: rule:<id>`, applied after the operator's policy rules. Never-touch
  and rate limits still apply first.
- A new pack starts in monitor unless it says `enforce` **and** comes from
  the operator's own rules dir. Feed packs (R10) always start in monitor.
- On load, run `drafts.Simulate` over the last N days (default 7) and store the
  result: incidents, would-block count, distinct targets, any never-touch
  hits.
- Dashboard: per pack, "would have blocked N in monitor", sample matches,
  and a Promote button (an operator action). The chat agent can draft packs
  but not promote them (ADR 0005).
- As shipped: mode is set per pack, not per rule. A promotion is stored in
  the data dir, keyed by pack id and version, so a new version starts in its
  declared mode again. The pack file is not rewritten: under
  `ProtectSystem=strict` the daemon cannot write `/etc`.
- `warden rules test --pack file.yaml --since 7d` does the same from the CLI.

## R4: user-agent class

- `parser.nginx` sets `ua_class`: `scanner` (sqlmap, nikto, nuclei, zgrab,
  masscan…), `tool` (curl, python-requests, Go-http-client), `bot`
  (declared crawlers), `browser`, `empty`.
- Patterns live in a built-in pack, so they update like any other rule.
- Default rule: `ua_class: scanner` scores high enough to fire on the first
  request (`pathprobe` weight 3 equivalent).
- Feeds P0b: the evidence builder already lists UA class as a fact.

## R5: failure behaviour

Write down what happens today, then make the choices settings:

| Failure | Choice |
|---|---|
| Enforcer unreachable | queue proposals with a bound and retry, or drop and alert |
| Rule pack fails to parse | keep the old set (default) or refuse to start |
| Store full / slow | already drop and count; add an alert threshold |
| Analyst over budget / down | skip and note it in the incident (current) |

Every failure path gets a metric and shows on the dashboard health tile.

## R6: fingerprinting and profiles

Shipped in v0.4.0 (#19, PR #191). What shipped, where it differs from the first sketch:

- `warden init` reads `catalogue/services.yaml` (sshd, nginx, Apache, Caddy,
  Traefik) and picks a profile for each service whose log the warden user
  can read. Systemd units, packages and listening ports add to the reason; a
  port alone is not evidence. php, wordpress, node, postgres and docker
  profiles wait for parsers and H1's service catalogue (v0.6); postfix waits
  for #51.
- A profile (`catalogue/profiles/<name>.yaml`) holds parsers, detectors,
  enrichers, auditors and pack dirs. Sources stay in `warden.yaml`, written
  by init, because log paths differ per host; so do policy rules, whose
  order matters and would otherwise land behind the profile's.
- Merge order `base → profiles named in warden.yaml → /etc/warden/conf.d/* →
  warden.yaml`. Maps merge deep; later scalars win; lists append; `!replace`
  on a value replaces. Same code for profiles and `conf.d`, in
  `internal/config/merge.go`, used by the daemon and the enforcer.
- init prints the proposal with a reason for each profile; `--write` writes
  it after a backup, always `mode: dryrun`.
- `warden config explain` prints the merged config with the source of each
  value.

## R7: container logs

- Recommend the Docker `journald` log driver; `source.journald` already
  reads it. Map `CONTAINER_NAME` / `CONTAINER_ID` / `IMAGE_NAME` to event fields.
- Pick a parser per container by name or image pattern (an nginx container
  gets `parser.nginx`).
- Events and incidents carry the container name; the dashboard filters on it.
- Do not read `/var/lib/docker/containers/*` (root-only) or the Docker socket
  (root-equivalent) from the daemon.

As built (2026-11-19): a `source.journald` with `containers:` (rules of
`name` and/or `image` globs and a `tag`) reads `_COMM=dockerd` entries and
keeps only those journald marks `_UID=0`. A container no rule covers, or a
line another process forged with `CONTAINER_NAME`, is skipped and counted.
The core copies `container` and `image` onto events, and incidents list up
to 8 containers. `warden.service` adds `InaccessiblePaths` for
`/var/lib/docker`, `/run/docker.sock`, `/run/containerd` and
`/var/lib/containerd`; a test checks the unit and that no daemon code names
those paths, and the lab smoke checks it on a host with Docker.

## R8: container posture audit

- Findings: privileged containers, added capabilities, running as root,
  Docker socket mounted, host network / PID namespace, ports published on
  `0.0.0.0`, writable root filesystem, `:latest` images.
- Reading this needs the Docker API, which is root-equivalent. The daemon must
  not get it (ADR 0002). Run it as a **separate one-shot job**,
  `warden audit containers`: no network, read-only API calls only, findings
  handed to the daemon over the ctl socket, started by a systemd timer.
  [ADR 0006](adr/0006-one-shot-jobs.md) (accepted 2026-11-19) adds these
  jobs to ADR 0002.
- The Docker socket has no read-only mode, so the job is root-equivalent
  whether it runs as root or in the docker group. The
  [ADR 0006 point 3 amendment](adr/0006-one-shot-jobs.md#amendment-2026-11-28-root-equivalent-container-jobs)
  (proposed) covers this. R8 builds the first root job; H7
  (`warden audit host`) reuses its unit and socket client.
- Podman: the same auditor against the rootless socket where available.

## R9: proxy deny-map actuator (behind a CDN)

- Behind Cloudflare or a load balancer, nftables sees the edge's address, not
  the client's. Blocking has to happen in the HTTP proxy.
- Parser: trust `X-Forwarded-For` / `CF-Connecting-IP` only from configured
  `trusted_proxies` CIDRs (ship the published CDN ranges as data); add CDN
  ranges to never-touch for the nftables actuator.
- `actuator.nginxmap` / `actuator.caddy`: the enforcer writes a deny map
  file with TTLs and reloads the proxy. Same receipts, expiry and reconcile
  as nftables.
- This is not an inline proxy. warden stays out of the request path.

## R10: signed rule feeds

- Packs from a URL, signed (minisign or Sigstore). Verified before
  validation; unsigned or badly signed packs are rejected.
- Always start in monitor (R3); the operator chooses which feeds may
  auto-promote after N days without a never-touch hit or rejection.
- Distributed by warden-hub in fleet mode.

## Order and milestones

R1 → R2 → R3 in order (each builds on the one before). R0, R4 and R5 can start now and in
parallel. R6 needs R1 (profiles name packs). R7 and R8 are independent.
R10 needs R3.

| Milestone | Phases | Issues |
|---|---|---|
| v0.2 More signal (released) | R0, R1, R2, R3, R4, R5 | #13–#18 |
| v0.4 Production on RareCloud | R6 | #19 |
| v0.5 MVP | R7 | #20 |
| v0.6 Coverage and posture | R8 (uses the ADR 0006 job pattern v0.5 shipped for I7: a subcommand and unit per job, like `warden scan` and `warden audit runtime`, not a generic runner) | #21 |
| v0.9 Kernel and prevention | R9 (with the other new actuators) | #22 |
| v1.0 Fleet | R10 | #23 |

Since G6a (#134, v0.5), pack sections are a registry
([extensibility map](extensibility-map.md#g6-pack-section-registry)): today
`threshold`, `pathprobe` and `ua_classes` (now also in operator packs), so the runtime-exploits sections (`attribution:`,
`shape:`, v0.7), YARA (I7), osquery (I9) and later `exec:` (K4) packs get
fixtures, backtest, coverage and monitor → promote without special cases. R7 also picks up an explicit `parser:` on sources and G1's generic
parsers (#128).

## Out of scope

- **Inline reverse proxy / WAF.** It would put warden in the request path,
  where it has to choose between fail-open and fail-closed, and it breaks
  "backpressure never blocks a source". R9 blocks in the proxy you
  already run.
- **Running as PID 1 / supervising the app.** systemd already does this.
- **In-container agents.** warden is a host daemon; managed platforms
  without a host (Fargate, Cloud Run, Fly) are not a target.
- **Docker socket in the daemon.** Only the one-shot audit job (R8) gets it.
