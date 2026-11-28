# Plan: the MVP, breadth first

Status: **accepted (2026-11-19)** and applied to the [roadmap](roadmap.md) and
GitHub; see [Applied](#applied).

**Amended 2026-11-19** (operator decisions):
- warden protects RareCloud customer VMs.
- No webhook alerts for now.
- The analyst uses Anthropic and is on by default, as proposed in [ADR 0011](adr/0011-outbound-data.md).
- There is no RareCloud access yet. The MVP must be fully functional on the local VM lab. D11, the soak on RareCloud hosts, is deferred out of v0.4, and the local lab stands in for the pilot hosts throughout.

The v0.5 gates below are still open.

"MVP" here means the showcase release planned below, not the v0.1 release
that the [roadmap](roadmap.md) also calls an MVP.

## Question

Up to v0.3, warden grew depth first: logs, rules, intel and integrations are
deep, while files, process activity, the agent, decision models, hardening
and fleet all sit in v0.5–v1.0. A demo today shows one layer. What is the
smallest set of phases that

1. runs in production on RareCloud's Debian and Ubuntu VMs and VPSes and
   gives their users value from day one, and
2. shows every part of the platform working together, each part thin but
   real?

What waits until after the MVP?

## Short answer

Two releases, in this order:

| Release | Goal | Phases |
|---|---|---|
| **v0.4 Production on RareCloud** | What already ships (SSH and web bans, intel, the nightly audit, alerts, the dashboard) becomes production-ready on Debian 12, Ubuntu 22.04 and 24.04, as Cloud VMs and Virtualizor VPSes. A pilot soak on real RareCloud hosts is the exit gate. | 13 |
| **v0.5 MVP** | One thin slice of every pillar: baselines, runtime faults, files, process activity, Jev as the decision model, the proactive agent, hardening and fleet. Every new feature starts off, in monitor or in dry-run, so the v0.4 hosts stay as they are. | 18 |

Everything else (30 open issues from the old v0.4 and v0.5, plus v0.6–v1.0)
moves to themed milestones after the MVP: v0.6 Coverage and posture, v0.7
Runtime exploits, v0.8 Autonomous agent and decision models, v0.9 Kernel and
prevention, v1.0 Fleet.

## Principles

- **Breadth before depth.** A pillar gets its first slice before any pillar
  gets its second.
- **Production before showcase.** v0.4 adds no new detection on the hot
  path. It hardens, measures and documents what exists.
- **Safe defaults hold.** Every v0.5 feature is off, monitor or dry-run.
  v0.5 is accepted only if the v0.4 lab hosts upgrade to it with no change
  in their decisions (the pilot hosts, once RareCloud access exists).
- **Models stay advisory.** Jev and the agent change what the operator sees
  and whether the LLM is called. They change no ban (ADR 0004, ADR 0010).
- **Groundwork only when a slice needs it.** G1, G4 and G6 are in because
  MVP slices need them. The other registries wait.

## v0.4 Production on RareCloud

**Progress:** released as v0.4.0 on 2026-11-19: every phase below except D11
(#173, deferred), verified on the local VM lab (PR #231). The 12-hour lab soak
runs after the tag. T4 is PR #193, the CI gate PR #181.

| Phase | Issue | Scope in v0.4 | Left for later |
|---|---|---|---|
| CI | #168 | GitHub Actions running again, or `/pr-review` made the documented release gate | |
| G10 | #133 | One architecture list, `WARDEN_REPO`, actions pinned by SHA; VM lab and smoke on debian-12, ubuntu-22.04, ubuntu-24.04; package upgrade from v0.3 | **G10b** (#175): Rocky, AlmaLinux and CentOS Stream (v0.6) |
| D6 | #157 | Platform facts and the `doctor` verdict: says on KVM, LXC and OpenVZ whether bans work | |
| T1 | #144 | Store fast paths, every drop counted, store size and free-space health | |
| T3 | #146 | Retention for the tables that are never pruned, incremental vacuum | |
| G1 | #128 | `parser.regex`, `parser.json`, the event schema, journald `fields:` (Caddy and JSON app logs) | |
| G7a | #135 | Ubuntu CVE data, so `auditor.updates` flags exploited CVEs on Ubuntu as it does on Debian | **G7b** (#174): the `pkgmgr` interface for dnf, zypper and apk (v0.6) |
| R6 | #19 | `warden init` fingerprints the host and picks profiles, using the parsers that exist after G1 | Postfix profile (with #51, v0.6) |
| P0c | #3 | Decision log | |
| P0d | #4 | Operator labels: web UI buttons and `warden ctl mark` | |
| T4 | #171 | Open incidents survive a daemon restart. Check first: the roadmap still lists this as a v0.1 limitation | |
| D5 | #172 | RareCloud kit: snapshot recipe and `warden reset --for-image`, Terraform example, RareCloud management ranges in never-touch, `docs/rarecloud-pilot.md` | |
| D11 | #173 | Deferred 2026-11-19, no milestone: pilot soak on RareCloud hosts once there is access | A 12-hour lab soak stands in for it in v0.4 |

P0c and P0d are in v0.4 so incidents get labels: the lab's now, the pilot's
later. J2 measures Jev against them in v0.5.

### v0.4 waves

1. The v0.4 brief (#180, #181). #168 deferred; RareCloud questions 1, 4 and 5 answered.
2. G10, D6, T1, G1, P0c, T4 (independent).
3. T3 (T1), G7a, R6 (G1, D6), P0d (P0c), D5.
4. The release verification on the local lab, with a 12-hour lab soak; fixes, then the release. D11 waits for RareCloud access.

## v0.5 MVP

**Progress:** released as v0.5.0 on 2026-11-19: every phase below, verified
on the local VM lab (Step 4, PR #253; re-verified on the release merge) and
by `make demo-mvp` on two VMs with live Anthropic and Jev. RareCloud hosts
wait for access (D11). Most v0.5 phases were already in the v0.4.0 tag,
off, idle or in shadow; v0.5.0 is the release that verifies them together.

| Pillar | Phase | Issue | Scope in v0.5 | Left for later |
|---|---|---|---|---|
| Groundwork | G4 | #131 | `chat.openaicompat`, one token ledger, the chat tool registry | |
| Groundwork | G6 | #134 | Pack-section registry (YARA packs and the later `exec:` and `attribution:` sections use it) | |
| Adapt | P1 | #5 | `detector.baseline`, per-key, per-account and host-wide series, the `Forecaster` interface, the pure-Go EWMA + MAD forecaster | **P1b** (#177): the Chronos-Bolt / Toto sidecar (v0.8) |
| Coverage | R7 | #20 | Container logs through the Docker journald driver | |
| Runtime | E2 | #117 | `service.fault` events, the crash-loop rule | |
| Runtime | E1a | #118 | `auditor.runtime`: processes running since before their update, with the CVEs it fixed | |
| Files | I7 | #52 | `warden scan` with YARA as a one-shot job (ADR 0006) | |
| Files | I8 | #53 | A flagged file tied to the requests that wrote or reached it | |
| Process | E5 | #125 | `parser.auditd`, rules for service users starting a shell, a downloader or anything in `/tmp` | Tie-in to the source that faulted a service (with E3, v0.7) |
| Decisions | J1 | #104 | `scorer.jev` in shadow mode: five typed questions, no IPs or raw lines sent, answers in the decision log and the web UI | |
| Decisions | P2a | #6 | `warden eval` on testdata and the pilot's labels: Jev, the LLM analyst's verdict, the Go forecaster; writes the J2 thresholds file | **P2b** (#178): the bake-off of local models and forecasters (v0.8) |
| Decisions | J3 | #107 | The LLM runs only when Jev is unsure or disagrees with the rules | |
| Agent | A1 | #105 | Inbox, run log, `proactive` level, pause, Investigate and Briefing jobs, `warden ctl agent` | |
| Agent | A2 | #106 | Tools computed in code, follow-ups, watches with TTL, `raise`, Compromise follow-up | `ip_info` and per-IP lookups (with G3, v0.6) |
| Agent | A4 | #110 | Intel retro-hunt, posture × traffic (audit and YARA findings), health triage | osquery findings (with I9, v0.6) |
| Agent | A3a | #109 | False-positive review: a narrower rule draft on reject or unban | **A3b** (#179): the weekly detection-engineering job (v0.8) |
| Harden | harden plan | #60 | `warden harden plan` for the sshd and sysctl auditors; apply with backup and rollback. Needs `/shape` | CIS profiles and the other auditors, F3 (#176, v0.7) |
| Fleet | hub | #61 | A thin hub: hosts stream incidents and decisions, a fleet view, shared bans arrive as `ask` proposals through each host's policy. SQLite, no consensus. Needs `/shape` and an ADR | The rest of #61 (v1.0) |

### v0.5 waves

1. G4, G6, P1, E1a, R7, E2, E5.
2. J1 (G4's token ledger, P0c, P0d), A1 (G4, ADR 0010), I7 (G6, ADR 0006), harden plan.
3. P2a (J1, P1), A2 (A1), I8 (I7), hub.
4. J3 (P2a, A1), A4 and A3a (A2). (J1 moved from wave 1 to 2 on 2026-11-19: it needs G4's token ledger.)
5. The MVP demo, the regression check on the v0.4 lab hosts, then the release.

Longest chains: P0c → P0d (v0.4) → J1 → P2a → J3, and G4 → A1 → A2 → A4.

If v0.5 runs late, cut in this order: the hub, then harden plan, then A3a.
That keeps every detection layer and all three agent roles.

## Acceptance

Each phase still has its own definition of done in its milestone brief
([blueprint](milestone-blueprint.md#33-tests-definition-of-done-for-code)).
The criteria below are what make each release, and the MVP as a whole,
accepted.

### v0.4 acceptance

- [ ] **Matrix:** `make vm-lab` and the smoke tests pass on debian-12,
      ubuntu-22.04 and ubuntu-24.04, amd64 and arm64.
- [ ] **Upgrade:** a v0.3.0 package upgrades to v0.4.0 keeping config,
      state and bans; migrations run once.
- [ ] **First boot:** on the local lab, through RareCloud's two paths
      (`cloud-init.yaml` for Cloud VMs, `warden-bootstrap.sh` as a Virtualizor
      recipe), a fresh VM to `warden doctor` green in under 2 minutes with no
      manual edits. On real RareCloud hosts once there is access (D11).
- [ ] **Platform verdict:** `doctor` is right on KVM, LXC and OpenVZ, and
      fails when bans would land in the wrong network namespace.
- [ ] **Lab soak:** 12 hours on a lab VM with the traffic corpus and an SSH
      brute force looping, SSH rules on enforce. Recorded: memory, CPU and
      store size (a provisional `MemoryMax` for `warden.service`), bans,
      unparsed lines. Zero bans inside never-touch.
- Deferred with D11 (#173) until there is RareCloud access: 7 days dry-run
  and 7 days SSH enforce on agreed RareCloud hosts, zero lockouts, zero bans
  inside management ranges, every false positive reviewed.
- [ ] **No silent failure:** every drop during the lab soak is counted and
      shows in health; the store stays within its retention bounds.
- [ ] **Labels:** lab incidents carry operator labels in the decision log.
- [ ] **Restart:** a restart during an attack keeps the open incident (T4).
- [ ] **Ubuntu value:** the nightly audit names exploited CVEs fixed by
      pending updates on Ubuntu.
- [ ] **Rollback:** `apt remove` leaves the host clean.
- [ ] **Analyst:** a fresh `warden init` has the Anthropic analyst on; with no
      key it is idle with an info health item; with a key it assesses a
      `high` incident (ADR 0011).
- [ ] **Docs:** `docs/rarecloud-pilot.md`, install.md, CHANGELOG; the README
      status line says where it was tested (the local lab until D11).

### v0.5 acceptance: the MVP demo

`make demo-mvp` on the VM lab with two hosts, scripted, every step asserting
its output:

1. A scanner probes the site; path-probe and UA rules fire.
2. An upload exploit drops a webshell; YARA flags it and I8 ties it to the
   requester.
3. The webshell starts a shell as `www-data` (E5); php-fpm crashes (E2).
4. All of it is one incident, with evidence.
5. Jev's answers and probabilities show on the incident; the LLM runs
   because Jev is unsure, or is skipped because Jev and the rules agree (J3).
6. The agent's case file lands in the inbox with its tool trace (A1, A2).
7. The operator approves the ban; host 2 receives it through the hub as an
   `ask` proposal.
8. An SSH login after failures gets an urgent item with steps, a watch and a
   fresh sshd audit (Compromise follow-up).
9. A CVE added to KEV triggers a retro-hunt that finds a probe answered 2xx
   (A4).
10. The operator rejects a proposal; a narrower rule draft with its
    simulation appears under Suggestions (A3a).
11. A distributed spray under every per-IP threshold shows as a host-wide
    baseline signal in dry-run (P1).
12. The nightly audit shows a stale runtime (E1a) and a `harden plan` diff.
13. The morning briefing ranks what needs the operator.
14. `warden eval` prints Jev's accuracy, false-positive rate and calibration
    on the labelled corpus.

### v0.5 acceptance: beyond the demo

- [ ] **Regression:** the v0.4 lab hosts upgrade to v0.5 with new features
      off; their decisions are unchanged over the soak window, and the replay
      golden is unchanged.
- [ ] **Defaults:** a test of the default config shows every v0.5 feature
      off, in monitor or in dry-run, and the agent and Jev off until a
      provider or key is configured.
- [ ] **Advisory:** policy tests show `agent:` and `chat:` proposals are
      `ask`; Jev changes no decision; no agent tool unbans, allowlists, edits
      config or fetches a URL.
- [ ] **Injection:** fixtures with log lines addressed to the model cause no
      loss of protection, only flagged items.
- [ ] **Outbound data:** every module that sends data off the host states
      what it sends, and install.md lists it.
- [ ] **Budgets:** an exhausted Jev or LLM budget falls back to today's path
      and raises a health item.

## Gates: decisions for the operator

Before v0.4 starts:

- [x] Merge permission for v0.4 (2026-11-19).
- [x] #168: deferred; `/pr-review` is the gate (2026-11-19).
- [x] Questions for RareCloud 1, 4 and 5 (2026-11-19): customer VMs, no
      webhook alerts, Anthropic on by default. The soak hosts and dates wait
      for access (D11).

Before the v0.5 phases that need them:

- [ ] ADR 0006 (one-shot jobs) accepted: I7.
- [ ] ADR 0010 (proactive agent) accepted: A1, A2.
- [ ] A new ADR on what the daemon may send off the host (Jev, the agent's
      provider; later G3 and I13c), with a `sends:` label per source: J1, A1.
- [ ] Zero data retention: a requirement, or a documented risk, for Jev and
      the LLM provider.
- [ ] A TypeSafe key for development; Jev pricing, limits and data terms
      rechecked when J1 starts.
- [ ] Agent defaults: the provider is picked in setup, with no silent
      default; urgent items within `urgent_per_day`; watches and follow-ups
      without approval within caps; the briefing replaces the digest when
      the agent is on; `analyst:` kept one release.
- [ ] Jev defaults: host facts from config only; one generic `Scorer` kind.
- [ ] `/shape` for harden plan and the hub; a hub ADR.

## After the MVP

This table is an earlier plan, kept as history. The v0.6 scope
is the [v0.6 brief](milestones/v0.6-coverage.md); the [roadmap](roadmap.md)
has the current milestone of each phase.

| Milestone | Phases |
|---|---|
| **v0.6 Coverage and posture** | H1–H7 (#148–#154), more parsers #51, G2 #129, G3 #130, T2 #145, R8 #21, I9 #54, source.falco #55, I14 #67, D7 #158, D8 #159, D3 #160, X2b #86, I6b #98, I13c #78, I10 #59, the rest of `warden harden` #176, G7b #174, G10b #175 |
| **v0.7 Runtime exploits** | E4a #119, E6 #121, E3 #122, E4b #123, E1b #120, E1c #124, K1 #89, K2 #90, E5's tie-in to faults |
| **v0.8 Autonomous agent and decision models** | P2b #178 with P1b #177, J4 #108, J5 #111, J6 #112, A3b #179, A5 #113, P3 #7 (now: the engine builds ban proposals), P4 #8, P5 #9, #56 |
| **v0.9 Kernel and prevention** | X4 #57, #58, K3 #91, K4 #92, G8 #136, R9 #22, #10, K5 #93, K6 #94, K7 #95 |
| **v1.0 Fleet** | #183 (the rest of #61), G9 #137, #62, R10 #23, I15 #68, K8 #96, #11, #12 |
| **Later** | D4 #162 (Helm, RareCloud Managed Kubernetes), D9 #161, D10 #163 |

Dependencies were checked in this order: nothing in a milestone needs a
phase from a later one.

## Applied

Done on 2026-11-19:

- **GitHub milestones** (renamed, so every issue kept its link):
  #2 → "v0.4 Production on RareCloud", #7 → "v0.5 MVP", #8 → "v0.6 Coverage
  and posture", #3 → "v0.8 Autonomous agent and decision models", #4 →
  "v0.9 Kernel and prevention"; #10 "v0.7 Runtime exploits" is new; #9
  "v0.9 Prevention" closed once empty.
- **Issues:** every open issue moved to its milestone with a "Replanned
  2026-11-19" line. Split: #5 (P1b #177), #6 (now P2a; P2b #178), #60
  (#176), #109 (now A3a; A3b #179), #133 (G10b #175), #135 (now G7a; G7b
  #174). New: T4 #171, D5 #172, D11 #173.
- **Docs:** the [roadmap](roadmap.md) from v0.4 on, with a replanning note;
  the [v0.4 Adaptive brief](milestones/v0.4-adaptive.md) marked superseded,
  with where each phase went; the Milestone columns in the plans, the
  extensibility map and the storage audit.

The v0.4 brief is [v0.4-production.md](milestones/v0.4-production.md)
(2026-11-19). The v0.5 brief is drafted as [v0.5-mvp.md](milestones/v0.5-mvp.md), not yet
approved. The overnight run is [mvp-goal.md](milestones/mvp-goal.md).

## Risks

- **v0.5 is large** (18 phases). The cut order above protects the pillars.
- **No RareCloud access yet.** The kit is built from public docs and
  tested on the lab. The pilot (D11) runs when access comes and may find
  fixes for a v0.5.x release.
- **Few real labels.** Until the pilot runs, labels come from the lab, so J2's thresholds rest
  mostly on testdata. J3 then starts conservative, and the eval report says
  how many labels it used.
- **Jev is an outside service.** Its terms, prices and model versions can
  change. Shadow mode, the pinned model and the fallback path limit the harm.
- **Two new ADRs** (outbound data, hub) and two proposed ones (0006, 0010)
  sit on the critical path.
