# Milestone blueprint

How we take a roadmap milestone (v0.3, v0.4, …) from "planned" to "released".
Use it every time a milestone starts; run it with `/milestone vX.Y` in Claude Code
(the project skill in `.claude/skills/milestone/` loads this file).

The blueprint is generic. Each milestone gets its own **brief**,
`docs/milestones/vX.Y-<slug>.md`, copied from the [template](#milestone-brief-template)
below. The brief is the single resume point: any session (or person) can pick the
milestone up from it without reading old threads.

```
0 Sync ─► 1 Brief ─► 2 Gates ─► 3 Phase loop (one issue → one branch → one PR) ─► 4 Verify ─► 5 Release ─► 6 Close out
            ▲                         │ repeat per phase, in dependency waves
            └──── brief updated after every merge ◄───────┘
```

## Where things live

| What | Where | Role |
|---|---|---|
| Milestones and their goals | [roadmap.md](roadmap.md), [roadmap-released.md](roadmap-released.md) | open milestones, one `### vX.Y Name` section each; released ones move to the second file |
| Phase design (the "why" and "how") | `docs/*-plan.md`: [decision-models](decision-models-plan.md) (P), [rule-packs](rule-packs-plan.md) (R), [integrations](integrations-plan.md) (I1–I10), [projectdiscovery](projectdiscovery-plan.md) (I11–I15), [SpiderFoot](spiderfoot-plan.md) (S), [prevention](prevention-plan.md) (K), [runtime exploits](runtime-exploits-plan.md) (E), [Jev](jev-plan.md) (J), [agent](agent-plan.md) (A), [distribution](distribution-plan.md) (D), [host coverage](host-coverage-plan.md) (H), [harden](harden-plan.md) (F), [hub](hub-plan.md) (W), [storage audit](storage-audit.md) (T), [quality](quality-plan.md) (Q), [network](network-plan.md) (N), [console](console-plan.md) (M), [RareCloud](rarecloud-plan.md) (Z) | source of truth for scope |
| What is hardcoded, and when each seam lands | [extensibility-map.md](extensibility-map.md) (G) | check before a phase adds a format, provider, action kind or pack section |
| Hard decisions | [docs/adr/](adr/) | must be **accepted** before code that depends on them merges |
| Invariants and module system | [architecture.md](architecture.md), [failure-modes.md](failure-modes.md) | checked by every PR |
| Tracking | GitHub milestone of the same name; one issue per phase with a checklist | what is open |
| Execution plan and status | `docs/milestones/vX.Y-<slug>.md` (the brief) | waves, gates, progress, verification log |
| User-facing record | [CHANGELOG.md](../CHANGELOG.md), [install.md](install.md), `docs/rules.md` | updated in the PR that changes behaviour |

Phase IDs (P0a, R6, I4, X1, D3…) are stable. Use them in branch names, issue and PR
titles, commit subjects and the roadmap.

## Invariants every phase keeps

A PR that breaks one of these needs an ADR first, not a review comment.

1. **Pure Go, no cgo** ([ADR 0003](adr/0003-no-cgo.md)). `CGO_ENABLED=0` builds for linux amd64 and arm64.
2. **Unprivileged daemon, tiny root enforcer** ([ADR 0002](adr/0002-privilege-separation.md)). The enforcer re-checks never-touch, TTL caps and the caller on every request. New privileged or heavy work is a one-shot job ([ADR 0006](adr/0006-one-shot-jobs.md)).
3. **Proposals, not commands.** Detectors, the analyst, chat, feeds and integrations propose; `policy.Decide` decides; only the enforcer acts. Nothing new bypasses policy.
4. **LLM acts only under policy** ([ADR 0015](adr/0015-model-autonomy-under-policy.md), superseding the forced `ask` of [ADR 0004](adr/0004-llm-advisory-only.md); [ADR 0005](adr/0005-web-ui-and-chat-agent.md), [ADR 0010](adr/0010-proactive-agent.md)). `chat:` proposals are always `ask`. `analyst:` and `agent:` proposals are `ask` unless an operator policy rule names them, the model was measured by `warden eval`, and the hardcoded ceilings hold (until J5 and A6 ship in v0.7, always `ask`). No model tool unbans, allowlists or edits config. What leaves the host is labelled ([ADR 0011](adr/0011-outbound-data.md)); the analyst is the one sender `warden init` turns on. Untrusted text reaches a model only through `pkg/llmsafe`.
5. **Protection ships as data.** New rules, packs, feeds and YARA sets are validated, backtested, start in **monitor**, and an operator promotes them. They hot-reload; a bad reload keeps the running set.
6. **Never-touch everywhere.** Any new target kind (prefix, set, container) is checked in the daemon *and* the enforcer.
7. **Reversible and replayable.** Every action is stored with undo info; bans expire. `warden replay` stays the main test harness.
8. **Backpressure never blocks a source.** Drop and count; add a metric and a health signal for every new failure path.
9. **Out of the traffic path** ([ADR 0008](adr/0008-deployment-model-and-integrations.md)). Outside tools contribute *data* (lists, templates) or run as *binaries in jobs*; their Go libraries are not imported into the daemon.
10. **Licences and terms are checked** and written into the plan (date checked, licence, redistribution). Feeds that forbid redistribution are never re-served.

## Step 0: sync (before anything else)

Plans, roadmap, GitHub and code drift quickly. Fix drift first, in a small
`docs/sync-vX.Y` PR, so the brief starts from the truth.

```bash
git fetch origin && git switch main && git pull --ff-only
```

```bash
git log --oneline -15 origin/main
```

```bash
gh api 'repos/{owner}/{repo}/milestones?state=all' --jq '.[] | "\(.number)\t\(.title)\t\(.state)\t\(.open_issues) open/\(.closed_issues) closed"'
```

```bash
gh issue list --milestone "vX.Y Name" --state all --json number,title,state --jq '.[] | "\(.number)\t\(.state)\t\(.title)"'
```

Checklist:

- [ ] Local `main` equals `origin/main`; no unmerged branch carries work this milestone builds on (`git branch -a --no-merged origin/main`).
- [ ] Every phase listed for the milestone in the roadmap **and** in each plan's "Order and milestones" table agrees (same milestone, same IDs).
- [ ] Every phase has exactly one open issue in the GitHub milestone, and no issue in the milestone is missing from the roadmap.
- [ ] Phases left over from earlier, already released milestones are re-homed (roadmap, plan table, issue milestone).
- [ ] Dependencies marked "done" are actually on `main` (grep for the package or command, don't trust the ✅).
- [ ] ADRs the milestone needs exist; note their status.

## Step 1: write the brief

Copy the [template](#milestone-brief-template) to `docs/milestones/vX.Y-<slug>.md`
and fill it from the roadmap section, the plan sections for each phase, and the
issues. Key work in this step:

- **Dependency waves.** Put each phase in a wave: wave A has no unmet
  dependencies, wave B depends only on A, and so on. Phases in the same wave can
  run in parallel sessions (separate worktrees, no shared files).
- **Shared groundwork.** Pull out code two phases both need (a prefix set, a store
  migration, a new module kind) as its own small first PR, so parallel phases don't
  both write it.
- **Definition of done per phase.** Copy the issue checklist, then add the
  observable proof: the command, replay or VM scenario that shows it working.
- **Milestone demo.** One end-to-end story that exercises the goal sentence of the
  milestone. It becomes the release verification.
- **Out of scope.** Copy from the plans so nobody re-opens settled questions.

Commit the brief in its own PR (or with the Step 0 sync PR).

## Step 2: gates

Nothing in a wave starts until its gates are open. Record each in the brief.

- [ ] **ADRs accepted.** A `proposed` ADR that a phase depends on is reviewed and switched to `accepted (date)`, or amended. New decisions (new privilege, new network reach, new action kind, new authority for a model or integration) get a new ADR before code.
- [ ] **Open questions answered.** Each plan's open questions for these phases are resolved or explicitly deferred.
- [ ] **External facts rechecked.** Licences, data formats, API versions and URLs from the plan are rechecked (plans note the date they were checked).
- [ ] **Test assets exist.** Fixtures, corpora, a VM or container to test on.

## Step 3: phase loop

One phase → one issue → one branch → one PR → squash merge into `main`.

### 3.1 Start

```bash
git fetch origin && git switch -c vX.Y/<phase-id> origin/main
```

- Branch names: `vX.Y/i4`, `vX.Y/x1`, `vX.Y/<short-fix-name>`; docs-only: `docs/<topic>`.
- Re-read the phase's plan section, the issue, the ADRs it names and the
  invariants above. If the plan and the code disagree, the code wins, and the plan
  is fixed in the same PR.
- Write a short implementation plan (files, order, tests) before editing. For a
  big phase, use plan mode and split it into commits that each build and pass.

### 3.2 Build, in this order

Not every phase touches every layer; skip what doesn't apply, but keep the order.

1. **Model and store.** `pkg/model` types; `internal/store/migrations/NNNN_<name>.sql` (next number, never edit a shipped migration); store queries with tests.
2. **Module or core package.** A new module registers in `init()` and is blank-imported in `cmd/warden/modules.go`; Linux-only code has `//go:build linux` and a non-Linux stub. A new module *kind* goes into `pkg/module` and [architecture.md](architecture.md).
3. **Config.** New keys with safe defaults (off, monitor, dry-run), validation errors that name the key, `deploy/warden.example.yaml`, and `warden config` / `doctor` checks where useful.
4. **Policy and enforcer.** New action kinds or targets: `policy.Decide`, never-touch in both processes, caps in the enforcer's own config, revert and reconcile after reboot.
5. **Surfaces.** `warden` CLI and `ctl` subcommands, `/v1/...` API, live bus updates, metrics, health.
6. **Dashboard.** Go structs → `make gen-types` → `web/src/api` → page. Run `make web-check`.
7. **Content.** Rule packs with `tests:` fixtures, `rules/*.yaml`, bundled data with source and licence.
8. **Docs.** [install.md](install.md) for operators, `docs/rules.md` for rule authors, [failure-modes.md](failure-modes.md) for new failure paths, CHANGELOG `## Unreleased`.

### 3.3 Tests (definition of done for code)

- [ ] Unit tests next to the code, table-driven, using `pkg/clock` for time.
- [ ] Golden replay unchanged, or regenerated on purpose (`go test ./internal/replay -update`) with the diff explained in the PR.
- [ ] Rule content: `warden rules test --pack FILE --fixtures` and `warden rules coverage`.
- [ ] Linux-only behaviour: `make itest` (nftables) and, for enforcer or two-process changes, `make smoke`.
- [ ] systemd units, packaging or jobs: `make vm-lab`.
- [ ] Dashboard: `make check-types web-check`, e2e where a flow changed.
- [ ] Always: `make vet test lint cross`.
- [ ] The phase's observable proof from the brief, run and its output noted for the PR.

### 3.4 PR

Title: `<Phase-ID>: <what it does>` (for example `I4: feed-driven set blocking`).

```markdown
Closes #N.

## What changes
- **<Area>**: what an operator or rule author now gets, in plain words.
- Defaults: what is off / monitor / dry-run until promoted.
- Docs: which pages changed.

## Tests
- What the new tests cover.
- Commands run: `make vet test`, `make itest`, … (and what they showed).
- Replay golden: unchanged | regenerated because …

## Not in this PR
- Anything from the issue checklist that moved, with the issue it moved to.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
```

Commit subject: `<phase id or area>: <what> (#PR)`; body is a bullet list of
behaviour changes, then `Closes #N`, then the `Co-Authored-By` line.

### 3.5 After merge

- [ ] Brief: tick the phase, add the PR number, note anything learnt that changes later phases.
- [ ] Issue closed by the PR; follow-ups opened as new issues in the right milestone.
- [ ] If the change alters a later phase's design, update that plan section now.

## Step 4: milestone verification

When every phase in the brief is ticked:

- [ ] `origin/main` green on CI (or, while CI is unavailable, the full local matrix: `make vet test lint cross check-types web-check itest smoke`).
- [ ] `make vm-lab` on Debian 12, plus the milestone demo from the brief, step by step, with the output recorded in the brief's verification log.
- [ ] Defaults re-checked on a fresh install (`install.sh` → `warden init` → `warden doctor`): still dry-run, new features off or in monitor.
- [ ] Upgrade from the previous release keeps config, state and bans.
- [ ] arm64 archive runs and its shipped tests pass.

## Step 5: release

On a `release/vX.Y.0` branch:

- [ ] CHANGELOG: `## Unreleased` → `## vX.Y.0 — <date>`, with a one-paragraph summary on top.
- [ ] `var version` in `cmd/warden/main.go`, README status line.
- [ ] Roadmap: section header `— released as vX.Y.0`, items ✅ with PR numbers, leftovers moved (with issue numbers) to later milestones. Then move the section to the end of `docs/roadmap-released.md` (as `## vX.Y …`), add its row to the Released table in `docs/roadmap.md`, and repoint links to its anchor (`grep -rn 'roadmap.md#vX' docs`).
- [ ] PR body lists what was verified (copy the brief's verification log).
- [ ] Merge, tag `vX.Y.0` on `main`, let the release workflow build, sign and publish; check the release assets and checksums.
- [ ] **While GitHub Actions is down (#168): build locally**, as for v0.3.0. Run `git tag -a vX.Y.0 -m "vX.Y.0"` on the merge commit, then `git push origin vX.Y.0`, then `GITHUB_TOKEN=$(gh auth token) goreleaser release --clean --skip=sign,sbom`. The release notes start with the "Built locally, not signed" paragraph from v0.3.0, which tells hosts with cosign how to install the `.deb` directly. Check that the assets match v0.3.0's list (archives, `.deb`, `.rpm`, `checksums.txt`, `install.sh`, the RareCloud scripts).

### A point release between milestones

When a host needs merged work before its milestone ends (v0.5.1 shipped the
dpkg-lock fix and Z1 for RareCloud), cut `vX.Y.Z` from `main`, with Z one
above the last release, on a `release/vX.Y.Z` branch:

- [ ] It ships everything on `main`. Check what that is first: `git log
  --first-parent vX.Y.(Z-1)..origin/main`, no half-merged phase, and every
  migration, new config key, default and unit change since the last
  release listed under `### Upgrading from vX.Y.(Z-1)`.
- [ ] CHANGELOG: `## Unreleased` → `## vX.Y.Z — <date>` with a short
  summary that says it is a point release, and a fresh empty
  `## Unreleased` on top. Dependency bumps get a `### Dependencies` entry.
- [ ] `var version` in `cmd/warden/main.go`, README status line, a
  progress-log line in the milestone's brief, one line under the roadmap's
  Released table. No roadmap section moves.
- [ ] Verify on the release branch, rebased on current `main`, on fresh VMs: `make vet test cross
  check-types check-notices web-check` (and `make lint` if golangci-lint
  is installed), `make itest smoke`, `make vm-lab-matrix`,
  `WARDEN_UPGRADE_FROM=<last release, no v, e.g. 0.5.0> make
  vm-lab-upgrade`, and the labs of what the release is for.
- [ ] Tag, build and check the assets as above. A normal release, not a
  pre-release: `install.sh` and the bootstrap install
  `releases/latest`, and a pre-release never becomes latest. The next
  milestone release keeps its `vX.(Y+1).0` and tests upgrades from this one.

## Step 6: close out

- [ ] GitHub milestone closed with 0 open issues.
- [ ] Each plan's **Progress** line updated (which phases are done, with PRs).
- [ ] [architecture.md](architecture.md) "Planned" sections moved into the main text for what shipped.
- [ ] ADR statuses current; superseded ones marked.
- [ ] `CLAUDE.md` files (root, `web/`, `internal/enforcer/`, `modules/`, `rules/`) still match the commands, layout and invariants.
- [ ] Brief status set to `released vX.Y.0`; it stays as the record.
- [ ] Merged branches deleted; worktrees cleaned.
- [ ] Step 0 for the next milestone.

## Working with Claude Code

- **New work:** `/shape "<requirement>"` researches it, compares three strategies, and after you pick one writes the plan section, roadmap rows, issues and any ADR draft. Its phases carry `Proof:` and `Files:` lines, so the brief and `/phase` can use them as they are.
- **Kick-off:** `/milestone vX.Y` runs Steps 0–2 and stops for your approval of the brief and gates.
- **One session per phase.** After the brief is approved, each wave's phases can run in parallel sessions, each in its own worktree on its own `vX.Y/<id>` branch, with the brief and its plan section as the whole prompt. Phases that touch the same files run one after another.
- **A phase end to end:** `/phase <ID>` runs Step 3 for one phase, and `/phase` with no ID picks the next unblocked one from the brief. It stops for you three times: the plan, the push, and the merge. `/phase --wave` starts a session per unblocked phase of the current wave. `/phase --auto` runs unattended. It works only under a dated Autonomy decision in the brief, and it keeps every Stop condition and the never-list. For an unattended run with several phases, start lane sessions on the operator's turn (the app refuses to start sessions on wake-up turns), each running `/phase --queue --auto <milestones>`: the lane only picks and claims, and each phase runs in a fresh subagent, so no context carries more than one phase. A lane that works phases in its own context reaches about 1M tokens (2026-11-19 run, [session audit](../.claude/skills/session-audit/SKILL.md)). CI and review go through `/pr-review`, which runs the checks locally and posts a `local-ci` status on the PR.
- **Resume:** a new session reads the brief first, then `gh issue view N`, then the plan section. Old threads are not needed.
- **Approvals stay with you:** accepting ADRs, merging, tagging, promoting packs or feeds out of monitor, and anything that pushes.

## Milestone brief template

```markdown
# vX.Y <Name>: milestone brief

Status: planning | gates open | in progress (wave N) | verifying | released vX.Y.0
GitHub: milestone #M · Roadmap: [vX.Y](../roadmap.md#…) · Last synced: YYYY-MM-DD

## Goal
<The roadmap's goal sentence.> Done means: <the milestone demo in one line>.

## Starting point
- `origin/main` at <sha> (<last release>).
- Already on main that this builds on: <phase (PR)>, …
- Drift fixed in Step 0: <what, PR>.

## Phases
| ID | Issue | Plan | Wave | Depends on | Gate | Status |
|---|---|---|---|---|---|---|
| I4 | #42 | [integrations I4](../integrations-plan.md#…) | B | I3, groundwork | ADR 0007 accepted | ☐ |

## Gates
- [ ] ADR NNNN accepted (currently: proposed)
- [ ] Open question: … → decision
- [ ] Rechecked: licence / format / API of … (date)

## Shared groundwork
- <package or migration two phases need> → first PR, branch `vX.Y/groundwork-<name>`

## Waves
- **A (start now, parallel):** …
- **B (after A):** …

## Per-phase definition of done
### I4
- [ ] <issue checklist items>
- Proof: <command / replay / VM scenario and expected result>

## Milestone demo
1. … 2. … 3. … (expected result at each step)

## Risks
- <risk> → <mitigation>

## Out of scope
- …

## Progress log
- YYYY-MM-DD: <what merged (PR), what changed in the plan>

## Verification log
- YYYY-MM-DD, build <sha>: <command or scenario> → <result>
```
