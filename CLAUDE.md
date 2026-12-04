# warden

A security daemon for Linux servers, shipped as one static Go binary. It reads
SSH, web and system logs, bans attackers with expiring nftables sets, audits
the host nightly, and can ask an LLM to explain an incident. The README covers
what it does for users. This file covers what you need to change it safely.

**The rule behind everything:** detectors, models, feeds and integrations
*propose*; `policy.Decide` *decides*; only the root enforcer *acts*. The
daemon runs as an unprivileged user. The enforcer is a second process of the
same binary, with root and `CAP_NET_ADMIN` and no network.

## Invariants

A change that breaks one of these needs an ADR first. The full list is
"Invariants every phase keeps" in
[docs/milestone-blueprint.md](docs/milestone-blueprint.md).

- **No cgo** ([ADR 0003](docs/adr/0003-no-cgo.md)). `CGO_ENABLED=0` for
  linux/amd64 and arm64. Don't add a dependency that needs cgo.
- **The enforcer stays tiny** ([ADR 0002](docs/adr/0002-privilege-separation.md)).
  It re-checks never-touch, TTL caps and the caller on every request. New
  privileged or heavy work runs as a one-shot job
  ([ADR 0006](docs/adr/0006-one-shot-jobs.md)).
- **The LLM acts only under policy** ([ADR 0015](docs/adr/0015-model-autonomy-under-policy.md),
  which supersedes the forced `ask` of [0004](docs/adr/0004-llm-advisory-only.md);
  [0005](docs/adr/0005-web-ui-and-chat-agent.md),
  [0010](docs/adr/0010-proactive-agent.md)). `chat:` proposals are always
  `ask`. `analyst:` and `agent:` proposals are `ask` unless an operator
  policy rule names them, `warden eval` measured the model on the host, and
  the hardcoded ceilings hold (`block_ip` on the incident key, ≤ 24h, own
  rate limit, breaker). Until J5 and A6 ship (v0.7) they are always `ask`.
  Models never get a tool that unbans, allowlists or edits config. Untrusted
  text (log lines, user agents, paths) reaches a model only through
  `pkg/llmsafe`.
- **Safe defaults.** New config keys default to off, monitor or dry-run.
  New rules, packs and feeds start in **monitor**; only an operator promotes
  them. Never flip a default to enforce. One named exception
  ([ADR 0011](docs/adr/0011-outbound-data.md)): `warden init` writes the
  Anthropic analyst on, idle until a key is set. Every module that sends
  data off the host declares a `sends:` label.
- **Some limits stay hardcoded on purpose.** Don't make them configurable;
  see "Keep hardcoded" in [docs/extensibility-map.md](docs/extensibility-map.md).
- **Never-touch is checked in both processes**, including for any new target
  kind.
- **Backpressure never blocks a source.** Drop and count. Every new failure
  path gets a metric, a health signal and a line in
  [docs/failure-modes.md](docs/failure-modes.md).
- **Out of the traffic path** ([ADR 0008](docs/adr/0008-deployment-model-and-integrations.md)).
  Outside tools contribute data or run as binaries in jobs. Their Go
  libraries are not imported into the daemon.

## Layout

| Path | What |
|---|---|
| `cmd/warden` | CLI (cobra). `modules.go` blank-imports every built-in module. |
| `pkg/model`, `pkg/module` | The stable plugin API: domain types, module interfaces, `module.Register`. |
| `pkg/clock`, `pkg/llmsafe` | Injectable time for tests; sanitising untrusted text for LLMs. |
| `internal/core` | Engine: pipeline, bus, incidents, analyst and audit loops. Imports no concrete module. |
| `internal/policy` | `Decide`: proposals become auto, ask, deny or dry-run. |
| `internal/enforcer` | The root process and its unix-socket RPC. |
| `internal/store` | SQLite (modernc, pure Go). Migrations live in `migrations/NNNN_*.sql`. Code takes the role interfaces in `roles.go`, not `*store.Store`; a new table gets its own role, and a new `*Store` method goes into a role. Events are written in batches: code that reads them right after a signal calls `Flush` first, and its test must not flush for it. |
| `internal/{evidence,correlate,intel,packs,integrations,chat,drafts,web,ctl,replay,…}` | The rest of the core. |
| `modules/<kind>/<name>` | Sources, parsers, enrichers, detectors, actuators, analysts, chat, auditors, exporters, notifiers. |
| `rules/*.yaml` | Default detection rules, installed to `/usr/share/warden/rules/`. |
| `packs/` | The generated CVE pack and example packs. |
| `web/` | React dashboard, embedded with `-tags ui`. |
| `testdata/` | Sample logs, dev configs, replay goldens, traffic corpora. |
| `deploy/` | systemd units, Docker test images, VM lab, packaging, demos, `warden.example.yaml`. |
| `docs/` | Architecture, ADRs, plans, roadmap (released milestones in `roadmap-released.md`), milestone briefs. |

## Commands

| When | Run |
|---|---|
| Any Go change | `make vet test` (`vet` also runs with `GOOS=linux`, so it catches Linux-only code on macOS) |
| Before a PR | `make vet test cross check-types`, plus `make lint` if `golangci-lint` is installed, and `make check-notices` when go.mod or web dependencies changed |
| A PR is open | `/pr-review <N>`. GitHub Actions is off; this runs the CI checks locally, reviews the diff, and posts a `local-ci` status and one comment. `--fix` also pushes fixes to the PR branch, only when the user types it, or under `/phase --auto` when the brief's Autonomy decision allows it |
| Right before merging | Rebase onto current `origin/main` and run `make vet test cross check-types` again. A sibling PR may have changed a signature or a generated type (#83, #166). |
| Changed a struct the dashboard reads | `make gen-types`, then commit `web/src/api/gen` (`make check-types` fails otherwise) |
| Frontend change | `make web-check`; `cd web && pnpm e2e` when a flow changed |
| Changed replay output on purpose | `go test ./internal/replay -update`, and explain the golden diff in the PR |
| Rule or pack content | `make build`, then `./bin/warden rules test --pack FILE --fixtures` and `./bin/warden rules coverage` |
| nftables, enforcer or two-process code | `make itest`, `make smoke` (Docker or OrbStack, privileged) |
| systemd units, packaging or jobs | `make vm-lab` (Lima), on fresh or reset VMs: a pass on a VM that still holds an older store or install is not evidence (#239, #254). A file installed on hosts goes in five places: `.goreleaser.yaml` `archives` files and `nfpms` contents, `scripts/install.sh`, `scripts/release.sh`, and the manual install in docs/install.md. Release files are named one by one, never as a directory glob (#141, #228, #257). A new one-shot job unit sets `PrivateNetwork=yes` and `IPAddressDeny=any` (ADR 0006 point 2) and goes into the job loop in `deploy/vm/guest-smoke.sh`, which names units one by one. |
| See the dashboard | `make dev` (replayed data on http://127.0.0.1:9478, token printed) or `make dev-live` |

Judge a `make` run by its exit status, not by grepping its output: a compile
error has no `FAIL` line.

**CI is not running** (since 2026-11-18 every GitHub Actions run ends in
`startup_failure`, #168). Until `gh run list` shows runs that start, nothing
is checked for you: run the checks above locally (or `/pr-review`), and list
any you didn't run under "Not run" in the PR.

Build tags: `ui` embeds the dashboard (plain `make build` needs no Node).
`linux && itest` marks tests that need root and real nftables. Linux-only code
has `//go:build linux` and a `!linux` stub, so `make test` passes on macOS.

## Generated files: don't edit by hand

- `web/src/api/gen/`: from Go structs via tygo (`tygo.yaml`). Run `make gen-types`.
- `packs/nuclei-cves.yaml`: run `make cve-pack`.
- `packs/yara-signature-base.yaml`, `yara-reversinglabs-linux.yaml`,
  `yara-bartblaze.yaml`: run `make yara-packs` (pins in the Makefile).
- `testdata/corpus/*.log.gz`: run `make corpus`.
- `deploy/rarecloud/warden-vpsapps-tail.sh`: from `warden-bootstrap.sh`. Run `make vpsapps-tail`.
- `testdata/replay` goldens: run `go test ./internal/replay -update`.
- `internal/web/dist/`: build output of `make web` (gitignored).
- `web/src/components/ui/`: shadcn components. Add them with the shadcn CLI and leave them unedited.
- `modules/enricher/warninglist/lists.json` and `modules/enricher/cdncheck/snapshot.json.gz`: `go generate` in that package, after bumping its pinned ref.
- `testdata/hub/*.body`: run `go test ./internal/hub -update`.
- `THIRD_PARTY_NOTICES`: run `make notices` after changing go.mod, web/package.json, web/pnpm-lock.yaml or bundled data. `make check-notices` fails on drift; ci.yml and `/pr-review` run it, and releases regenerate the file from what they build.
- The sends table in docs/install.md (between the `sends-table` markers): run `warden modules --sends`; `TestSendsTableInInstallDoc` checks it.
- Shipped store migrations: never edit one. Add the next number, chosen after your final rebase (`ls internal/store/migrations`). Plans and issues say "the next migration", never a number.

## Conventions

- **Tests:** table-driven, next to the code, with `pkg/clock` instead of
  `time.Now()`. `warden replay` is the main end-to-end harness. Sort before
  map order can reach a replay input, a restore or any output (#217,
  #256). State the engine rebuilds at start gets a restart test that covers
  every writer (f9484e8). Code that attaches signals to an existing incident
  gets a test with two attackers on one host, not only the single chain
  (#254, #256).
- **Seams:** before adding an interface or seam, check
  [docs/extensibility-map.md](docs/extensibility-map.md); one implementation
  needs a trust or ownership boundary to justify it.
- **Phase IDs** (I4, X2, G0, …) come from the plans in `docs/*-plan.md`. They
  go in branch names (`vX.Y/<id>`), issue titles and PR titles
  (`<ID>: <what it does>`). Use `docs:`, `web:`, `ci:` or `fix:` for other
  work. Before naming a new phase, check that the ID is free.
- **Milestones:** `/milestone vX.Y` follows
  [docs/milestone-blueprint.md](docs/milestone-blueprint.md). Its "Build, in
  this order" and "Tests" sections are the definition of done for a phase.
  `/shape "<requirement>"` turns new work into a plan, phases and issues,
  after you pick one of three strategies.
  `/phase [ID]` takes one phase end to end (the next unblocked one without
  an ID) and stops for the plan, the push and the merge.
- **User-visible changes** go under `## Unreleased` in CHANGELOG.md in the
  same PR, along with docs/install.md or docs/rules.md where they apply.
- **Third-party data** (lists, snapshots, templates) needs its licence and
  source in `moduleDataNotes` in `cmd/warden/modules.go` and in the plan.
- **Docs style:** plain, short sentences, saying what an operator gets. No
  marketing. Put file:line references in a doc only after checking them
  against the code.
- **Shared checkout.** Other sessions work in this checkout and its
  worktrees at the same time. Stage files by path, never `git add -A`, and
  check `git status` right before committing.
- **Stacked PRs:** before merging a PR that others are based on, retarget
  each one with `gh pr edit N --base main`. Deleting the base branch closes
  them.
- **Agent sessions.** Context size drives cost, so keep it small. Read
  markdown by section (`scripts/doc-section.sh FILE` lists headings,
  `scripts/doc-section.sh FILE "<heading>"` prints one) and don't re-read a
  file in the same session. Run waits over a minute (lab, VM, demo,
  `local-ci.sh`) with `run_in_background`, never as a foreground
  `until … sleep` loop. Fact-finding subagents are `warden-explore` (Sonnet),
  one-claim checks `warden-verify` (Haiku); `general-purpose` only where
  judgement is the point. One phase per context: unattended lanes run
  `/phase --queue --auto`. `/session-audit` shows where a run's tokens went.
- **Left to the user:** accepting ADRs, merging (unless they've said
  otherwise for this work), tagging releases, pushing, and promoting packs
  or feeds out of monitor. A brief's dated Autonomy decision can hand some
  of these to an unattended run (`/phase --auto`); it names which.
  Promoting out of monitor and flipping a default to enforce are never
  handed over.

## Where to read more

- [docs/architecture.md](docs/architecture.md): design principles, processes, module system, execution flows, prompt-injection posture.
- [docs/extensibility-map.md](docs/extensibility-map.md): what is pluggable or hardcoded, and where each seam is planned. Check it before adding a format, provider, action kind or pack section.
- [docs/adr/](docs/adr/): decisions. Check the status; some are still `proposed`.
- [docs/policy.md](docs/policy.md), [docs/rules.md](docs/rules.md), [docs/failure-modes.md](docs/failure-modes.md): reference for policy, rules and failure behaviour.
- [docs/roadmap.md](docs/roadmap.md) and `docs/milestones/`: what's planned and what's in flight.

Directories with their own rules have a nested CLAUDE.md: `web/`,
`internal/enforcer/`, `modules/`, `rules/` (also covers `packs/`).
