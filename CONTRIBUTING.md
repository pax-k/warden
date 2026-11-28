# Contributing to warden

warden is a security daemon for Linux servers, shipped as one static Go
binary. It reads SSH, web and system logs, bans attackers with expiring
nftables sets, and audits the host.

One rule shapes the code: detectors, models, feeds and integrations
*propose*; `policy.Decide` *decides*; only the root enforcer *acts*. The
daemon runs as an unprivileged user. The enforcer is a second process of the
same binary, with root and `CAP_NET_ADMIN` and no network.

## Before you start

- **Small fixes and docs:** open a pull request.
- **Features, new modules, rule packs, config keys, or anything that touches
  the enforcer or policy:** open an issue first, so we can agree on the
  shape before you write the code.
- **Security issues:** follow [SECURITY.md](SECURITY.md). Report them
  through [GitHub private vulnerability reporting](https://github.com/pax-k/warden/security/advisories/new),
  never in a public issue or pull request.

## Setup

You need the Go version named in [go.mod](go.mod) (`go 1.27.3`). No cgo and
no C toolchain: the Makefile sets `CGO_ENABLED=0`.

```bash
make build      # bin/warden, without the dashboard
make test       # unit and end-to-end replay tests; runs on macOS or Linux
```

Node and pnpm are needed only for `web/` (the React dashboard) and for the
targets that build it. Use pnpm, not npm or yarn; the lockfile is
`web/pnpm-lock.yaml`.

```bash
make build-ui   # bin/warden with the dashboard embedded (-tags ui)
make dev        # dashboard over replayed sample data on http://127.0.0.1:9478; the login token is printed
make dev-live   # a real daemon tailing synthetic traffic, dry-run actuator
```

`make itest` and `make smoke` need Docker (or OrbStack) and run a
privileged container with real nftables.

## Checks to run

Run these before you open a pull request. Judge each by its exit status,
not by its output: a compile error has no `FAIL` line.

| When | Run |
|---|---|
| Any Go change | `make vet test` (`vet` also runs with `GOOS=linux`, so it catches Linux-only code on macOS) |
| Before a PR | `make vet test cross check-types`, plus `make lint` if `golangci-lint` is installed |
| Changed `go.mod`, `web/package.json` or `web/pnpm-lock.yaml` | `make notices`, then commit `THIRD_PARTY_NOTICES` (`make check-notices` fails otherwise) |
| Frontend change | `make web-check`; `make build-ui && (cd web && pnpm e2e)` when a flow changed |
| nftables, enforcer or two-process code | `make itest` and `make smoke` (Docker, privileged) |
| Changed a Go struct the dashboard reads | `make gen-types`, then commit `web/src/api/gen` (`make check-types` fails otherwise) |
| Changed replay output on purpose | `go test ./internal/replay -update`, and explain the golden diff in the PR |
| Rule or pack content | `make build`, then `./bin/warden rules test --pack FILE --fixtures` and `./bin/warden rules coverage` |

If you could not run a check (no Docker, no Linux, no Node), list it under
**Not run** in the pull request. That tells the reviewer what is still
unchecked. A missing check is fine; an unlisted one is not.

## Invariants a PR must keep

- **No cgo** ([ADR 0003](docs/adr/0003-no-cgo.md)). Don't add a dependency
  that needs cgo.
- **The enforcer stays tiny** ([ADR 0002](docs/adr/0002-privilege-separation.md)).
  It re-checks never-touch, TTL caps and the caller on every request. New
  privileged or heavy work runs as a one-shot job
  ([ADR 0006](docs/adr/0006-one-shot-jobs.md)).
- **Safe defaults.** New config keys default to off, monitor or dry-run.
  New rules, packs and feeds start in monitor; only an operator promotes
  them. Never flip a default to enforce.
- **Never-touch is checked in both processes**, including for any new
  target kind.
- **Backpressure never blocks a source.** Drop and count. A new failure
  path gets a metric, a health signal and a line in
  [docs/failure-modes.md](docs/failure-modes.md).
- **Models act only under policy**
  ([ADR 0015](docs/adr/0015-model-autonomy-under-policy.md)). Models never
  get a tool that unbans, allowlists or edits config. Untrusted text (log
  lines, user agents, paths) reaches a model only through `pkg/llmsafe`.
- **Every module that sends data off the host declares a `sends:` label.**

The full list is in [CLAUDE.md](CLAUDE.md) and in "Invariants every phase
keeps" in [docs/milestone-blueprint.md](docs/milestone-blueprint.md). A
change that breaks one needs an ADR in [docs/adr/](docs/adr/) first.

## Generated files

Never edit these by hand. Change the source and regenerate.

| File | Regenerate with |
|---|---|
| `web/src/api/gen/` | `make gen-types` |
| `packs/nuclei-cves.yaml` | `make cve-pack` |
| `packs/yara-signature-base.yaml`, `packs/yara-reversinglabs-linux.yaml`, `packs/yara-bartblaze.yaml` | `make yara-packs` (pins in the Makefile) |
| `testdata/corpus/*.log.gz` | `make corpus` |
| `testdata/replay` goldens | `go test ./internal/replay -update` |
| `testdata/hub/*.body` | `go test ./internal/hub -update` |
| `modules/enricher/warninglist/lists.json` | `go generate ./modules/enricher/warninglist`, after bumping its pinned ref |
| `modules/enricher/cdncheck/snapshot.json.gz` | `go generate ./modules/enricher/cdncheck`, after bumping its pinned ref |
| The sends table in `docs/install.md` | `warden modules --sends` |
| `THIRD_PARTY_NOTICES` | `make notices` |
| `internal/web/dist/` | `make web` (gitignored) |

Two more rules:

- `web/src/components/ui/` holds shadcn/ui components. Add them with the
  shadcn CLI and leave them unedited.
- Store migrations in `internal/store/migrations/` are never edited once
  shipped. Add a new file with the next number, chosen after your final
  rebase onto `main`.

## Conventions

- **Tests:** table-driven, next to the code. Use `pkg/clock` instead of
  `time.Now()`. `warden replay` is the main end-to-end harness.
- **Linux-only code** has `//go:build linux` and a `!linux` stub, so
  `make test` passes on macOS.
- **Seams:** before adding an interface, a format, a provider, an action
  kind or a pack section, check
  [docs/extensibility-map.md](docs/extensibility-map.md).
- **User-visible changes** go under `## Unreleased` in
  [CHANGELOG.md](CHANGELOG.md) in the same pull request, with
  [docs/install.md](docs/install.md) or [docs/rules.md](docs/rules.md)
  updated where they apply.
- **Third-party data** (lists, snapshots, templates) needs its licence and
  source in `moduleDataNotes` in `cmd/warden/modules.go`.
- **PR titles:** a phase ID from a plan in `docs/*-plan.md` when the work is
  one, such as `Q2: fence untrusted text with llmsafe.Untrusted`. Otherwise start
  with `docs:`, `web:`, `ci:` or `fix:`.
- **Docs:** plain, short sentences that say what an operator gets. No
  marketing.

Some directories have their own rules in a nested `CLAUDE.md`: `web/`,
`modules/`, `rules/` (also covers `packs/`) and `internal/enforcer/`.

## Developer Certificate of Origin

warden uses the [Developer Certificate of Origin 1.1](https://developercertificate.org)
(DCO). There is no CLA. By signing off a commit you state that you wrote
the change, or otherwise have the right to submit it under the project's
licence.

Sign off every commit:

```bash
git commit -s
```

This adds a line to the commit message:

```
Signed-off-by: Your Name <your git user.email>
```

The name and email in that line must match the commit's author. Set them
with `git config user.name` and `git config user.email`.

If you forgot to sign off:

```bash
git commit --amend -s --no-edit          # the last commit
git rebase --signoff origin/main         # every commit on your branch since main
git push --force-with-lease
```

## Licence

warden is licensed under the [Apache License 2.0](LICENSE). Under section 5
of that licence, any contribution you submit is licensed under the same
terms, with no extra conditions. Data that modules bundle or download keeps
its own licence; `warden modules` lists it.

## Claude Code files

The `CLAUDE.md` files and `.claude/skills/` are the maintainer's Claude Code
workflow (milestones, phases, local review). You don't need Claude Code or
these files to contribute. Still, [CLAUDE.md](CLAUDE.md) is the most
complete guide to the codebase's rules, and worth reading before a larger
change.
