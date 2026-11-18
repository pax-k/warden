# Warden invariant pass

Read by `/pr-review` (step 4) and `/phase` (self-review) on every diff. It
turns the invariants in CLAUDE.md and the blueprint into questions you can
answer from the diff. A "yes" on any line is a finding, unless an accepted ADR
covers it; then cite the ADR in the PR.

Check only what the diff touches. Each finding names `file:line`, the line
below it breaks, and the smallest fix.

## Authority

- Does a detector, model, feed, integration, chat tool or agent act directly
  (call the actuator or enforcer, write a ban) instead of emitting a proposal
  for `policy.Decide`?
- Can an `analyst:` or `chat:` proposal come out as anything but `ask`?
- Does a new action kind or target kind skip `policy.Decide`?

## Privilege and the enforcer

- Does `internal/enforcer` gain work beyond re-checking and applying a
  request (parsing, network, heavy compute)? That belongs in a one-shot job
  (ADR 0006).
- Does a new target kind (prefix, set, container, …) have a never-touch check
  in the daemon **and** in the enforcer? Both, with a test each.
- Is a TTL or cap enforced only on the daemon side?
- Does the daemon gain a privilege, capability or systemd relaxation?

## Untrusted text and models

- Does a log line, user agent, path, header, feed field or file content reach
  a model prompt without going through `pkg/llmsafe`?
- Does model output reach a shell, file path, SQL or an enforcer request
  without validation?

## Defaults

- Does a new config key default to anything but off, monitor or dry-run?
- Does a new rule, pack or feed start outside **monitor**?
- Does the change flip an existing default towards enforce?
- Is a new key missing from `deploy/warden.example.yaml`, or missing a
  validation error that names it?

## Failure paths

- Does a new failure path (queue full, fetch failed, parse error, provider
  down) lack a counted metric, a health signal, or a line in
  `docs/failure-modes.md`?
- Can a slow consumer block a source? It must drop and count.
- Does an external call lack a timeout or a bound on retries?

## Boundaries

- Does `internal/core` import a concrete module (`modules/...`)?
- Does `pkg/model` or `pkg/module` import anything from `internal/`?
- Does code take `*store.Store` where a role interface from
  `internal/store/roles.go` fits? A new table needs its own role.
- Does the daemon import an outside tool's Go library (ADR 0008)? Outside
  tools contribute data or run as binaries in jobs.
- Is there a new cgo dependency, or a dependency that pulls one in (ADR 0003)?
- Is there a new interface or seam with one implementation and no trust or
  ownership boundary behind it? Check `docs/extensibility-map.md`.
- Does the change make a "Keep hardcoded" limit in the extensibility map
  configurable?

## Data and generated files

- Was a shipped migration edited instead of a new `NNNN_*.sql` added?
- Was a generated file edited by hand (`web/src/api/gen/`, `packs/nuclei-cves.yaml`,
  corpora, replay goldens, `web/src/components/ui/`)?
- Did a Go struct the dashboard reads change without `make gen-types`?
- Is new third-party data missing its licence and source in
  `moduleDataNotes` (`cmd/warden/modules.go`) and the plan?
- Was the replay golden regenerated without the PR explaining the diff?

## Tests and docs

- Is there behaviour with no test, or a test that uses `time.Now()` instead
  of `pkg/clock`?
- Is Linux-only code missing its `//go:build linux` tag or `!linux` stub?
- Is a user-visible change missing from CHANGELOG `## Unreleased`, or from
  `docs/install.md` or `docs/rules.md` where it applies?
