# modules: plugins

Every module implements an interface from `pkg/module`, such as `Source`,
`Parser`, `Enricher`, `Detector`, `Actuator`, `Analyst`, `Auditor`,
`Exporter` or `Notifier`. Modules are registered at compile time
([ADR 0001](../docs/adr/0001-compile-time-module-registry.md)).
`internal/core` never imports a concrete module.

## Adding a module

1. Create `modules/<kind>/<name>/`. The module ID is `<kind>.<name>` (for
   example `notifier.stdout`), and config refers to it by that ID.
2. Register it in `init()`:
   `func init() { module.Register("<kind>.<name>", func() module.Module { return &T{} }) }`.
   `Provision` configures the module. It must not start goroutines.
3. Blank-import the package in `cmd/warden/modules.go`.
4. If it reads third-party data (lists, snapshots, templates), add its
   source and licence to `moduleDataNotes` in the same file. Bundle data
   only if its licence allows redistribution. Feeds that forbid
   redistribution are never re-served.
5. New config keys default to off, monitor or dry-run. Add them to
   `deploy/warden.example.yaml`, and make validation errors name the key.
6. Linux-only code gets `//go:build linux`. If something outside the package
   depends on it, add a `!linux` stub. `actuator.nftables` is compiled in only
   on Linux.
7. Every new failure path gets a metric, a health signal and a line in
   [docs/failure-modes.md](../docs/failure-modes.md). Backpressure drops and
   counts; it never blocks a source.

A new module *kind* is a change to `pkg/module` and
[docs/architecture.md](../docs/architecture.md), not just a new directory.

## Rules for each kind

- **Detectors, analysts and chat propose actions.** They never call an
  actuator directly. Proposals from chat are always `ask`; proposals from
  analysts and agents are `ask` unless a policy rule names them, within the
  hardcoded ceilings of ADR 0015 (from v0.7).
- **LLM providers:** the Anthropic SDK is imported only in
  `analyst/anthropic`, `chat/anthropic` and their shared client setup,
  `internal/claude`. The OpenAI-compatible wire format lives once, in
  `internal/oaiwire`. Prompts, the agent loop and tools
  stay provider-neutral. Analyst prompts live once, in
  `analyst/internal/triage`. Untrusted text goes through `pkg/llmsafe`.
  Keep the safety paragraphs in the system prompts and the output caps.
- **Auditors** are read-only and report changes; they never change the host.
- **Parsers** see attacker-controlled input. Bound what they allocate and
  test them with hostile lines.
- Embedded data files are not all edited the same way. Regenerate
  `warninglist/lists.json` with `go generate ./modules/enricher/warninglist`
  (pinned MISP commit). `cdncheck/snapshot.json.gz` is a bundled snapshot:
  regenerate it with `go generate ./modules/enricher/cdncheck` after bumping
  `Ref`, and hosts refresh it with `warden intel update`. `pathprobe/pack.yaml` and
  `uaclass/pack.yaml` are hand-written rule data with tests, so follow
  `rules/CLAUDE.md` for them.

## Tests

Table-driven tests next to the code, using `pkg/clock` for time. Actuator
tests that need real nftables are tagged `linux && itest`; run them with
`make itest`.
