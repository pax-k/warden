# rules and packs: detection as data

`rules/*.yaml` are the default rules for `detector.threshold`, installed to
`/usr/share/warden/rules/`. A pack in `../packs/` (or in an operator's
`rules.d/`) adds `pack:` metadata on top of the same `threshold:` rules and
`pathprobe` patterns. The format reference is
[docs/rules.md](../docs/rules.md). It uses the Sigma correlation
vocabulary: `event_count`, `value_count`, `temporal` and `temporal_ordered`.

## Every rule

- A stable `id`, a `description`, a `severity` and a `propose:` action.
- `labels`: `confidence` (0–3), `spoofable` (0–3), and ATT&CK `attack`
  technique IDs with `attack_version`. Policy can match on labels: the
  default config asks before blocking on `confidence: "<2"`.
- At least one test under `tests:` that makes it fire, and negative samples
  (`rules: {}`) for traffic it must ignore. `go test` fails if a built-in
  rule has no test.

## Checking a change

- `./bin/warden rules test --pack FILE --fixtures` runs the file's own tests
  offline. `--generate` fills in `expect:`; review that diff before
  committing.
- `./bin/warden rules coverage --strict` lists rules that no test fires.
- `make test` also checks the default rules against `testdata/corpus/`. A
  rule that fires on `benign-wordpress.log.gz` fails the build; that's the
  false-positive check. If a change in counts shows up in
  `internal/replay`'s golden, regenerate it with
  `go test ./internal/replay -update` and explain the diff.

## Packs

- Packs start with `mode: monitor`. Never ship one in `enforce`; an
  operator promotes it after the backtest.
- A pack is validated on its own, so a broken pack fails only itself. On a
  reload, the running set stays.
- `packs/nuclei-cves.yaml` is **generated** by `make cve-pack` from a pinned
  nuclei-templates release. Don't edit it. To change it, change the
  generator in `internal/packs/gen` or the pin in the Makefile.
- `packs/examples/` holds documented examples, and `go test` runs their
  tests too.
- To bring in Sigma rules, use `warden rules import sigma`
  (see "Importing Sigma rules" in docs/rules.md).
