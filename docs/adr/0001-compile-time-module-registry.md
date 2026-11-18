# ADR 0001: Compile-time module registry

**Status:** accepted

**Context.** warden needs many interchangeable parts (sources, parsers,
detectors, actuators, LLM providers, auditors, notifiers) and must stay a single
static binary that is easy to deploy.

**Decision.** Modules register themselves from `init()` into a registry in
`pkg/module`, keyed by a dotted ID (`parser.sshd`). Config refers to modules by
ID. Optional or platform-specific modules use build tags.

**Consequences.** No runtime plugin loading and no ABI issues. Adding a module
means adding a package and a blank import. Out-of-process plugins can be added
later as adapters implementing the same interfaces.
