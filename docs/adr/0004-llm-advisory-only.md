# ADR 0004: The LLM analyst is advisory-only in v0.1

**Status:** accepted. The forced `ask` for analyst proposals is superseded by [ADR 0015](0015-model-autonomy-under-policy.md) (2026-11-19): a model proposal may be `auto` under an explicit policy rule, a measured model and hardcoded ceilings.

**Context.** Log content is attacker-controlled, so anything an LLM reads may be
a prompt-injection attempt. Verdict quality on real traffic is unproven.

**Decision.** In v0.1 the analyst has a read-only toolbox, must return
schema-validated JSON, and every proposal it makes is forced to `ask` by the
policy engine regardless of configuration. The analyst is disabled by default.

**Consequences.** No autonomous LLM actions until v0.4, when narrow `auto`
rules (kind, TTL and confidence limits) can be allowed after evaluation.
