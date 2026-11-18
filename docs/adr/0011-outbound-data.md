# ADR 0011: What leaves the host, and the analyst on by default

**Status:** accepted (2026-11-19, by the operator, for the MVP run). Extends ADR 0004 and ADR 0008. Names one
exception to the safe-defaults rule: `warden init` turns the Anthropic
analyst on.

**Context.** warden already sends some data off the host, each piece opt-in:
the LLM analyst, notifiers (webhooks, sightings) and exporters. Intel and
GeoIP downloads send nothing but the host's own request. The MVP adds more
senders: Jev (J1), the agent (A1), and later per-IP lookups (G3) and vulnx
(I13c). The [MVP plan](../mvp-plan.md#gates-decisions-for-the-operator) asks
for one rule on what may leave the host before J1 and A1.

On 2026-11-19 the operator decided, for RareCloud customer VMs, to use
Anthropic for the LLM analyst and to have it **on by default**. Today
`warden init` writes `analyst.enabled: false` (`internal/setup/render.go:164`)
and the example config does the same.

**Decision.**

1. *Every module that contacts the outside declares what it sends*, as a
   `sends:` label in its module metadata:
   - `nothing`: no outbound traffic.
   - `own`: only the host's own requests (feed, GeoIP and CVE downloads).
   - `attacker`: attacker addresses or attacker-supplied text (log lines,
     user agents, paths).
   - `host`: facts about this host (evidence, audit findings, config facts).

   `warden doctor` prints one line per enabled sender with its label and
   destination. install.md has a "What leaves the host" table generated from
   the labels. A new module without a label fails a test.
2. *Senders of `attacker` or `host` data are off by default*, apart from one
   exception, the LLM analyst:
   - `warden init` writes `analyst.enabled: true` with `analyst.anthropic`.
     `warden init --analyst=off` (R6) writes it off.
   - The compiled default stays off. A config without an `analyst:` block
     sends nothing.
   - It calls Anthropic only when `ANTHROPIC_API_KEY` is set, normally in
     `/etc/warden/warden.env` (mode 0600, read by `warden.service`). install.sh
     and the RareCloud kit accept the key and write that file.
   - Without a key it stays idle, raises no error, and health shows
     `analyst: no API key` as info, not as a warning.
   - `min_severity: high` and `daily_budget` keep their current defaults.
3. *What the analyst sends.*
   - It sends the incident's evidence (`internal/evidence`: rule ids,
     counts, the incident key with the attacker's address, intel and CVE
     facts).
   - It also sends the stored events the model asks for through the triage
     tools.
   - Attacker-supplied text reaches the model only through `pkg/llmsafe`.
   - It never sends secrets, API keys, the config file or anything from
     the enforcer.
4. *Authority is unchanged.* `analyst:` proposals are always `ask`
   (ADR 0004). This ADR does not set the agent's defaults (provider and
   level). They are decided at the v0.5 agent-defaults gate, before A1, and
   the agent declares its `sends:` label. Jev, G3 and I13c are off until
   configured, and each declares its label.
5. *Data retention* follows the provider's terms, and install.md states
   them. Whether zero data retention is required is still decided before J1.

**Consequences.**

- On a host with a key, attacker addresses and attacker text from incidents
  at `high` or above go to Anthropic without a further opt-in. RareCloud
  tells its customers this in its own terms. install.md and the pilot
  runbook say it plainly.
- The safe-defaults invariant in CLAUDE.md and the blueprint gains this one
  named exception once this ADR is accepted. Every other new sender still
  starts off.
- R6 implements `init` writing the analyst on, `--analyst=off`, and the
  doctor line. D5 adds the key option to the RareCloud kit. Each new sender
  declares its label in the phase that adds it.

**Alternatives.**

- *Keep the analyst off and turn it on only in the RareCloud kit.* Rejected:
  the operator wants it on wherever warden is installed with `init`.
- *Turn on the compiled default.* Rejected: a hand-written config without an
  `analyst:` block would start sending data without anyone choosing it.
- *Warn on every host without a key.* Rejected as noise for hosts that never
  want an LLM. It is an info item.
