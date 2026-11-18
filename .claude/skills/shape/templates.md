# Templates for /shape

Plain, short sentences that say what an operator gets (CLAUDE.md "Docs
style"). Cut a section that has nothing to say rather than filling it.

## Strategy card

```markdown
### Strategy <A|B|C>: <name>

**Shape.** <one or two sentences: what gets built and where it lives,
e.g. "a `detector.<name>` module fed by G1 events", "a data pack in monitor",
"a one-shot job under ADR 0006", "an outside binary run in a job">.

- **Phases:** <IDs or short names, one line each, with rough size S/M/L>
- **Defaults:** <what is off, monitor or dry-run until promoted>
- **Invariants:** <the ones it touches and how it keeps them; "needs an ADR:
  <which and why>" if it bends one>
- **Outbound data:** <nothing | what leaves the host, to whom, off by default>
- **Failure paths:** <each new one, with its metric and health signal>
- **Reuses:** <existing seams, groundwork phases, packages>
- **Pros:** <2–4 bullets>
- **Cons:** <2–4 bullets>
- **Rules out:** <what becomes harder later>
```

Comparison table after the three cards:

```markdown
| | A | B | C |
|---|---|---|---|
| Invariant fit | | | |
| Operator value | | | |
| Safe by default | | | |
| Reuses seams and groundwork | | | |
| Size (phases, S/M/L) | | | |
| Reversibility | | | |
| Outside risk (licence, terms, churn) | | | |
```

## Plan doc (`docs/<topic>-plan.md`)

```markdown
# Plan: <topic> (<what it gives the operator, in a few words>)

Status: proposed. Suggested milestones are in
[Order and milestones](#order-and-milestones); the operator schedules them.
Issues #N–#M. Phases are marked <X>1…<X>n. They build on <IDs and #issues
of groundwork they need>.

## Question

<The requirement as the operator would ask it, and why now.>

## Short answer

<Three to six sentences: the chosen strategy, what ships first, what stays
off by default.>

## What warden has today

<Facts from research, one bullet each, with `file:line` checked on
origin/main (<short sha>, YYYY-MM-DD), or the command that measured it and
its output. Outside facts with link and "checked YYYY-MM-DD".>

## <X>1: <phase name>

<What it adds, in bullets: types, module, config keys and their defaults,
surfaces, docs.>

Failure modes: <each new failure path → metric, health signal,
failure-modes.md line; or "none new">.

Tests: <unit and replay coverage>.

Proof: <one observable check: command, replay, VM scenario, and what it
shows>.

Files: <packages and docs it expects to touch>.

## <X>2: …

## Invariants

<How the plan keeps each invariant it touches, one bullet each.>

## Alternatives considered

<The two strategies not chosen: their shape in two sentences each, and why
they lost. Link the ADR if one decides between them.>

## Order and milestones

| Phase | Issue | What | Needs | Suggested milestone |
|---|---|---|---|---|
| **<X>1** | #N | <what> | <IDs or —> | <vX.Y Name or not scheduled> |

## Open questions

- <Question>? <What this plan assumes until it is answered.>
```

For tier "extend", add phase sections in the same shape to the existing plan,
add rows to its "Order and milestones" table, and add to its "Alternatives
considered" section (create it if missing).

## Issue body

```markdown
<One sentence: what an operator gets.>

- [ ] <deliverable, with config key and default where there is one>
- [ ] <deliverable>
- [ ] failure-modes.md line, metric, health signal   <!-- when it adds a failure path -->
- [ ] Tests: <what they cover>
- [ ] Proof: <the observable check>

Needs <IDs and #issues, or "nothing">. Gates: <ADR, outbound-data decision,
licence recheck, or "none">.

Plan: `docs/<topic>-plan.md#<anchor>` (branch `docs/<topic>` until it merges).
```

For the **small** tier, the title is `<prefix>: <what it does>` with a
CLAUDE.md prefix (`ci:`, `fix:`, `docs:`, `web:`), not a phase ID. Add after
the checklist:

```markdown
Approach: <the chosen strategy in two sentences>. Not chosen: <A> (<why>),
<B> (<why>).
```
