# ADR 0005: Web dashboard and chat agent, with the analyst's authority

**Status:** accepted. [ADR 0015](0015-model-autonomy-under-policy.md) (2026-11-19) lets analyst and agent proposals be `auto` under an explicit policy rule; `chat:` proposals stay `ask` as decided here.

**Context.** The roadmap put a web UI at v1.0 and LLM-authored rules at v0.4.
Operating warden through `warden ctl` alone makes it hard to see what is
happening, and approving analyst proposals from a terminal is awkward. A chat
agent that can answer "what is going on?" is the natural companion, but it
reads the same attacker-controlled log text as the analyst (ADR 0004), and a
browser-reachable API is a new attack surface for a security daemon.

**Decision.**

1. *Dashboard.* The daemon serves an embedded single-page app and the control
   API on a TCP listener that must be loopback unless `web.allow_remote` is
   set. It is off by default. Unlike the unix socket (protected by file
   permissions), every request needs a session obtained with a login token,
   and requests are checked against DNS rebinding (Host allowlist) and
   cross-site request forgery (Origin / Fetch-Metadata, `SameSite=Strict`
   cookie). The UI is compiled in only with the `ui` build tag, so the default
   build and tests need no Node toolchain.

2. *Chat agent.* The tool loop lives in warden (`internal/chat`); a provider
   module only makes single model calls. The agent's authority equals the
   analyst's:
   - read tools over warden's own state, with log-derived output fenced as
     untrusted data;
   - three tools that create records for the operator (`propose_block`,
     `draft_rule`, `create_watch`), capped per message;
   - no tool that unblocks, allowlists, edits configuration or runs commands.

   Policy forces any proposal attributed to `chat:` to `ask`, exactly as it
   does for `analyst:`, whatever the configured rules say. Approval cards are
   rendered from the stored record, never from model-written text, and model
   output is rendered without raw HTML, images or live links.

3. *Rule drafts.* A drafted rule (from chat or the rule editor) is validated,
   replayed against stored events, and queued with that simulation. Nothing is
   loaded until the operator approves it. **An approved draft is an ordinary
   rule:** its proposals are attributed to `rule:<id>` and may block
   automatically under the policy. The human approval of the rule, made with
   the simulation in front of them, is the control; `never_touch`, TTL caps and
   the rate limit still apply, and an approved rule can be unloaded again.

4. *Watches* only observe. Whoever creates one cannot make it notify: routing a
   watch to the notifiers is a separate operator switch.

**Consequences.**

- A compromised or prompt-injected chat model can at worst fill the review
  queues (bounded per message and in total) and spend the token budget.
- Anyone with the login token has the operator's authority: they can approve
  bans, unban, and approve rules. Treat it like an SSH key. There is one
  shared token and no per-user audit trail yet.
- Chat history, including log excerpts returned by tools, is sent to the
  configured model provider and stored in warden's database.
- Fixing audit findings (changing sshd or sysctl settings) stays out of scope
  until the enforcer grows typed, reversible actions for it (roadmap v0.6).
