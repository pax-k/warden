# ADR 0008: Out of the traffic path; integrate by decisions and findings

**Status:** proposed (2026-11-18).

**Context.**

- **The question.** Should warden stay a host agent that reads logs and programs
  nftables, or also become an inline IDS/IPS: a reverse proxy or WAF in the
  request path, or an in-container runtime firewall like GoodBoy Guard?
- **The gap that motivates it.** warden reacts after it has seen evidence, so a
  single-request exploit (a CVE payload in one HTTP request) lands before any ban.
- **Integrations.** Operators with a SIEM, a SOAR or an EDR need warden to fit
  next to those tools rather than compete with them.
- **Already decided.**
  - The rule packs plan ruled out an inline proxy, running as PID 1 and
    in-container agents.
  - ADR 0002 keeps the networked daemon unprivileged.
  - ADR 0005 gives the web login token full operator authority, so it must not
    be handed to other systems.

**Decision.**

1. **warden stays out of the traffic path.**
   - It reads copies of evidence (logs, journald, osquery results, one-shot job
     results, and eBPF later).
   - It enforces by changing state in datapaths the host already has: kernel
     nftables sets through the enforcer, and the operator's own reverse proxy or
     edge.
   - No warden process ever sits between a client and the application.
   - **If warden stops:** traffic keeps flowing and applied bans run out their TTL.
     The site never depends on warden being up.

2. **Proxies and edges pull decisions.**
   - **The endpoint.** The daemon serves a read-only **decisions stream**: the
     active bans and feed sets the enforcer has applied, nothing pending and
     nothing from dry-run.
   - **Wire format.** It is compatible with the decisions-stream subset of
     CrowdSec's local API (`GET /v1/decisions/stream`, startup snapshot then
     new/deleted deltas, `X-Api-Key`). That makes existing open-source bouncers
     work with warden without warden-specific plugins: nginx, Traefik, Caddy,
     HAProxy, Cloudflare Workers.
   - **Scope.** This is wire compatibility only. warden does not claim to be, or to
     be endorsed by, CrowdSec. Tests pin the API version it follows.
   - **Proxies without a bouncer.** The R9 deny-map actuator stays as the fallback
     path.
   - **Listener.** The stream has its own listener, loopback by default. A remote
     edge needs explicit config and TLS, or goes through warden-hub later.
   - **Effect.** Feed sets (ADR 0007) and fleet-shared bans block known-bad sources
     before their first request, which narrows the single-request gap without
     going inline.

3. **Single-request exploits are blocked in the proxy, not by warden.**
   - **Later, optionally:** warden rule packs may carry virtual-patch rules (CRS /
     SecLang subset) for a WAF the operator already runs in their proxy (such as
     Coraza). warden distributes and backtests them; it does not evaluate
     requests.
   - **A GoodBoy-style in-container agent** is a different product for platforms
     without a host (Fargate, Cloud Run, Fly). If it is ever built, it is a separate
     component that reports to warden-hub, not a mode of the daemon.

4. **Integration credentials are scoped, separate from the operator token.**

   | Scope | Allows | Used by |
   |---|---|---|
   | `decisions:read` | the decisions stream | bouncers |
   | `proposals:write` | submitting proposals | SOAR, scripts |
   | `findings:write` | submitting events / findings | EDR webhooks |

   - Keys are created by the operator, stored hashed, named, revocable, and
     recorded on every use.
   - No integration key can approve, unban, allowlist, edit config or touch rules.

5. **SIEM export sends conclusions first, in OCSF.**
   - **Mechanism.** A new `Exporter` module kind reads from the store with a
     persisted cursor (at least once, batched, retried, bounded) rather than from
     the live bus, which may drop a slow subscriber. Export never blocks the
     pipeline.
   - **Default content:** incidents, decisions with their policy reason, audit
     findings and bans.
   - **Raw events are opt-in per source.** `Event.Raw` stays untrusted, and it may
     contain personal data.
   - **Schema.** OCSF, with an ECS mapping for Elastic, versioned in code. For
     example: Authentication [3002] for auth events, HTTP Activity [4002] for web
     events, Detection Finding [2004] for incidents, Compliance Finding [2003] for
     audit findings.
   - **Three transports**, not one connector per vendor:
     - `exporter.otlp`: OpenTelemetry logs, which reach most backends through a
       collector.
     - `exporter.http`: JSON batches with presets for Splunk HEC, Elastic bulk
       and the Sentinel Logs Ingestion API.
     - `exporter.syslog`: RFC 5424, optionally CEF.

6. **SOAR and SIEM actions are proposals.**
   - **Path.** A `proposals:write` key submits a `block_ip` (or later `block_set`)
     proposal attributed to `soar:<key name>`. It takes the same path as every
     other proposal: `policy.Decide`, never-touch in the daemon and the enforcer,
     TTL caps and the rate limit.
   - **Default is `ask`.** A `soar:` proposal is decided `auto` only when an
     operator policy rule explicitly matches `by: soar:<name>`.
   - **Why `soar:` differs from `analyst:` / `chat:`.** Those two are always forced
     to `ask` (ADR 0004, ADR 0005). A SOAR is operator-configured automation, not a
     model reading attacker text, so the operator may opt in per key.

7. **Coexist with EDR; don't duplicate it.**
   - warden keeps to its own nftables table (`inet warden`) and never edits other
     tables. An EDR's network containment and warden's bans do not collide.
   - Host fingerprinting (R6) and the audit record which EDR agents are present.
     When one is, warden's eBPF sensors (v0.7) stay off unless the operator
     enables them.
   - **EDR alerts may come in** through an authenticated webhook source
     (`findings:write`). They are untrusted third-party data like logs. They can
     raise severity in correlation, but they produce proposals only through rules,
     and the rules go through policy.
   - **warden's lane** is the one EDRs usually leave open: service logs (sshd,
     web, mail) turned into explained, expiring bans, configuration posture, and
     correlating dropped files with the traffic that caused them.

**Rejected options.**

- **Inline reverse proxy / WAF in warden.** It adds latency and has to terminate
  TLS. It forces a choice between failing open (silent loss of protection) and
  failing closed (outage), and it breaks "backpressure never blocks a source".
- **Passive IDS only (alerts, no enforcement).** It drops the reason most operators
  without a security team install warden.
- **Per-vendor SIEM connectors in the core.** They cost too much to maintain. OTLP,
  HTTP presets and syslog cover the field, and vendor specifics belong in
  collector config.
- **Reusing the operator login token for integrations.** One leaked integration
  would hold full operator authority.

**Consequences.**

- The single-request gap is narrowed (pre-emptive sets, fleet bans, proxy-side
  rules) but not closed by warden itself. The docs say so plainly.
- Two new attack surfaces, each scoped and authenticated: the decisions-stream
  listener, and the proposal and finding endpoints. At worst a leaked key exposes
  the ban list, fills the approval queue, or adds untrusted events.
- Following CrowdSec's bouncer protocol creates a compatibility dependency, which
  needs pinned versions and conformance tests.
- Exporters add store reads and network egress. Per-exporter metrics and lag go on
  the health tile.
- **Roadmap:** X1 decisions stream, X2 exporters, X3 scoped keys and `soar:`
  proposals (v0.3 Threat intel); X4 EDR detection and inbound EDR alerts (v0.7
  eBPF).
