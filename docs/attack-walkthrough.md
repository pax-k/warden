# Attack walkthrough

What warden does at each stage of an attack on a server, and where it stops.
Each step names the part of warden that does the work: rules (detectors),
rule packs, policy, the enforcer, the analyst, and audits.

Marked *(v0.2)*: rule packs, monitor mode and backtests, which are being
built for v0.2 ([plan](rule-packs-plan.md)). Everything else exists today.

## 1. Before anything is disclosed: background noise and posture

Every internet-facing server is scanned constantly: SSH password guessing,
requests for `/.env` and `/.git/config`, WordPress logins on non-WordPress
sites, tools announcing themselves as `sqlmap` or `nuclei`.

| What happens | What warden does | Part |
|---|---|---|
| Password guessing over SSH | `ssh-bruteforce`, `ssh-invalid-user-spray` count failures per source and propose a ban | rules → policy → enforcer |
| Requests for well-known sensitive paths | `detector.pathprobe` scores paths; a few hits (or one traversal or injection attempt) propose a ban | rules → policy → enforcer |
| A scanner announces itself in the User-Agent | `http-scanner-ua` fires on the first request | parser (`ua_class`) → rules |
| Repeat visitors | Each new ban for the same address is longer (1h, then 24h, then 7d by default) | policy (escalation) |
| Traffic from rented servers | Events carry `geo.hosting=true` and the network owner, so rules can be stricter for hosting networks | enricher (GeoIP) |
| Weak configuration | Nightly audits: SSH password login, unexpected listening ports, kernel settings, setuid files, pending security updates; the report shows what changed | audits |

Bans expire on their own, and addresses in `never_touch` (yours) are never
blocked, which is checked twice: by the policy engine and again by the root
enforcer.

## 2. At disclosure: a new vulnerability in software you run

A CVE is published for something on the server, with a recognisable request
pattern.

| What happens | What warden does | Part |
|---|---|---|
| A detection for the new pattern is written | Ship it as a **rule pack**: one YAML file with metadata and rules, dropped into the rules directory and loaded without a restart *(v0.2)* | rule packs |
| You don't know yet whether the rule is too broad | New packs start in **monitor** mode: they decide as if enforcing, but only record "would have blocked" *(v0.2)* | rule packs → policy |
| Were we probed already? | On load, the pack is **backtested** against the last days of stored events: how many sources it would have matched, and whether any are on your never-touch list *(v0.2)* | backtest |
| The rule looks right | **Promote** it in the dashboard; from then on it blocks *(v0.2)* | operator |
| The chat agent spots the pattern first | It can draft a rule, which is simulated against stored events and waits for your approval; it cannot load or promote anything itself | chat agent → drafts |

warden reads logs, so it sees the request line, status and user agent, but
not request bodies or encrypted payloads. A pattern that only shows in the
body needs the web server to log it, an edge WAF, or a fix in the application.

## 3. During an attack

| What happens | What warden does | Part |
|---|---|---|
| Events from one source across rules | Signals for the same source within the window become one incident; several distinct rules raise its severity | correlation |
| A rule proposes a ban | The policy decides: automatic, ask a human, refuse (never-touch, unicast checks), or dry run; a rate limit turns a flood of automatic bans into dry runs | policy |
| The ban is applied | The root enforcer re-checks it and adds the address to an nftables set with a timeout; this covers Docker-published ports too | enforcer |
| A high-severity incident | The analyst (an LLM, optional) reads the incident and stored events through read-only tools, writes a verdict and summary, and may propose more bans, which always need your approval | analyst |
| You want to look | The dashboard and `warden ctl` show incidents, pending approvals and bans; you can approve, reject or unban | operator |
| The enforcer is down or the store is slow | Automatic bans are queued and applied when the enforcer answers again (or fail with an alert after 15 minutes); events are dropped and counted rather than blocking log reading, with an alert past a threshold. See [failure modes](failure-modes.md) | failure handling |

Behind a CDN or load balancer the server sees the edge's addresses, so an
nftables ban would block the CDN, not the attacker. Blocking there has to
happen in the proxy or at the edge (planned, R9).

## 4. If the attack lands

warden does not undo a compromise. It helps you notice one and see what
happened.

| Sign | What warden does | Part |
|---|---|---|
| A successful login right after many failures from the same source | `ssh-login-after-failures` raises a **critical** incident (it does not block: the session is already open, so check the account) | rules |
| New listening port, new setuid file, changed SSH settings | The next audit reports them as new findings | audits |
| What else did this address do? | The IP page and event search show its whole history; the analyst can summarise it | dashboard, analyst |
| Process and file activity after the break-in | Not visible to a log reader. Run Falco or similar; ingesting its alerts is planned for v0.5 (`source.falco`) | (outside warden) |

## What warden is not

- Not an inline proxy or WAF: it never sits in the request path, so it can't
  slow down or take down your service.
- Not a replacement for patching, an edge WAF or in-app checks.
- Not an EDR: it does not watch processes or files in real time (eBPF sensors
  are on the roadmap for v0.7).
