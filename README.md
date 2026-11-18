# warden

A lightweight Linux security daemon in Go. It watches logs, blocks attacks with
fast deterministic rules (nftables bans with TTLs), audits the host, and uses an
LLM to triage incidents and explain what happened. The LLM proposes; a
deterministic policy engine decides; a tiny privileged enforcer executes.

> **Status: v0.2.0, early release.** Tested end to end in containers and a Debian VM under systemd; not yet battle-tested on internet-facing servers. Start in `dryrun` mode. See [CHANGELOG.md](CHANGELOG.md).

## Where warden fits

warden is a host daemon: it reads what the server logs, keeps state about who
is doing what, and blocks source addresses in the kernel. It complements the
tools below rather than replacing them.

| | Runs | Sees | Can block | Next to warden |
|---|---|---|---|---|
| **fail2ban** | on the host | log lines matched by regex filters | source IPs, via firewall actions | Same niche. warden adds correlation into incidents, a policy engine with never-touch, rate limits, escalation and approval, host audits, and LLM triage. |
| **CrowdSec** | agent on the host, bouncers wherever traffic passes | logs parsed by scenarios, plus a shared community blocklist | IPs at the firewall, web server or CDN (bouncers) | Overlaps on detection; its crowd blocklist is a good input for warden later (feeds, v0.3). |
| **Falco** | host kernel (eBPF) | system calls: processes, files, network, including containers | nothing by itself (alerts; response needs extra tooling) | Complementary: sees what happens *after* a request lands. Ingest into warden is planned (v0.5, `source.falco`). |
| **Edge WAF / CDN** (Cloudflare, AWS WAF, …) | in front of the server | full HTTP requests, including bodies, before they reach you | requests and IPs at the edge, volumetric attacks | Complementary: stops traffic warden never sees. Behind a CDN warden's nftables bans hit the CDN's addresses, so they don't work yet (R9). |
| **In-app security** (auth throttling, RASP) | inside the application | application meaning: accounts, sessions, business logic | single requests or logins | Complementary: warden only knows what the app logs. |
| **warden** | on the host, two processes (unprivileged daemon, root enforcer) | SSH, web and system logs (files or journald), host configuration (audits) | source IPs in the kernel (nftables, expiring bans), after policy and optionally a human | |

Bans are applied in an nftables `prerouting` chain at raw priority, before
Docker's DNAT, so they also cover ports Docker publishes. warden does not see
request bodies, TLS-encrypted content or anything the server does not log. See
[the attack walkthrough](docs/attack-walkthrough.md) for what it does at each
stage of an attack.

## Quickstart (replay, works on macOS too)

```bash
make replay
# or: ./bin/warden replay -c testdata/replay.yaml testdata/auth.log testdata/access.log:nginx
```

Replay feeds log files through the full pipeline with a simulated clock and the
dry-run actuator, then prints incidents and policy decisions:

```
INCIDENTS
  2026-11-18 10:00:10  high      src_ip:198.51.100.23         rules=ssh-bruteforce
  2026-11-18 10:02:08  high      src_ip:10.0.0.5              rules=ssh-bruteforce
  …
DECISIONS
  2026-11-18 10:00:10  applied  block_ip 198.51.100.23    ttl=1h0m0s   by=rule:ssh-bruteforce  (rule 0)
  2026-11-18 10:02:08  denied   block_ip 10.0.0.5         ttl=0s       by=rule:ssh-bruteforce  (target is in never_touch)
  2026-11-18 12:30:09  applied  block_ip 198.51.100.23    ttl=24h0m0s  by=rule:ssh-bruteforce  (rule 0)
```

Check how individual log lines are handled (parser, event, rules, policy verdict):

```bash
./bin/warden rules test -c testdata/replay.yaml --repeat 5 \
  'Nov 18 10:00:01 web1 sshd[1]: Failed password for root from 198.51.100.23 port 4 ssh2'
tail -n 200 /var/log/nginx/access.log | warden rules test --tag nginx
```

Other useful commands: `warden audit -c deploy/warden.example.yaml` (one-off host
audit), `warden modules`, `warden check`.

## Dashboard and chat agent

```bash
make dev          # dashboard over replayed sample logs on http://127.0.0.1:9478
make dev-live     # a real daemon tailing generated attack traffic, so everything updates live
make dev-claude   # same, with the real chat agent (reads ANTHROPIC_API_KEY from .env)
```

The dashboard shows live activity, incidents, approvals and bans, event
search, audit findings and rules. The chat agent answers questions from
warden's own data and can propose blocks, draft rules (replayed against stored
events before you approve them) and set up watches. It never acts on its own:
see [ADR 0005](docs/adr/0005-web-ui-and-chat-agent.md). `make dev` uses a
scripted offline provider, so it needs no API key.

## Development

```bash
make test     # unit + end-to-end replay tests (macOS or Linux)
make vet      # vets for the host and for linux
make itest    # nftables integration tests in a privileged Linux container
make smoke    # enforcer + daemon end to end with real nftables bans, in a container
make cross    # static linux/amd64 + linux/arm64 binaries
make build-ui # binary with the dashboard embedded (needs Node + pnpm)
make web-check && (cd web && pnpm e2e)   # frontend lint, types, unit and browser tests
make gen-types # regenerate the dashboard's TypeScript types after changing API structs
```

Layout: `pkg/model` + `pkg/module` are the stable plugin API; `internal/*` is the
core (engine, policy, correlate, store, enforcer, ctl, replay); `modules/*` are
plugins registered at compile time (`cmd/warden/modules.go`).

## Running on a server

```bash
curl -fsSL https://github.com/pax-k/warden/releases/latest/download/install.sh | sudo sh
```

That installs the `.deb`, `.rpm` or tarball for the machine, checks its
checksum, writes a config with `warden init` (it finds your logs and protects
your own SSH session), starts both services in dry-run and runs `warden doctor`.
Packages, cloud-init, Virtualizor recipes and manual installs:
[docs/install.md](docs/install.md).

## Safety notes

- Every ban has a TTL. `never_touch` CIDRs are checked by the daemon **and**
  independently by the enforcer; put your own IPs there.
- The LLM analyst is off by default, read-only, and every action it proposes
  requires your approval (`warden ctl approve <id>`).
- Log content is attacker-controlled and treated as data, never as instructions.

## Docs

- [Research: how AI defenders work](docs/research.md)
- [Architecture](docs/architecture.md)
- [Attack walkthrough: what warden does at each stage](docs/attack-walkthrough.md)
- [Failure modes: what happens when a part fails](docs/failure-modes.md)
- [Roadmap](docs/roadmap.md)
- [Plan: decision models and baselines](docs/decision-models-plan.md)
- [Plan: rule packs, profiles and container coverage](docs/rule-packs-plan.md)
- [Plan: YARA, threat intel, osquery and Sigma](docs/integrations-plan.md)
- [Plan: ProjectDiscovery tools (cdncheck, Nuclei, vulnx)](docs/projectdiscovery-plan.md)
- [ADRs](docs/adr/)

## License

Apache-2.0
