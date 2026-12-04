# warden

**A lightweight security daemon for Linux servers.** warden reads your SSH,
web and system logs, blocks attackers with expiring nftables bans, audits the
host every night, and can use an LLM to explain what happened. It is a single
static Go binary with no runtime dependencies.

The rule that shapes everything: **detectors and models propose, a
deterministic policy decides, and a tiny root process executes.** The LLM is
optional and read-only. Today it never bans anyone on its own. From v0.7 it
can, but only under a policy rule you write ([ADR 0015](docs/adr/0015-model-autonomy-under-policy.md)).

> **Status:** v0.5.1 is the latest release: v0.5.0 plus the RareCloud
> vps-apps recipe tail, the installer's wait for the dpkg lock and the
> dashboard's Intel page. v0.5.0 was the MVP (host baselines, crash
> and exec events, runtime and YARA file audits tied to web traffic, Jev as a
> second decision model, the proactive agent and its Inbox, `warden harden`,
> and `warden hub` for a few hosts; each new feature off, in monitor or in
> shadow until you turn it on). Tested end to end in containers and on the
> local VM lab under systemd (Debian 12, Ubuntu 22.04 and 24.04 on arm64;
> upgrades from v0.4.0 and v0.5.0; `make demo-mvp` on two VMs; the vps-apps
> recipe tail on a stand-in recipe), not yet on RareCloud hosts or busy
> internet-facing servers.
> warden always starts in **dry-run**: it records
> what it would do until you switch it to enforce. See the
> [CHANGELOG](CHANGELOG.md).

warden is an independent project, not affiliated with RareCloud. The
RareCloud kit ([deploy/rarecloud/](deploy/rarecloud/),
[runbook](docs/rarecloud-pilot.md)) is built from RareCloud's public
documentation and has not run on RareCloud yet.

## Contents

- [What it does](#what-it-does)
- [How it works](#how-it-works)
- [Where warden fits](#where-warden-fits)
- [Install](#install)
- [Your first week](#your-first-week)
- [Try it without a server](#try-it-without-a-server)
- [Optional features](#optional-features)
- [Safety model](#safety-model)
- [Documentation](#documentation)
- [Development](#development)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

## What it does

**Detects**
- SSH brute force, password spraying, a login that succeeds after many
  failures, web scanners, sensitive-path probes, traversal and injection
  attempts, scanners announcing themselves in the User-Agent.
- Rules are YAML using the [Sigma correlation](https://sigmahq.io/docs/meta/correlations.html)
  vocabulary (counts, distinct values, ordered and unordered sequences),
  with tests, ATT&CK labels and confidence scores. See [docs/rules.md](docs/rules.md).
- **Rule packs**: new detection ships as a file, reloads without a restart,
  starts in **monitor** mode, is backtested against the last 7 days of
  events, and blocks only after you promote it.
- A shipped pack of about 3,000 path probes for 2,500+ CVEs, generated from
  Nuclei templates, which also tells you when your server *answered* one
  (you may be vulnerable).

**Decides**
- A policy engine turns each proposal into **auto**, **ask** (wait for you),
  **deny** or **dry-run**: first-match rules, a never-touch list, escalating
  ban lengths (1h, 24h, 7d), a rate limit on automatic bans, and hard limits
  that no rule can override. See [docs/policy.md](docs/policy.md).
- Never bans a CDN or WAF edge (that would block real users and miss the
  attacker behind it).

**Blocks**
- nftables sets with per-address timeouts in a `prerouting` chain at raw
  priority, so bans also cover ports Docker publishes. Bans expire in the
  kernel and are restored after a reboot.
- Whole threat-intel lists as nftables interval sets, once you promote
  them.

**Enriches**
- Country, network owner and hosting provider (DB-IP Lite, free).
- Reputation lists: Spamhaus DROP, abuse.ch Feodo, blocklist.de, and with
  your own key ThreatFox and AbuseIPDB.
- Warninglists for CDNs, crawlers and research scanners (MISP), and CDN /
  WAF / cloud ranges (ProjectDiscovery cdncheck).
- CVE exploitability: CISA Known Exploited Vulnerabilities and FIRST EPSS
  scores.

**Explains**
- Every incident gets **evidence** computed by code: counts, users tried,
  paths and User-Agent classes, network owner, list hits, past incidents,
  ban state, exploited CVEs.
- An optional **LLM analyst** (Claude, or any OpenAI-compatible local model
  such as Ollama) reads that evidence and writes a verdict and summary.
- An optional **chat agent** in the dashboard answers questions from
  warden's data, drafts rules (replayed against stored events first) and
  proposes blocks, all of which wait for your approval.

**Audits** (read-only, nightly, reports what changed)
- sshd settings, unexpected listening ports, kernel sysctls, setuid and
  world-writable files, pending security updates (and the CVEs they fix,
  known exploited first), optional Lynis report import.

**Operates**
- A web dashboard on loopback: live activity, incidents, approvals, bans,
  event search, per-IP history, posture, rules and packs, health.
- `warden ctl` for everything from the shell; alerts and a daily digest to
  the journal, Slack, Discord or any webhook; Prometheus metrics; explicit,
  configurable behaviour when a part fails ([docs/failure-modes.md](docs/failure-modes.md)).

**Integrates**
- SOAR playbooks can propose bans and EDR / SIEM tools can send findings,
  each with its own scoped, revocable key.
- Existing CrowdSec bouncers for nginx, Traefik, Caddy, HAProxy or
  Cloudflare can enforce warden's bans in the proxy, which also works behind
  a CDN where nftables cannot reach the client. Their proposals go through the
  same policy and wait for approval unless you write a rule for them.

## How it works

```
             warden daemon (unprivileged user "warden")
logs ──► parse ──► enrich ──► detect ──► correlate ──► incident ──► analyst (optional LLM)
                                │                         │              │
                                └──── proposals ──────────┴──────────────┘
                                             │
                                       POLICY ENGINE ──► ask: you approve or reject
                                             │ auto
                              unix socket    ▼
             warden enforcer (root, CAP_NET_ADMIN only, no network)
                  re-checks never-touch and TTL ──► nftables
```

Two processes from one binary: the code that reads attacker-controlled logs
and talks to an LLM is not root, and the root part is small enough to read in
one sitting. Even a compromised or prompt-injected daemon can only request
expiring bans, which the enforcer checks against its own never-touch list.
More in [docs/architecture.md](docs/architecture.md).

## Where warden fits

warden is a host daemon: it reads what the server logs, keeps state about who
is doing what, and blocks source addresses in the kernel. It complements the
tools below rather than replacing them.

| | Runs | Sees | Can block | Next to warden |
|---|---|---|---|---|
| **fail2ban** | on the host | log lines matched by regex filters | source IPs, via firewall actions | Same niche. warden adds correlation into incidents, a policy engine with never-touch, rate limits, escalation and approval, rule packs with tests and monitor mode, host audits, and LLM triage. |
| **CrowdSec** | agent on the host, bouncers wherever traffic passes | logs parsed by scenarios, plus a shared community blocklist | IPs at the firewall, web server or CDN (bouncers) | Overlaps on detection. warden consumes public and keyed reputation lists, and serves its bans to existing CrowdSec bouncers (nginx, Traefik, Caddy, HAProxy, Cloudflare) through a compatible decisions stream. |
| **Falco** | host kernel (eBPF) | system calls: processes, files, network, including containers | nothing by itself (alerts; response needs extra tooling) | Complementary: sees what happens *after* a request lands. Ingest into warden is planned (v0.6, `source.falco`, I16). |
| **Edge WAF / CDN** (Cloudflare, AWS WAF, …) | in front of the server | full HTTP requests, including bodies, before they reach you | requests and IPs at the edge, volumetric attacks | Complementary: stops traffic warden never sees. Behind a CDN warden sees the edge's addresses: it refuses to ban them and warns you; banning the real client there is planned (v0.9, R9). |
| **In-app security** (auth throttling, RASP) | inside the application | application meaning: accounts, sessions, business logic | single requests or logins | Complementary: warden only knows what the app logs. |
| **warden** | on the host, two processes (unprivileged daemon, root enforcer) | SSH, web and system logs (files or journald), host configuration (audits), findings from other tools | source IPs and promoted lists in the kernel (nftables, expiring), after policy and optionally a human | |

warden does not see request bodies, TLS-encrypted content or anything the
server does not log, and it is not an inline proxy, WAF or EDR (the road to
kernel-level prevention is in the [prevention plan](docs/prevention-plan.md)). The
[attack walkthrough](docs/attack-walkthrough.md) shows what it does, and where
it stops, at each stage of an attack.

## Install

**Requirements:** Linux on amd64 or arm64 with systemd and nftables. Tested on
Debian 12 and Rocky Linux 9; Ubuntu 22.04+, AlmaLinux 9 and CentOS Stream 9
use the same packages.

### One command

```bash
curl -fsSL https://github.com/pax-k/warden/releases/latest/download/install.sh | sudo sh
```

This picks the `.deb`, `.rpm` or tarball for your machine, verifies its
checksum (and cosign signature, if cosign is installed), and then:

1. creates the `warden` user;
2. runs `warden init`, which finds your SSH and web logs and writes
   `/etc/warden/warden.yaml` in **dry-run**, with a never-touch list holding
   private ranges, this host's addresses, its gateways and **everyone logged
   in right now** (so you cannot ban yourself);
3. starts `warden-enforcer` and `warden`;
4. prints `warden doctor`, which checks the config, log permissions, your
   session against never-touch, both services, nftables, other firewalls and
   the clock.

Add addresses you will connect from later (home, VPN, monitoring) up front:

```bash
curl -fsSL https://github.com/pax-k/warden/releases/latest/download/install.sh | sudo WARDEN_NEVER_TOUCH=203.0.113.0/24 sh
```

Every option is an environment variable (`WARDEN_WEBHOOK_URL`, `WARDEN_WEB=1`
for the dashboard, `WARDEN_VERSION`, …), so the same line works in
cloud-init. Packages, first-boot recipes, verifying a release by hand and
uninstalling: [docs/install.md](docs/install.md).

Releases up to v0.5.1 have no cosign signature. On a host with cosign
installed, `install.sh` stops on these releases with "the release has no
signature". Until a signed release exists, run `install.sh` on a host
where cosign is not on `PATH`, or install the
[package directly](docs/install.md#packages-directly) after
`sha256sum --ignore-missing -c checksums.txt`
([verify a release by hand](docs/install.md#verify-a-release-by-hand)).

### By hand or from source

[docs/install.md](docs/install.md) covers installing the `.deb` or `.rpm`
yourself, and the [manual steps](docs/install.md#manual-install) for a release
tarball or a custom layout. To build `main` instead (Go 1.27):

```bash
git clone https://github.com/pax-k/warden && cd warden
make cross          # dist/warden-linux-amd64 and -arm64, static
```

then follow the same manual steps, which use `warden init`.

## Your first week

1. **Watch it in dry-run.** Nothing is blocked. Look at what warden would
   have done:

   ```bash
   sudo usermod -aG warden $USER        # once, then log in again (gives `warden ctl`; the enforcer itself answers only root and the warden user)
   warden ctl incidents
   warden ctl actions --status dryrun
   journalctl -u warden -f
   ```

2. **Check never-touch.** Open `/etc/warden/warden.yaml` and make sure
   `policy.never_touch` has every address you manage the server from. Check
   which address you really appear as (`journalctl -u ssh`): behind NAT or a
   VPN it is often not the one you expect. Then
   `sudo systemctl reload warden warden-enforcer`.

3. **Switch to enforce.** If nothing in the dry-run list would have hurt
   you, set `policy.mode: enforce` and `sudo systemctl reload warden`.

4. **Day to day:**

   ```bash
   warden ctl status                        # daemon status
   warden ctl health                        # each component ok / warn / fail
   warden ctl actions --status pending      # waiting for you
   warden ctl approve <id>                  # or: reject <id>
   warden ctl bans                          # in force now
   warden ctl unban 198.51.100.23
   warden ctl findings                      # latest audit
   ```

Every ban expires on its own. To clear everything at once:
`sudo nft delete table inet warden && sudo systemctl restart warden-enforcer`.

Test what a rule and the policy would do with a real log line, no daemon
needed:

```bash
warden rules test --repeat 5 \
  'Nov 18 10:00:01 web1 sshd[1]: Failed password for root from 198.51.100.23 port 4 ssh2'
tail -n 200 /var/log/nginx/access.log | warden rules test --tag nginx
```

## Try it without a server

Replay feeds log files through the whole pipeline with a simulated clock and
a dry-run actuator. It runs on macOS too (needs Go 1.27):

```bash
make replay
```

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

The dashboard over the same sample data (needs Node and pnpm):

```bash
make dev          # replayed sample logs on http://127.0.0.1:9478 (token is printed)
make dev-live     # a real daemon tailing generated attack traffic, updating live
```

Both read `.env`. With `ANTHROPIC_API_KEY` there, the chat and the proactive
agent answer with Claude (capped at 500k agent tokens a day); with
`TYPESAFE_API_KEY`, the Jev scorer runs in shadow. Without the keys they use a
scripted offline provider and need no API key.
`make vm-lab` builds a Debian 12 VM and runs a real ban and unban under the
real systemd units ([docs/vm-lab.md](docs/vm-lab.md)).

## Optional features

All off or monitor-only until you turn them on. Setup for each is in
[docs/install.md](docs/install.md).

| Feature | Turn on | Notes |
|---|---|---|
| Dashboard | `web.listen: 127.0.0.1:9478` and `WARDEN_WEB_TOKEN` in `/etc/warden/warden.env`; reach it over an SSH tunnel | Release binaries include it; the token can approve and unban, treat it like an SSH key |
| Webhook alerts | `notifier.webhook` with `url_env: WARDEN_WEBHOOK_URL` | Slack, Discord or JSON; alerts plus a daily digest |
| LLM analyst | `analyst.enabled: true` and `ANTHROPIC_API_KEY`, or `analyst.openaicompat` for a local model | Advisory only, daily budget, sees evidence first and only a few fenced log lines |
| Chat agent | `chat.enabled: true`, `module: chat.anthropic` | Proposes, never acts; log excerpts it reads go to the model provider |
| GeoIP / network owner | `warden geoip update` and the monthly `warden-geoip.timer` | Free DB-IP Lite data (CC BY 4.0) |
| Reputation lists | list names under `enricher.iplist`, then `warden intel update` and `warden-intel.timer` | ThreatFox and AbuseIPDB need your own key in the timer's environment |
| Feed sets | `block_set: true` on a list, then `warden ctl feeds promote NAME` | Monitor first ("would have dropped N"); never-touch is cut out in both processes; capped by the enforcer |
| CVE pack | promote `nuclei-cves` on the Rules page | Ships in monitor; `enricher.cve` adds KEV / EPSS and the `kev: true` policy match |
| Integrations | `integrations.listen`, then `warden ctl keys create NAME --scope …` | `proposals:write` for SOAR, `findings:write` for EDR / SIEM, `decisions:read` for proxy bouncers; no key can approve or unban |
| Prometheus | `metrics.listen: 127.0.0.1:9477` (set by `warden init` and the example config) | `/metrics` on localhost; empty disables it |

## Safety model

- **Dry-run first.** Installs always start in dry-run; enforce is your
  decision.
- **Every ban expires.** The kernel removes it; `max_ttl` caps every ban (7
  days by default, never more than 30).
- **Never-touch, twice.** Your addresses are checked by the daemon's policy
  and again, independently, by the root enforcer.
- **Models act only if you let them.** The analyst and chat agent have
  read-only tools. In this release, anything they propose waits for your
  approval, whatever the policy rules say. From v0.7 a policy rule you write
  can let the analyst or agent ban on its own, for a model `warden eval`
  measured on your host, within limits no rule can lift: one address, at
  most 24h, a separate rate limit, and a stop after you undo three of its
  bans ([ADR 0015](docs/adr/0015-model-autonomy-under-policy.md)). Chat
  proposals always wait. There is no tool that unbans, allowlists or
  disables a rule.
- **Logs are data.** Log text is attacker-controlled: it is stored and
  quoted, escaped and fenced when a model sees it, never interpreted.
- **Small root.** The enforcer runs with only `CAP_NET_ADMIN`, no IP
  networking, and checks the caller's uid on every request.
- **New detection proves itself.** Rule packs and feeds start in monitor
  mode and report what they would have done before you promote them.

## Documentation

**Using warden**
- [Install and operate](docs/install.md): install, `init` / `doctor`,
  dashboard, GeoIP, threat intel, feed sets, integrations, rule packs,
  enforce mode, configuration changes, recovery
- [Policy](docs/policy.md): how proposals become bans, questions or dry runs
- [Writing rules](docs/rules.md): fields, rule types, labels, tests, CVE packs
- [Failure modes](docs/failure-modes.md): what happens when a part fails
- [Attack walkthrough](docs/attack-walkthrough.md): what warden does at each stage of an attack
- [deploy/warden.example.yaml](deploy/warden.example.yaml): every option, commented
- [VM lab](docs/vm-lab.md): a disposable Debian VM for testing

**Design**
- [Architecture](docs/architecture.md)
- [Decisions (ADRs)](docs/adr/)
- [Research: how AI defenders work](docs/research.md)

**Plans**
- [Roadmap](docs/roadmap.md), the [MVP plan](docs/mvp-plan.md) and the [v0.3 milestone](docs/milestones/v0.3-threat-intel.md)
- [Extensibility map: what is hardcoded and when it opens up](docs/extensibility-map.md)
- [Decision models and baselines](docs/decision-models-plan.md)
- [Rule packs, profiles and container coverage](docs/rule-packs-plan.md)
- [YARA, threat intel, osquery and Sigma](docs/integrations-plan.md)
- [ProjectDiscovery tools](docs/projectdiscovery-plan.md)
- [SpiderFoot: lists and ideas worth taking](docs/spiderfoot-plan.md)
- [Prevention: exec blocking, memory scanning, self-protection](docs/prevention-plan.md)
- [Runtime exploits: crashes, stale runtimes, fault attribution](docs/runtime-exploits-plan.md)
- [Jev as a calibrated scorer](docs/jev-plan.md)
- [Proactive agent and inbox](docs/agent-plan.md)
- [Distribution: packages, images, Kubernetes](docs/distribution-plan.md)
- [Host coverage: which services warden sees](docs/host-coverage-plan.md)
- [Storage audit: speed, layout and retention](docs/storage-audit.md)

## Development

```bash
make test       # unit + end-to-end replay tests (macOS or Linux)
make vet        # vets for the host and for linux
make itest      # nftables integration tests in a privileged Linux container
make smoke      # enforcer + daemon end to end with real nftables bans, in a container
make vm-lab     # Debian 12 VM with the real systemd units (Lima)
make cross      # static linux/amd64 + linux/arm64 binaries
make build-ui   # binary with the dashboard embedded (needs Node + pnpm)
make web-check && (cd web && pnpm e2e)   # frontend lint, types, unit and browser tests
make gen-types  # regenerate the dashboard's TypeScript types after changing API structs
make corpus     # regenerate scanner, CRS and benign traffic corpora (Docker)
make cve-pack   # regenerate packs/nuclei-cves.yaml from a pinned nuclei-templates release
```

Layout: `pkg/model` and `pkg/module` are the stable plugin API;
`internal/*` is the core (engine, policy, correlation, store, enforcer,
control API, evidence, intel, integrations, web); `modules/*` are sources,
parsers, enrichers, detectors, actuators, analysts, auditors and notifiers,
registered at compile time in `cmd/warden/modules.go`. `warden modules` lists
what a binary contains and the licence of any data it uses.

## Contributing

Pull requests are welcome. Sign off every commit (`git commit -s`) under the
Developer Certificate of Origin. [CONTRIBUTING.md](CONTRIBUTING.md) covers
what to open first, the checks to run and the rules the code keeps.

## Security

Report vulnerabilities privately through
[GitHub private vulnerability reporting](https://github.com/pax-k/warden/security/advisories/new),
never in a public issue. [SECURITY.md](SECURITY.md) says what to include and
what happens next.

## License

warden is licensed under Apache-2.0 ([LICENSE](LICENSE)), the hub included.
[NOTICE](NOTICE) and [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) list the
code and assets built into the binary and their licences.

Data and rules keep their own licence:

- bundled: MISP warninglists (CC0 1.0), the ProjectDiscovery cdncheck
  snapshot (MIT), the nuclei-templates CVE paths in `packs/nuclei-cves.yaml`
  (MIT), the signature-base YARA rules in `packs/yara-signature-base.yaml`
  (Detection Rule License 1.1), and the ReversingLabs and bartblaze YARA
  rules (MIT). `packs/yara-webshells.yaml` is warden's own (Apache-2.0).
- downloaded on the host, never bundled: DB-IP Lite (CC BY 4.0) by
  `warden geoip update`; Canonical's Ubuntu OVAL (CC BY-SA 4.0), CISA KEV,
  FIRST EPSS and the Debian Security Tracker by `warden intel update`; and
  the IP lists you enable, each under its own terms.

`warden modules` prints each module's data and its licence;
`warden intel lists` shows the IP lists.
