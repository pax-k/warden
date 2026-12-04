# RareCloud integration: notes

Status: **notes** (2026-11-28). The vps-apps work is now planned in
[rarecloud-plan.md](rarecloud-plan.md) (Z1–Z9). The hosted hub, consensus
and the paid tier below are not planned yet. The install kit that already
exists is in [rarecloud-pilot.md](rarecloud-pilot.md).

The question: how warden gets onto RareCloud servers through
[RareCloudio/vps-apps](https://github.com/RareCloudio/vps-apps), and how it
can stay open source for self-hosters while RareCloud sells a managed tier
to its clients.

## vps-apps today

Read at commit `bf93e62` on 2026-11-28 (MIT licence, public). The app
list was rechecked at `bfaf6d8` on 2026-11-29.

- **One app per server.** `install.sh --app <name>` takes one of `docker`,
  `n8n`, `nextcloud`, `forgejo`, `wordpress`, `uptimekuma`, `grafana`,
  `openwebui`, `qdrant`, `ghrunner`, `glrunner`, and records it as `APP=` in `/etc/vps-apps/app.env`.
  Ubuntu 24.04 only.
- **Fixed steps with markers.** `network`, `packages`, `swap`, `sysctl`,
  `docker`, `firewall`, `proxy`, `ssh`, `motd`, then the app hooks
  (`app_prepare`, `app_up_setup`, `app_create_admin`, `app_expose`,
  `app_ready_check`). A finished step leaves a marker, so a second run
  continues where the first stopped.
- **Apps are folders.** `apps/<name>/app.sh` plus compose files. Most are
  Docker Compose. `ghrunner` runs a host binary under its own systemd unit
  after checking the release's SHA-256: the precedent for a host install.
- **Firewall.** nftables `table inet vps_apps`, input policy drop, with 22,
  80, 443 and the ports opened by `rc port open`. Only that table is
  replaced. Docker-published ports are filtered in the iptables
  `DOCKER-USER` chain (`daemon.json` sets `firewall-backend: iptables`).
- **fail2ban** sshd jail: 5 failures in 10 minutes ban for 1 hour
  (`base/70-ssh.sh`). unattended-upgrades is on.
- **Proxy.** `lucaslorentz/caddy-docker-proxy` in Docker on 80 and 443,
  configured from container labels, with Docker reached through
  `tecnativa/docker-socket-proxy` (`POST: "0"`). The base Caddyfile has **no
  `log` directive**, so there is no access log today.
- **Container logs.** `json-file`, 10 MB × 3.
- **Orders.** `recipe/recipe.sh.tmpl` is a Virtualizor recipe filled with
  `{{vps_hostname}}`, `{{username}}` and `{{root_pass}}`. It installs a
  bootstrap script retried by a timer. Progress is served at
  `http://<ip>/.well-known/rarecloud-app-status`. An order cannot carry a
  token.
- **CI.** GitHub Actions runs shellcheck, bats with command stubs, compose
  and Caddyfile checks, and gitleaks. Code is pinned by commit SHA and images
  by digest. `rc update` moves images within their major version.

## Where warden fits

warden is not one more `--app`: it protects whatever app the server runs.
It fits as an add-on that every app can have.

| Area | What happens | Effect |
|---|---|---|
| nftables | warden uses its own `table inet warden` and touches no other table. Its chain hooks prerouting at raw priority, before conntrack and DNAT ([nftables.go:21-22](../modules/actuator/nftables/nftables.go)). | Bans also cover Docker-published ports. No conflict with `vps_apps`. |
| fail2ban | Both watch SSH. The jail uses the same numbers as `ssh-bruteforce` (5 failures in 10 minutes), but the two count different lines. | Keep both. warden doesn't edit fail2ban's config; `warden doctor` reports the jail (Z1). |
| Web logs | Caddy writes no access log, and container logs are `json-file`, which the unprivileged daemon can't read. | vps-apps adds a bare `log` and writes Caddy's access log to a file the `adm` group can read (Z3). warden reads that file (Z2). |
| Never-touch | RareCloud's management ranges are not known yet (D11). | An order carries only the `--with warden` flag (Z8), and the ranges must stay out of vps-apps' public repo. They are set over SSH after the order; until then the host stays in dry-run. |
| LLM key | An order cannot carry a token. | The analyst stays idle until a key is added over SSH ([ADR 0011](adr/0011-outbound-data.md)). |
| Dashboard | warden listens on 127.0.0.1:9478. | Reach it over an SSH tunnel. Do not publish it through Caddy. |
| Updates | vps-apps pins everything. | vps-apps pins warden's `.deb` by version and sha256 per arch in its own code (Z8), so the pin rides vps-apps' `stable`: new orders get the pinned version. Running servers keep theirs: vps-apps' install.sh doesn't run again on a ready server, and `rc update` doesn't move warden. Upgrades follow a runbook (Z6). |
| Container audit | Every vps-apps server mounts `docker.sock` into the socket proxy. | R8 (`warden audit containers`, v0.6) will flag it on every server; it has no way yet to know a read-only proxy. Muting a finding is a safety question, so it stays open for R8. On runner servers the real risk is that CI jobs control Docker. |

## Ways to integrate

1. **Opt-in add-on in vps-apps (chosen on 2026-12-04, Z8).** The customer
   ticks warden under the app choice. The recipe passes it to install.sh
   as `--with warden`, and a fatal, retried base step installs a pinned
   warden `.deb` in dry-run, with never-touch seeded and the analyst idle.
   `rc status` can show one warden line. Tested with bats stubs like the
   other steps, and with vps-apps' real-server smoke. Any app can have it.
   vps-apps owns the step and the pin; a maintainer asked for it as a PR
   on [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12).
2. **Recipe only (Z1's tail).** A recipe ends with warden's tail, which
   installs warden once vps-apps is done. It works on recipes you control:
   a plain Virtualizor or cloud-init recipe, or a vps-apps test recipe you
   append it to by hand. No endpoint appends it to vps-apps orders.
3. **`--app warden-hub`.** A server that runs the fleet hub on HTTPS behind
   Caddy. A real app shape, for the premium tier below.

Every option needs the Caddy access log, which is useful to vps-apps on its
own. vps-apps asks for an issue first only for a new app, but the log
holds visitor addresses, so Z3 opens an issue about retention and privacy
before the PR. The plan chose option 2 first (Z1, 2026-11-29), on the
premise that RareCloud's release endpoint would append the tail to every
vps-apps recipe. On 2026-12-04 a vps-apps maintainer said no such endpoint
exists or will be built, and asked for option 1 as a PR. Z8 is that PR,
and Z9 is warden's side
([rarecloud-plan.md](rarecloud-plan.md#how-vps-apps-installs-warden-decided-2026-12-04)).

## What RareCloud gets

Shipped in v0.5.0, on every server:

- SSH and web detection (brute force, scanners, sequences, per-account
  baselines), expiring nftables bans that cover container ports, and
  never-touch checked in both processes.
- Intel feeds (Spamhaus DROP, Feodo, blocklist.de, ThreatFox, AbuseIPDB with
  a key, TAXII), GeoIP, ASN and CDN awareness.
- A nightly audit (sshd, sysctl, listeners, updates, running services), CVE
  exposure with CISA KEV and EPSS, and `warden harden apply` for sshd and
  sysctl findings.
- `warden scan`: YARA for webshells and miners, joined with the traffic that
  touched the file.
- An analyst that explains incidents, a dashboard, an agent inbox and a
  daily briefing.
- Webhooks, SIEM export, OpenCTI and MISP sightings.
- `warden hub serve` for one owner's servers: a ban approved once is offered
  on the others, with a Fleet view.
- The RareCloud kit: Virtualizor recipe, cloud-init, Terraform,
  `warden reset --for-image` ([rarecloud-pilot.md](rarecloud-pilot.md)).
- v0.5.1: a recipe tail that installs warden once the vps-apps install is
  done, and doctor names fail2ban and the `vps_apps` table (Z1). No
  endpoint appends the tail to vps-apps orders; they get warden through
  `--with warden` in vps-apps (Z8, planned). The tail works on recipes you
  control.

Planned:

- **v0.6:** an opt-in `--with warden` step in vps-apps (Z8, Z9);
  `warden services` (H1, H2);
  WordPress login attacks (Q7); `warden audit containers` (R8);
  `warden audit exposure` (I14); IPv6 prefix bans (Q11); Suricata and Zeek
  (N2, N3).
- **v0.7:** Caddy access logs from vps-apps (Z2, Z3), login attacks on
  Forgejo, n8n, Grafana and Nextcloud (Z5); exploit signs for
  the apps RareCloud sells (E-phases); model bans under operator policy and
  hard ceilings (J5, A6).
- **v0.8, v0.9:** a more autonomous agent; kernel prevention on KVM plans
  only (OpenVZ and LXC are detection only, D6).
- **v1.0:** the rest of the hub (G9 Postgres backend, consensus #62, signed
  feeds R10), outside-in scans (I15), tamper evidence (K8).
- **Unscheduled:** the pilot soak D11 (#173), which waits for RareCloud
  access. It adds vps-apps hosts and is SSH only, so it doesn't wait for
  the web phases.

## Open source and premium

Facts, checked 2026-11-28: the repo is private; `LICENSE` is Apache-2.0;
the hub belongs to one customer ([ADR 0013](adr/0013-thin-hub.md)). Bundled
data is MIT, CC0, CC BY, CC BY-SA or DRL 1.1, each listed in
`moduleDataNotes` in `cmd/warden/modules.go`. Feeds are fetched by each
host and never re-served. All of these get a licence recheck before a paid
service launches.

| Tier | Who | What |
|---|---|---|
| Community | Self-hosters | Everything that runs on a host, and the self-hosted hub. Free and open source. |
| RareCloud clients | Paid add-on per server | A hub hosted by RareCloud with one tenant per client; LLM tokens paid by RareCloud and capped with `llm.daily_tokens`; RareCloud reviews dry-run results and switches hosts to enforce; signed rule packs; reports; support. |
| RareCloud network | RareCloud internal | warden on RareCloud's own servers; a network blocklist from clients who opt in (consensus with a quorum, expiring decisions), pushed to RareCloud's edge; early warning of compromised client servers, with consent. |

The whole agent stays open: a root-level security tool has to be auditable.
The paid parts are operations: hosting, multi-tenancy, consensus, billing
and support. They live in a separate private repo, as their own process or
as extra modules in a separate build (`cmd/warden/modules.go` is a list of
blank imports and `pkg/module` is the stable API). The no-cgo, single-binary
rule still holds.

What the premium tier needs that does not exist:

- an ADR for a multi-tenant hosted hub (ADR 0013 is one customer per hub);
- G9's second store backend (Postgres, v1.0) behind the hub;
- an ADR for consensus and the edge push, with consent per client
  ([ADR 0011](adr/0011-outbound-data.md) already requires a `sends:` label
  and an explicit choice for anything that leaves a host);
- billing and tenant provisioning, outside this repo.

## Diagrams

### One server

```mermaid
flowchart TB
  net([Internet traffic]) --> ban
  subgraph host["vps-apps server, Ubuntu 24.04"]
    ban["warden ban set<br/>prerouting, raw priority"] --> fw["vps_apps firewall<br/>22, 80, 443, rc ports"]
    fw --> apps["sshd, Caddy, the app"]
    apps -- logs --> daemon["warden daemon<br/>unprivileged: detect, decide, explain"]
    jobs["one-shot jobs<br/>scan, audit, no network"] -- ctl socket --> daemon
    daemon -- "ban IP for TTL" --> enf["enforcer<br/>root, no network"]
    enf --> ban
  end
  feeds[("intel, CVE, GeoIP")] -- pulled --> daemon
  daemon -- "evidence via pkg/llmsafe, opt-in" --> llm[("LLM API")]
  daemon -- "records out, OCSF" --> hub[("warden hub")]
  hub -- "shared bans, as ask" --> daemon
```

### Tiers

Dashed edges and nodes marked "planned" do not exist yet.

```mermaid
flowchart TB
  subgraph community["Community (open source)"]
    s1["self-hosted servers"] <--> h1["own hub<br/>one owner, shipped"]
    h1 --> o1["owner<br/>dashboard over SSH"]
  end
  subgraph clients["RareCloud clients (paid)"]
    s2["client servers<br/>vps-apps add-on"] <-.-> h2["hosted hub, planned<br/>tenant per client"]
    h2 -.-> ops["RareCloud ops, planned<br/>managed enforce, reports"]
  end
  subgraph network["RareCloud network (internal)"]
    s3["RareCloud infra"] -.-> cons["consensus, planned<br/>quorum, expiring bans"]
    cons -.-> edge["RareCloud edge, planned<br/>network blocklist"]
  end
  h2 -. "opt-in per client" .-> cons
```

### What crosses each boundary

| Flow | Direction | What moves | Default | Basis |
|---|---|---|---|---|
| Logs → daemon | on the host | sshd journal, Caddy and app logs | on | Caddy needs a `log` in vps-apps, written to a file (Z3); warden reads that file (Z2) |
| Daemon → enforcer | unix socket | ban an IP for a TTL | dry-run until an operator enforces | [ADR 0002](adr/0002-privilege-separation.md); never-touch checked again in the enforcer |
| Jobs → daemon | ctl socket | scan and audit findings | per timer | [ADR 0006](adr/0006-one-shot-jobs.md); jobs have no network |
| Intel, CVE, GeoIP | in (pull) | lists and databases | lists off until enabled; CVE data on `warden intel update` | each source's terms; never re-served |
| LLM API | out | incident evidence, untrusted text through `pkg/llmsafe` | on, idle until a key is set | [ADR 0011](adr/0011-outbound-data.md) |
| Host → hub | out (push) | incident and action records, no raw log lines | off | [ADR 0013](adr/0013-thin-hub.md) |
| Hub → host | in (pull) | bans approved on another host, as `ask` | off | ADR 0013 point 5 |
| Hub → consensus | out, opt-in per client | which IPs were banned, and when | off | planned (#62), needs an ADR |
| Consensus → edge | RareCloud internal | expiring network blocklist | an operator promotes it | planned (D8 `actuator.edge`) |

Three rules hold in every tier:

1. The hub never connects to a host. Hosts open no port for it.
2. Every ban is decided on the host. A ban from a hub or from consensus
   arrives as a proposal; that host's policy decides and its enforcer acts.
3. Each step outward is its own choice: records to a hub, then consensus.

## Open decisions

For the operator:

1. **Licence at the public release:** decided 2026-11-28: Apache-2.0
   for everything, the hub included. The repo goes public under it.
2. **Who runs the paid service:** RareCloud under a licence or partnership,
   or us with RareCloud reselling.
3. **Contributions:** decided 2026-11-28: DCO (a Signed-off-by line on
   each commit), no CLA. See CONTRIBUTING.md.
4. **The name:** a trademark on "warden" is what stops someone selling it
   under the same name. The licence doesn't.

For RareCloud:

1. Their management and monitoring ranges, for never-touch.
2. warden in the vps-apps base layer, or only in the order recipe.
   Answered on 2026-12-04: an opt-in add-on in vps-apps, picked per order
   (Z8). Still open: how the checkbox reaches the recipe, a panel token or
   a second recipe per app.
3. Who runs warden: each client, or RareCloud as a managed service.
4. Pilot hosts for D11.
