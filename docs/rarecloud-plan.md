# Plan: RareCloud vps-apps servers (warden on every app, SSH first, web next)

Status: proposed. Suggested milestones are in
[Order and milestones](#order-and-milestones); the operator schedules them.
Issues #301–#307. Phases are marked Z1…Z6. They build on the RareCloud kit
(D5, #172), R6 setup discovery, R7 container logs from journald, and in
v0.7 on H1 (#148) and H2 (#149). Background and the business side are in
[rarecloud-integration.md](rarecloud-integration.md).

## Question

How does warden get onto [RareCloudio/vps-apps](https://github.com/RareCloudio/vps-apps)
servers, see the app each one runs, and protect it, starting in v0.6? And
how does the D11 pilot (#173) run on those servers?

## Short answer

Pilot first, integrate after. vps-apps needs no change for SSH, so that
comes first. The kit learns to wait until the vps-apps install finishes
before it starts warden (Z1). `warden doctor` names what vps-apps sets up
next to warden: fail2ban, the `vps_apps` nftables table, and an sshd
drop-in that sorts before warden's. A `fix:` makes the installer wait for
the dpkg lock. The D11 pilot adds vps-apps hosts and runs on that. Web
coverage comes in v0.7. vps-apps has no Caddy access log today, so we open
an issue upstream first, then send one logging PR (Z3). warden's side is
container services in the H1 catalogue, with the false-source and journald
drop cases counted (Z2). Everything starts in dry-run, rules in monitor,
the analyst idle.

## What warden has today

Checked on origin/main `bfe913c`, 2026-11-28. Upstream facts are for
vps-apps at `bf93e62` (MIT), checked the same day.

**vps-apps**
- One app per server: `docker`, `n8n`, `nextcloud`, `forgejo`,
  `wordpress`, `uptimekuma`, `grafana`, `ghrunner` or `glrunner`, on Ubuntu
  24.04. The install steps are a fixed list. There is no add-on mechanism
  (`install.sh:163-210`).
- The order recipe writes `/etc/vps-apps/env` and a retry timer, then exits.
  The install runs later and reports in
  `/var/lib/vps-apps/public/.well-known/rarecloud-app-status`. The status
  ends in `ready` or `failed:<step>`, with a 45-minute budget that ends in
  `failed:timeout` (`recipe/recipe.sh.tmpl:64-92`).
- The bootstrap's env parser accepts only six keys. Any other key fails the
  order with `failed:args` (`recipe.sh.tmpl:159-188`), so an order cannot
  carry `WARDEN_*` settings without an upstream change.
- `base/10-packages.sh` installs fail2ban. `base/70-ssh.sh:140-153` writes an
  sshd jail: 5 failures in 10 minutes ban for 1 hour, the same threshold as
  warden's `ssh-bruteforce` (`rules/ssh.yaml`). It also writes
  `/etc/ssh/sshd_config.d/10-vps-apps.conf`, which keeps password login on
  when root has no key (`70-ssh.sh:108-122`).
- The firewall is `table inet vps_apps`: input hook, priority 0, policy drop.
  It deletes and recreates only that table (`base/files/vps-apps.nft.tmpl`).
  Docker ports are filtered in the iptables `DOCKER-USER` chain.
- The proxy is `lucaslorentz/caddy-docker-proxy:2.13.1`, pinned by digest,
  in compose project `vps-apps-proxy`. It has no `log` directive, so there is
  no access log. Container logs use `json-file`, 10 MB × 3
  (`base/files/daemon.json`).
- `rc update` moves the app and proxy images only. It reuses the stored
  `/opt/vps-apps-data/proxy/compose.yml` (`bin/rc.d/update.sh:46-47`), and
  base steps never run again (`README.md:217`).
- All 7 PRs so far were written and merged by one maintainer. The repo is
  two days old and has no issues. CONTRIBUTING asks for an issue before a
  feature.

**warden**
- The kit's bootstrap exits as soon as `warden` is installed. It never
  upgrades ([warden-bootstrap.sh:35-38](../deploy/rarecloud/warden-bootstrap.sh)).
- The installer's `apt-get install` has no dpkg lock timeout
  ([install.sh:161](../scripts/install.sh)). vps-apps waits 600 s for the
  lock (`lib/apt.sh:4-17`). Ubuntu's first-boot unattended-upgrades holds
  it too. When the lock is busy, warden is not installed, and the only trace
  is `/var/log/warden-install.log`.
- postinstall runs `warden init --write` only when there is no
  `/etc/warden/warden.yaml` ([postinstall.sh](../deploy/pkg/postinstall.sh)).
  `warden-firstboot.service` does the same on clones. So init never runs
  again after an upgrade.
- [warden.service:47](../deploy/systemd/warden.service) masks
  `/var/lib/docker` and `/run/docker.sock` with `InaccessiblePaths=-…`. The
  `-` skips paths that are missing when the service starts. If warden
  starts before vps-apps installs Docker, the mask stays off until warden
  restarts. File permissions still keep the daemon out.
- `TestDaemonNeverReadsDocker` keeps Docker paths out of the daemon and its
  setup code (`modules/source/journald/containers_test.go:95-136`). init and
  doctor can't ask Docker anything.
- `checkFirewalls` reports only ufw and firewalld
  ([doctor.go:536-550](../internal/setup/doctor.go)). Nothing in warden
  mentions fail2ban, other nftables tables, or sshd drop-ins that sort before
  `10-warden.conf` ([harden.go:29](../internal/harden/harden.go)).
- warden's `table inet warden` drops in prerouting at raw priority, before
  DNAT ([nftables.go](../modules/actuator/nftables/nftables.go)). A drop is
  final. It works alongside `vps_apps` and covers Docker-published ports.
- A catalogue service must list log files: `ParseServices` rejects one
  without `logs` ([profiles.go](../catalogue/profiles.go)). A container-only
  service can't be listed today. H1 changes this file in v0.6.
- R7 reads container logs from journald when the container uses the journald
  log driver. It trusts only entries that dockerd wrote as root. vps-apps uses
  `json-file`, which the daemon can't read.
- The caddy profile matches `logger: http.log.access` exactly. A bare `log`
  logs under that name. `log { … }` logs as `http.log.access.log0`, which
  doesn't match. The catalogue's own Caddy hint shows the `log { … }` form
  ([services.yaml](../catalogue/services.yaml)), so it is wrong today.
- Over IPv6, Docker's userland proxy rewrites the client address to the
  bridge gateway (for example `172.18.0.1`) when the network has no IPv6.
  vps-apps creates `web` without `--ipv6`. That address is in the private
  never-touch seed, so every IPv6 visitor would merge into one address that
  can't be banned. `warden_parser_dropped_total{parser,reason}` is the
  metric for dropped lines ([failure-modes.md](failure-modes.md)).
- journald rate-limits each unit: 10000 messages per 30 s by default. With
  the journald driver, all container lines count against `docker.service`.
  Nothing in warden counts the "Suppressed N messages" entries.

## Z1: vps-apps hosts, SSH side

Issue #302.

An operator who orders a vps-apps server with the kit gets warden started
after the app install finishes, with doctor naming what vps-apps set up.

- **Wait for vps-apps.** When `/etc/vps-apps/env` exists,
  `warden-bootstrap.sh` installs with `WARDEN_DEFER_INIT=1`. postinstall then
  writes no config and neither enables nor starts the services. Today
  `WARDEN_NO_START=1` still runs init at install time and enables the
  units, so it isn't enough. The bootstrap enables `warden-vpsapps.path`,
  which watches the status file. Its service runs once the status reads
  `ready` or any `failed:*`, since a failed app still needs SSH watched. It
  runs `warden init --write` (only when there is no config, as
  `warden-firstboot.service` does), enables and starts `warden-enforcer` and
  `warden`, and disables itself. Starting after Docker exists keeps the
  `InaccessiblePaths` mask in place. A server set up over SSH after `ready`
  needs none of this.
- **doctor**, Info unless noted:
  - fail2ban is active with an sshd jail. It works alongside warden and
    keeps its own bans. Its 1-hour ban is shorter than warden's rule bans
    (up to 24 h).
  - other nftables tables with an input hook, by name (`inet vps_apps`).
    warden's drop runs first.
  - **Warn:** an sshd drop-in that sorts before `10-warden.conf` sets a key
    that harden manages (`10-vps-apps.conf`: `PasswordAuthentication yes`).
    sshd keeps the first value it reads, so warden's setting has no effect.
  - **Warn:** Docker exists, but the daemon's mount namespace has no mask on
    `/var/lib/docker`: "restart warden".
- No new config keys. `WARDEN_DEFER_INIT` is an installer setting, unset
  by default. warden still installs in dry-run.

Failure modes: the vps-apps status never reaches `ready` or `failed:*`, so
warden is installed but not started. There is no daemon to report it, so
the signal is the unit and the kit log: `warden-vpsapps.service` stays
waiting, and the bootstrap writes a line to `/var/log/warden-install.log`.
vps-apps' own 45-minute budget ends in `failed:timeout`, which starts
warden. Add a failure-modes.md row with that signal. The doctor lines above
are new Info and Warn results, not failure paths.

Tests: doctor unit tests with a fake `System` (a fail2ban jail, a
`10-vps-apps.conf`, `nft list tables` output, and a mountinfo with and
without the mask). A shell test of the path unit's status check on
`installing`, `ready` and `failed:proxy`.

Proof: the `kit` VM scenario with a stand-in for vps-apps. It writes
`/etc/vps-apps/env`, installs fail2ban, adds a `vps_apps` table and
`10-vps-apps.conf`, and sets the status to `installing`. warden is
installed but not running. Setting the status to `ready` starts it, and
`warden doctor` names fail2ban, `vps_apps` and the drop-in.

Files: `deploy/rarecloud/warden-bootstrap.sh`, `deploy/pkg/postinstall.sh`,
`deploy/systemd/warden-vpsapps.{path,service}`, `internal/setup/doctor.go`
(+ `_linux.go` for nft and mountinfo), `deploy/vm/guest-kit.sh`, and the
five install lists for the new units (`.goreleaser.yaml` archives and
nfpms, `scripts/install.sh`, `scripts/release.sh`, docs/install.md),
docs/rarecloud-pilot.md, docs/failure-modes.md, CHANGELOG.md.

Needs: nothing. Gates: none.

## Z2: container services in the catalogue (v0.7)

Issue #303.

An operator on any Docker host whose proxy logs through journald gets the
proxy's access log read without naming the container by hand. vps-apps is
the first case.

- **Schema.** A catalogue service may list `containers:` (an exact
  `name` and an `image` glob) in place of `logs:`, with a `tag`. This
  builds on H1's schema change to `services.yaml`. The evidence is journal
  entries that dockerd wrote as root for that container name. init reads
  them from the journal, never from Docker, so `TestDaemonNeverReadsDocker`
  still holds. Under Z1, init runs after `ready`, so Caddy has logged by
  then.
- **Entry:** `caddy-docker-proxy`, name `vps-apps-proxy-caddy-1`, image
  `lucaslorentz/caddy-docker-proxy*`, profile `caddy`. It renders an R7
  `containers:` rule with the exact name, not a glob. On runner servers CI
  jobs control Docker, and a job could start a container whose name matches
  a glob.
- **Proxied source.** init lists the host's addresses on Docker bridges. The
  rendered parser drops an `http.req` whose `src_ip` is one of them and
  counts it as `warden_parser_dropped_total{reason="proxied_src"}`. A
  health item says IPv6 visitors are seen as the gateway, and how to give
  the network IPv6.
- **journald drops.** The `journal-faults` source matches journald's
  "Suppressed N messages from <unit>" entries and adds them to
  `warden_journald_suppressed_total{unit}`. Sources turn `warn`.
- **Coverage.** H2's report shows "Caddy in Docker, no access log" when the
  container exists but logs nothing to journald. This is a lasting health
  item, not only a doctor line.
- Fix the catalogue's Caddy hint to the bare `log` form, or match the logger
  by prefix. The second is a parser.json change and goes in its own `fix:`.

Failure modes: proxied source (metric above, health item); journald
suppression (metric above, `sources: warn`); a container service with no
entries (H2's blind status). Three failure-modes.md rows.

Tests: catalogue parse tests for `containers:`; render tests for the exact
name; a parser test for `proxied_src`; a journald test with a "Suppressed"
entry; a fixture tree for Ubuntu 24.04 with vps-apps (H1's trees are
Debian only).

Proof: Z4's lab scenario: Caddy lines become `http.req` events with real
IPv4 client addresses; an IPv6 client is counted as `proxied_src` and never
banned; an HTTP flood raises the suppression metric.

Files: `catalogue/services.yaml`, `catalogue/profiles.go`,
`internal/setup/{services,detect,render}.go`, `modules/parser/json`,
`modules/source/journald`, docs/failure-modes.md, docs/install.md,
CHANGELOG.md.

Needs: H1, H2, Z1. Gates: none.

## Z3: upstream Caddy access log (vps-apps repo, v0.7)

Issue #304.

vps-apps gets an access log for its own use, and warden can read it.

- First an issue in vps-apps that proposes the change and asks about
  retention and privacy. The log holds visitor addresses, and journald has
  no 10 MB × 3 cap. Then one PR, in their style (`feat(proxy): …`, bats,
  `check-caddyfile.sh`, the PR template).
- The `caddy` service in `base/proxy/compose.yml` gets
  `logging: driver: journald`.
- Each app's `compose.expose.yml` gets a self-contained `caddy.log` label
  that gives a bare `log`: 9 files. No snippet `import`: on an old server
  moved to new code the labels are new but the Caddyfile is old, and an
  import would break it. Check first that caddy-docker-proxy turns an empty
  `caddy.log` label into a bare `log`.
- `rc update` refreshes the stored proxy compose file, so servers ordered
  before the change get it.
- Once any site has `log`, Caddy skips sites without one. Customer
  containers on `--app docker` need the label too; the README says so.
  Never use `servers { log_credentials }` to log every site: it writes
  Cookie and Authorization headers.

Failure modes: none in warden (Z2 owns them).

Tests: theirs: proxy.bats lines for the label and the logging stanza,
`check-caddyfile.sh`, and an `rc update` test.

Proof: their CI passes, and on Z4's VM `journalctl CONTAINER_NAME=vps-apps-proxy-caddy-1`
shows JSON lines with logger `http.log.access`.

Files: vps-apps `base/proxy/compose.yml`, `apps/*/compose.expose.yml`,
`bin/rc.d/update.sh`, `tests/`. In warden, only the issue that tracks it.

Needs: the upstream issue answered. Gates: the maintainer accepts the
change.

## Z4: vps-apps lab scenario (v0.7)

Issue #305.

`make vm-lab-vpsapps` runs vps-apps at a pinned commit next to warden on
ubuntu-24.04.

- The lab VM is behind NAT and gets no ACME certificate, and
  `app_ready_check` curls HTTPS without `-k`. Use Caddy `tls internal` or
  pebble in the lab, never on a real order. The DNS wait takes 300 s.
- Apps: `docker` and `wordpress`.
- Assertions: `vps_apps` and `warden` tables are both loaded. An attacker
  in a network namespace on an RFC 5737 address is banned and can't reach
  443. Caddy lines arrive with real IPv4 addresses. An IPv6 client is
  counted as `proxied_src`. An HTTP flood raises the suppression metric. SSH
  brute force opens an incident with fail2ban present (check the log lines,
  not which tool bans first). No ban lands inside never-touch. Moving the
  server from an older vps-apps commit with `rc update` keeps all of this.

Failure modes: none new.

Tests: the scenario is the test.

Proof: `make vm-lab-vpsapps` exits 0 on a fresh VM.

Files: `scripts/vm-lab.sh`, `deploy/vm/guest-vpsapps.sh`,
`deploy/vm/warden-lab.yaml` (or a second template), Makefile, docs/vm-lab.md.

Needs: Z1, Z2, Z3 (or its branch). Gates: none.

## Z5: app login rules (v0.7)

Issue #306.

An operator sees password guessing against the apps vps-apps sells.

- Rules in monitor for Nextcloud, Forgejo, n8n, Uptime Kuma and Grafana
  login failures, read from Caddy's status and path. WordPress is Q7's.
  Each rule names the status code the app returns on a failed login,
  checked against the app's pinned image.
- Fixtures per rule. They go into `rules/http.yaml`, or into a pack if
  there are many.

Failure modes: none new.

Tests: `warden rules test --fixtures`, `warden rules coverage`.

Proof: a replay of recorded login failures for each app raises signals in
monitor.

Files: `rules/http.yaml` or `packs/`, `testdata/`, docs/rules.md,
CHANGELOG.md.

Needs: Z2, Q7. Gates: each app's failed-login response checked on its
pinned image.

## Z6: upgrades on vps-apps hosts (v0.7)

Issue #307.

An operator can move a vps-apps host to a newer warden and pick up sources
added since the first install.

- A runbook in docs/rarecloud-pilot.md: run `install.sh` with a new
  `WARDEN_VERSION`, then `warden services` to see missing sources. The
  bootstrap never upgrades, and init doesn't run again.
- `warden services` (H2) suggests the source for a catalogue service with
  evidence that no configured source reads.

Failure modes: none new.

Tests: an H2 test for the suggestion.

Proof: the `upgrade` VM scenario from v0.6 to the current build on a host
with the vps-apps stand-in: after the runbook, `warden services` lists the
Caddy source as suggested.

Files: docs/rarecloud-pilot.md, `internal/setup` (H2's report),
`deploy/vm/guest-upgrade.sh`.

Needs: Z2, H2. Gates: none.

## Outside the Z phases

- **fix: the installer waits for the dpkg lock** (#301). `apt-get -o
  DPkg::Lock::Timeout=600` plus one retry, and the same for `dnf`/`yum` where
  they have a lock wait. This helps every Ubuntu host, not only vps-apps.
  v0.6.
- **docs: vps-apps in the pilot runbook.** In this PR: install over SSH
  after `ready`, keep fail2ban on, seed never-touch with the ranges plus
  your own session, and restart warden if Docker was installed after it.
- **D11 (#173)** adds vps-apps hosts. It keeps the Cloud VM and Debian
  hosts it already lists. It is SSH only, so it doesn't wait for Z2–Z6.
  In dry-run, compare warden's "would block" count with fail2ban's bans: the
  thresholds are the same. Before SSH enforce, the customer runs
  `warden doctor` from their own session, so the sessions provider seeds
  their address. vps-apps keeps password login on, so a customer who
  mistypes is a likely ban.

## Invariants

- **No cgo, enforcer unchanged.** No phase touches `internal/enforcer` or
  adds a dependency.
- **The daemon never reads Docker.** Z2 reads only the journal.
  `TestDaemonNeverReadsDocker` and the `InaccessiblePaths` mask stay, and
  Z1 makes sure the mask is in place on vps-apps hosts.
- **Safe defaults.** warden still installs in dry-run. Z5's rules start in
  monitor. No new config key is on by default.
- **Never-touch in both processes.** Unchanged. Z2 stops the gateway address
  from looking like a client, so it never reaches policy as one.
- **Backpressure never blocks a source.** The journald drops already happen.
  Z2 counts them.
- **Out of the traffic path.** warden keeps its own table and never edits
  vps-apps files. fail2ban and `10-vps-apps.conf` are reported, not changed.
- **Outbound data.** None new.

## Alternatives considered

- **Upstream add-on step.** vps-apps would own an opt-in warden step: an
  order key, an install flag, a step in `VA_STEPS`, and `rc status`. It gives
  the best end state, one order with warden visible in `rc`. It lost
  because the upstream change is large. It touches the strict env parser,
  `render-recipe`, the install flags, `already_ready` and the needrestart
  test driver, in a repo with no outside contributions yet. Base steps never
  run again, so the warden version pinned at order time would never move.
  It can still come later on top of Z1.
- **warden as a container in the vps-apps stack.** warden would ship as a
  compose service that `rc update` moves. It lost because it breaks ADR
  0002's split: the root enforcer and the log parser would share a
  container, and reading container logs would need the Docker socket. The
  v0.6 brief rules out "no single root container" and the Docker socket
  for the daemon. It is also blocked on D3, which waits on #168.
- **Everything in v0.6.** The same phases as this plan, with Z2–Z4 pulled
  into v0.6. It lost because Z2 needs H1 and H2, which are wave 2 and 3 of a
  51-issue milestone. Z3 depends on a maintainer outside our control. D11
  doesn't need any of it.

## Order and milestones

| Phase | Issue | What | Size | Needs | Suggested milestone |
|---|---|---|---|---|---|
| fix: dpkg lock | #301 | installer waits for the dpkg lock | S | — | v0.6, wave 2 |
| **Z1** | #302 | start after vps-apps; doctor names fail2ban, `vps_apps`, the drop-in, the Docker mask | M | — | v0.6, wave 2 |
| **Z2** | #303 | container services in the catalogue, `proxied_src`, journald drops | M | H1, H2, Z1 | v0.7 |
| **Z3** | #304 | upstream Caddy access log (issue, then PR) | M (their repo) | upstream issue answered | v0.7 (the issue can open now) |
| **Z4** | #305 | `make vm-lab-vpsapps` | M-L | Z1, Z2, Z3 | v0.7 |
| **Z5** | #306 | app login rules in monitor | M | Z2, Q7 | v0.7 |
| **Z6** | #307 | upgrade runbook, `warden services` suggests missing sources | S | Z2, H2 | v0.7 |
| D11 | #173 | add vps-apps hosts | — | RareCloud access | not scheduled |

## Open questions

- Does Virtualizor run a plan-level recipe and an order-level recipe on the
  same server? Its create-VPS API takes one recipe ID. This plan assumes
  RareCloud keeps one combined recipe per app, mode and vps-apps commit, and
  asks during D11.
- Does caddy-docker-proxy turn an empty `caddy.log` label into a bare
  `log`? Z3 checks first. If not, the label carries `output stderr`, which
  logs as `log0`, and Z2 adds the prefix match.
- Do IPv4 clients keep their source address through Docker's DNAT with
  `firewall-backend: iptables`? Docker's docs don't say. Z4 tests it.
- Will vps-apps accept access logs on customer servers, and with what
  retention? The Z3 issue asks.
