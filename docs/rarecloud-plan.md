# Plan: RareCloud vps-apps servers (warden on every app, SSH first, web next)

Status: scheduled. Z1 (#302) and the dpkg-lock fix (#301) are in v0.6,
wave 2 ([brief](milestones/v0.6-coverage.md)); Z2–Z6 (#303–#307) are in
v0.7. The operator placed them on 2026-11-28; see
[Order and milestones](#order-and-milestones). Z1 was amended on
2026-11-29 to the recipe tail (see [Z1](#z1-vps-apps-hosts-ssh-side) and
[How warden gets into a vps-apps order](#how-warden-gets-into-a-vps-apps-order)). Phases are marked Z1…Z6.
They build on the RareCloud kit (D5, #172), R6 setup discovery, R7
container logs from journald, and in v0.7 on H1 (#148) and H2 (#149).
Background and the business side are in
[rarecloud-integration.md](rarecloud-integration.md).

## Question

How does warden get onto [RareCloudio/vps-apps](https://github.com/RareCloudio/vps-apps)
servers, see the app each one runs, and protect it, starting in v0.6? And
how does the D11 pilot (#173) run on those servers?

## Short answer

Pilot first, integrate after. vps-apps needs no change for SSH, so that
comes first. RareCloud's recipe for a vps-apps product ends with warden's
tail: it leaves a timer that installs warden once the vps-apps install is
done (Z1). `warden doctor` names what vps-apps sets up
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
vps-apps at `bf93e62` (MIT), checked the same day, and rechecked at
`bfaf6d8` on 2026-11-29 for Z1's amendment.

**vps-apps**
- One app per server: `docker`, `n8n`, `nextcloud`, `forgejo`,
  `wordpress`, `uptimekuma`, `grafana`, `openwebui`, `qdrant`, `ghrunner`
  or `glrunner`, on Ubuntu 24.04 (`install.sh:73-75` at `bfaf6d8`). The
  install steps are a fixed list. There is no add-on mechanism
  (`install.sh:163-210`).
- The order recipe writes `/etc/vps-apps/env` and a retry timer, then exits.
  The install runs later and reports in
  `/var/lib/vps-apps/public/.well-known/rarecloud-app-status`. A failed
  attempt may leave `failed:<reason>` (`download`, an install step,
  `ready-check`, …) or keep `installing` (a timeout, or no IPv4 yet). The
  timer `vps-apps-install.timer` runs again 60 s later, so a `failed:*`
  value is not final on its own. `failed:args` and `failed:os` are final at
  once. The budget is 45 minutes or 30 attempts. When it runs out, or on
  `ready`, the bootstrap's `finish` disables the timer. A final failure
  keeps install.sh's `failed:<step>`, or writes the last reason
  (`recipe/recipe.sh.tmpl:64-120, 146-166, 211-266, 289`).
- The recipe is POSIX sh run by dash under `set -eu` and `umask 077`
  (`recipe/recipe.sh.tmpl:9-10`). It only writes files and enables
  `vps-apps-install.timer`, which is its last command
  (`recipe/recipe.sh.tmpl:325-326`). `bin/render-recipe` fills in the app, mode and
  version, and RareCloud's release endpoint uses it
  (`bin/render-recipe:2`). Panel values sit only in quoted heredocs.
- `/etc/needrestart/conf.d/vps-apps.conf` stops needrestart from restarting
  `vps-apps-install.service`, because a restart of a oneshot that runs apt
  waits on the dpkg lock its own apt run holds
  (`base/files/needrestart-vps-apps.conf`).
- vps-apps installs no cosign (`base/10-packages.sh:6`), so warden's
  `install.sh` checks only the sha256 there and never refuses an unsigned
  release.
- The bootstrap's env parser accepts only six keys. Any other key fails the
  order with `failed:args` (`recipe.sh.tmpl:159-188`), so an order cannot
  carry `WARDEN_*` settings without an upstream change.
- `base/10-packages.sh` installs fail2ban. `base/70-ssh.sh:140-153` writes an
  sshd jail: 5 failures in 10 minutes ban for 1 hour, every time. warden's
  `ssh-bruteforce` ([rules/ssh.yaml](../rules/ssh.yaml)) uses the same 5 in
  10 minutes, and its first ban is also 1 hour; repeat bans get longer (see
  the escalation ladder below). The two count different lines: fail2ban's
  sshd filter also counts `Invalid user` lines, which warden parses as
  `auth.invalid_user`, not `auth.fail`; and warden's `ssh-invalid-user-spray`
  and `ssh-preauth-churn` also propose bans.
- `base/70-ssh.sh` also writes `/etc/ssh/sshd_config.d/10-vps-apps.conf`,
  which keeps password login on when root has no key (`70-ssh.sh:108-122`).
- The firewall is `table inet vps_apps`: input hook, priority 0, policy drop.
  It deletes and recreates only that table (`base/files/vps-apps.nft.tmpl`).
  Docker ports are filtered in the iptables `DOCKER-USER` chain.
- The proxy is `lucaslorentz/caddy-docker-proxy:2.13.1-alpine`, resolved to
  a digest at install (`base/60-proxy.sh:9,95`), in compose project
  `vps-apps-proxy`. It has no `log` directive, so there is no access log.
  Container logs use `json-file`, 10 MB × 3 (`base/files/daemon.json`).
- `rc update` moves the app and proxy images only. It reuses the stored
  `/opt/vps-apps-data/proxy/compose.yml` (`bin/rc.d/update.sh:46-47`), and
  base steps never run again (`README.md:217`).
- All 7 PRs so far were written and merged by one maintainer. The repo is
  two days old and has no issues. CONTRIBUTING asks for an issue first only
  for a new app; a small fix can go straight to a PR (`CONTRIBUTING.md:19-21`).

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
  `/var/lib/docker`, `/run/docker.sock`, `/run/containerd` and
  `/var/lib/containerd` with `InaccessiblePaths=-…`. The `-` skips paths
  that are missing when the service starts. If warden starts before vps-apps
  installs Docker, the mask stays off until warden restarts. containerd
  makes `/run/containerd` again at each boot, and `warden.service` is not
  ordered after containerd or Docker, so a boot where warden starts first
  leaves that path unmasked too. File permissions still keep the daemon
  out.
- `TestDaemonNeverReadsDocker` keeps Docker paths out of the daemon and its
  setup code: it fails if a non-test `.go` file under `cmd`, `internal`,
  `modules` or `pkg` names `/var/lib/docker`, `docker.sock` or
  `containerd.sock` (`modules/source/journald/containers_test.go:95-136`).
  init and doctor can't ask Docker anything.
- `checkFirewalls` reports only ufw and firewalld
  ([doctor.go:536-550](../internal/setup/doctor.go)). doctor doesn't detect
  fail2ban or other nftables tables. `warden harden plan` already marks a fix
  `overridden` when an sshd drop-in read before `10-warden.conf` sets the key
  first, and doesn't write it
  ([harden.go:256](../internal/harden/harden.go)). doctor says nothing about
  that.
- `warden doctor` warns when a logged-in session's address is not in
  never-touch, but it doesn't add it
  ([doctor.go:357-373](../internal/setup/doctor.go)). Only `warden init`
  seeds sessions, and only when it writes the config.
- A rule ban lasts 1 h the first time, then 24 h, then 7 days
  ([policy.go:97-98](../internal/policy/policy.go)). In the config
  `warden init` writes, rule bans up to 24 h are automatic in enforce,
  except rules labelled confidence below 2, which ask
  ([render.go:170-173](../internal/setup/render.go)).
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
- journald rate-limits each unit. The default is 10000 messages per 30 s,
  scaled up by free disk space (about 4× to 5× on a typical disk) and counted
  separately per priority, so Docker's stdout and stderr lines have separate
  budgets. With the journald driver, all container lines count against
  `docker.service`.
  Nothing in warden counts the "Suppressed N messages" entries.

## Z1: vps-apps hosts, SSH side

Issue #302. Amended on 2026-11-29: the kit now waits from a tail on the
vps-apps recipe, instead of packaged units and a deferred init. The old
shape is under [Alternatives considered](#alternatives-considered).

An operator who orders a vps-apps server with the kit gets warden installed
after the app install finishes, in dry-run, with doctor naming what
vps-apps set up.

- **The tail.** RareCloud's release endpoint already renders the vps-apps
  recipe (`bin/render-recipe:2`). For a product sold with warden (every vps-apps product, unless the open
  question below says otherwise), it appends
  `warden-vpsapps-tail.sh` after the recipe's last line. vps-apps needs no
  change.
  - The tail writes the kit bootstrap to
    `/usr/local/lib/warden-kit/bootstrap.sh` (directory and file 0700)
    through one quoted heredoc, then runs it with `sh`. RareCloud fills in
    the settings block inside the heredoc, as operators do for the plain
    bootstrap today. The quoted heredoc stops the recipe's shell from
    expanding a value, but the bootstrap's own `sh` still reads the
    settings as double-quoted assignments. So the endpoint single-quotes
    each value and rejects one holding `'` or a newline. The render script
    documents that rule, and its test checks a value with `$(…)` stays
    text.
  - The recipe runs under `set -eu` and `umask 077`. The tail is one
    `{ … } || true` group with its commands joined by `&&`, so nothing in
    it can fail the vps-apps order. It uses no unset variable.
  - The tail is rendered from `warden-bootstrap.sh` by
    `scripts/render-vpsapps-tail.sh` (`make vpsapps-tail`) and committed. A
    test fails when the committed file differs from the render. It goes into
    CLAUDE.md's generated-files list.
  - It ships as a release extra file next to `warden-bootstrap.sh`, named
    one by one in `.goreleaser.yaml` (`checksum.extra_files` and
    `release.extra_files`), and joins the `WARDEN_REPO` loop in
    `cmd/warden/release_facts_test.go`. Nothing installs it on a host, so
    the five install lists don't change.
- **Wait for vps-apps.** vps-apps is done when the status reads `ready`, or
  reads `failed:*` and `vps-apps-install.timer` is no longer enabled. A
  `failed:*` with the timer still enabled is retried, so it doesn't count.
  - The bootstrap starts with `umask 022`, whichever umask called it. Right
    after its "already installed" check, and before the DNS wait, it checks
    for `/etc/vps-apps/env`. On any other host, or once vps-apps is done, it
    installs as today.
  - When vps-apps is not done, the bootstrap writes `warden-kit.service`
    (oneshot, runs `/usr/local/lib/warden-kit/bootstrap.sh`) and
    `warden-kit.timer` (`OnBootSec=1min`, `OnUnitInactiveSec=1min`,
    `AccuracySec=1s`, as vps-apps' own timer sets) to
    `/etc/systemd/system`. It runs `systemctl daemon-reload` and
    `systemctl enable --now warden-kit.timer`, logs one line to
    `/var/log/warden-install.log`, and exits 0. From the tail this needs no
    network.
  - It also writes `/etc/needrestart/conf.d/warden-kit.conf`, which tells
    needrestart never to restart `warden-kit.service`. The install runs apt
    from inside that oneshot, and a restart would wait on the dpkg lock its
    own apt run holds, the case vps-apps guards against for its installer.
  - Each timer run reruns the bootstrap. When vps-apps is done, it waits for
    DNS, downloads and checks `install.sh`, and runs it, as today. The
    install writes the config with `warden init --write` and starts warden,
    in dry-run. A failed app still needs SSH watched, so a final `failed:*`
    installs warden too.
  - After `install.sh` exits 0, the bootstrap disables the timer, then
    removes the kit units, the needrestart file and
    `/usr/local/lib/warden-kit`, which holds the settings. The "already
    installed" check does the same cleanup, in case a run stopped halfway.
  - Two budgets end the wait. If vps-apps is still not done 3 hours after
    the first run (a stamp in `/var/lib/warden-kit/`), the bootstrap logs it
    and installs anyway, so SSH is watched. vps-apps' own budget is 45
    minutes, so this is only for a host where its timer was stopped by hand.
    After 30 failed `install.sh` runs, the bootstrap logs "giving up" and
    disables the timer. It keeps `/usr/local/lib/warden-kit` (root, 0700,
    holding the settings), so an operator can fix the cause and run it
    again; the log line says so.
  - Installing after Docker exists keeps the `InaccessiblePaths` mask in
    place on the first start. For later boots, `warden.service` gets
    `After=docker.service containerd.service` (ordering only, no `Wants=`),
    which does nothing on hosts without them.
  - The secrets (`WARDEN_WEBHOOK_URL`, `WARDEN_ANTHROPIC_API_KEY`) stay in
    the 0700 bootstrap until init writes them to `/etc/warden/warden.env`
    (0600), then the bootstrap goes. `init.env` keeps holding no secrets.
    The recipe itself holds them too, as the plain bootstrap recipe does
    today.
  - A server set up over SSH after `ready` needs no tail: the plain
    bootstrap or `install.sh` installs at once.
- **doctor**, Info unless noted. The nftables and mountinfo checks need root;
  run as another user, doctor says "run as root to check" instead, as the
  nftables probe does.
  - fail2ban is active with an sshd jail. It works alongside warden and keeps
    its own bans, with its own ban time, shown next to warden's first
    escalation step. Its filter counts more lines than `ssh-bruteforce`, so
    the two ban lists overlap but differ.
  - other nftables tables with a chain on the input or prerouting hook, by
    name (`inet vps_apps`), read with the nftables client already used for
    the probe (chains, not only tables). A drop in warden's table is final
    whichever chain runs first.
  - **Warn:** an sshd drop-in read before `10-warden.conf` sets a key that
    harden manages (`10-vps-apps.conf`: `PasswordAuthentication yes`), so
    `warden harden apply` skips that key. harden imports `internal/setup`,
    so setup can't import harden: the Include-order walk (`sshdOrder` in
    `internal/harden/harden.go`) moves to `internal/setup/sshd.go`, and
    harden calls it from there.
  - **Warn:** Docker is running (`systemctl is-active docker`), but a path in
    `warden.service`'s `InaccessiblePaths` that exists now is not masked in
    the daemon's `/proc/<MainPID>/mountinfo`: "restart warden". The check
    takes the paths from `systemctl show -p InaccessiblePaths warden` and
    names no Docker path itself, so `TestDaemonNeverReadsDocker` passes
    unchanged.
- No new config keys and no new installer settings. warden still installs
  in dry-run.

Failure modes: warden is not installed while the kit waits, so there is no
daemon to report on the wait. The signals are `warden-kit.timer` being
active and the kit log, which gets a line on each change: waiting, vps-apps
done, the 3-hour budget used, an `install.sh` failure, giving up. Add a
failure-modes.md row with those signals. The doctor lines above are new
Info and Warn results, not failure paths.

Tests:
- doctor unit tests with a fake `System`: a fail2ban jail; a
  `10-vps-apps.conf`; a chain list with and without a `vps_apps` input
  chain; `InaccessiblePaths` and mountinfo with and without the mask; and
  the not-root case.
- A shell test of the bootstrap's "done" check, with the status file, the
  timer state and the stamp read from paths a test can override:
  `installing`; `ready`; `failed:download` with the timer enabled (waits);
  `failed:docker` with the timer disabled (installs); `installing` with a
  stamp older than 3 hours (installs).
- The tail: the committed file matches the render; `dash -n` passes; the
  heredoc's end marker never appears in `warden-bootstrap.sh`; a setting
  rendered with `$(touch x)` in it stays text when the bootstrap runs, and
  one with `'` is refused.

Proof: the `kit` VM scenario with a stand-in for vps-apps.
- The stand-in recipe runs under `set -eu` and `umask 077`. It writes
  `/etc/vps-apps/env`, installs fail2ban, adds a `vps_apps` table and
  `10-vps-apps.conf`, enables a dummy `vps-apps-install.timer`, and sets
  the status to `installing`. Then it runs the tail, with a webhook URL and
  an API key in the settings.
- warden is not installed and `warden-kit.timer` is active. The bootstrap
  is 0700 and the needrestart file is there. `failed:download` with the
  timer enabled still doesn't install it.
- Setting the status to `ready` and disabling the timer installs and starts
  warden within two minutes. `warden.yaml` is in dry-run with the webhook
  notifier, and `warden.env` (0600) holds the URL and the key. The kit
  timer, units, needrestart file and `/usr/local/lib/warden-kit` are gone.
  `warden doctor`, run as root, names fail2ban, `vps_apps` and the drop-in.
- On another fresh VM, writing `failed:download` and disabling the timer in
  one command, with no gap, still installs warden within two minutes.
- On another fresh VM, the stand-in recipe with an unreachable warden
  mirror still exits 0, and the kit log names the failed download.
- The existing `recipe` and `cloudinit` scenarios, with no
  `/etc/vps-apps/env`, install at once as today.

Files: `deploy/rarecloud/warden-bootstrap.sh`,
`deploy/rarecloud/warden-vpsapps-tail.sh` (generated),
`scripts/render-vpsapps-tail.sh`, `Makefile`, `.goreleaser.yaml`,
`cmd/warden/release_facts_test.go`, `deploy/systemd/warden.service` (the
`After=` line), `internal/setup/doctor.go`, `internal/setup/sshd.go` and
`internal/harden/harden.go` (the moved Include walk) (+ `_linux.go` for nft
and mountinfo), `deploy/vm/guest-kit.sh`, CLAUDE.md (generated files),
docs/install.md (first-boot section), docs/rarecloud-pilot.md,
docs/failure-modes.md, CHANGELOG.md.

Needs: nothing in warden. RareCloud's endpoint appends the tail; RareCloud
agreed on 2026-11-29 (see [Open questions](#open-questions)). Gates: none. Merges after #301 (both
touch the install path), and before Q14 and H2 (`internal/setup/doctor.go`).

## How warden gets into a vps-apps order

Three shapes, in this order. The first needs no change in vps-apps.

1. **Recipe tail (Z1, v0.6).** RareCloud appends warden's tail to the
   recipe it renders. vps-apps is untouched, and warden waits for it from
   outside. The cost is that RareCloud owns the append, and the wait is a
   poll of vps-apps' status file and timer.
2. **A `--with warden` add-on upstream (the end state).** vps-apps would
   own an opt-in warden step on any app: a `WITH` key in the recipe's env
   parser, a step that installs a warden `.deb` pinned by sha256, and
   warden in `rc status`. There is no wait to poll, and warden shows up in
   `rc` and the motd. Each warden release then needs a pin-bump PR in
   vps-apps. vps-apps has no add-on mechanism today
   (`install.sh:163-210`), so this is upstream's call. It is raised in
   [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12) (opened 2026-11-29, as RareCloud agreed), with the
   tail as the working example. A smaller ask in the same issue: a
   `/etc/vps-apps/post-finish.d` hook, run from the bootstrap's `finish()`
   (`recipe/recipe.sh.tmpl:96`). `finish` runs on `ready` and on a final
   failure (`finish_failed`, `:116-120`), which suits warden: it installs in
   both cases. The tail would drop a script there that runs
   `systemctl start --no-block warden-kit.service`, and the timer stays as
   the backstop.
3. **`--app warden` as its own app (later, Z7).** A server whose one app
   is the customer's warden console: the hub's fleet view on the server's
   name, taking pushes from the customer's other warden hosts, with its own
   daemon guarding the console host. It installs a pinned host binary, as
   vps-apps' `ghrunner` app installs actions/runner natively, checked by
  sha256 (`apps/ghrunner/app.sh:21-27`), rather than as a container. It is a console, not
   protection for other apps: vps-apps runs one app per server, so each
   workload server still needs Z1. It is a premium tier with no value until
   a customer runs several warden hosts. Z7 is free and not scheduled; it
   comes after Q6 (#266) and a hub unix listener.

Whichever shape installs it, warden is the same: the normal `install.sh`,
dry-run, rules in monitor, the analyst idle.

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

Proof: in Z2's own PR, recorded `journalctl -o json` entries for
`CONTAINER_NAME=vps-apps-proxy-caddy-1` (Caddy's bare `log` format, with the
`_COMM=dockerd` and `_UID=0` that dockerd's entries carry) run through the
rendered config. `warden replay` can't do this, because it replaces the
sources: the test points the rendered journald source's `journalctl:` at a
stub that prints the entries, as `TestContainers` does. `warden init` on the
fixture tree lists the
service with its reason; the entries become `http.req` events with real IPv4
client addresses; an entry from the Docker gateway address is counted as
`proxied_src` and never reaches policy; a "Suppressed N messages" entry
raises `warden_journald_suppressed_total`. Z4 later runs the same checks on
real vps-apps.

Files: `catalogue/services.yaml`, `catalogue/profiles.go`,
`internal/setup/{services,detect,render}.go`, `modules/parser/json`,
`modules/source/journald`, docs/failure-modes.md, docs/install.md,
CHANGELOG.md.

Needs: H1, H2, Z1. Gates: none.

## Z3: upstream Caddy access log (vps-apps repo, v0.7)

Issue #304.

vps-apps gets an access log for its own use, and warden can read it.

- First an issue in vps-apps that proposes the change and asks about
  retention and privacy: [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12), opened 2026-11-29. The log holds visitor addresses, and journald has
  no 10 MB × 3 cap. Then one PR, in their style (`feat(proxy): …`, bats,
  `check-caddyfile.sh`, the PR template).
- The `caddy` service in `base/proxy/compose.yml` gets
  `logging: driver: journald`.
- Each app's `compose.expose.yml` gets a self-contained `caddy.log` label
  that gives a bare `log`: 11 files at `bfaf6d8`. Grafana's two containers
  share one site, merged from their labels, so its label goes on one of
  them only. No snippet `import`: on an old server
  moved to new code the labels are new but the Caddyfile is old, and an
  import would break it. caddy-docker-proxy turns a label with an empty
  value into a directive with no arguments (its README), so `caddy.log: ""`
  gives a bare `log`.
- `rc update` gains a step that refreshes the stored proxy compose file. It
  only re-pins images today (`bin/rc.d/update.sh:34-47`), and
  `base/60-proxy.sh` writes the file once at install. Then servers ordered
  before the change get it.
- Once any site has `log`, Caddy skips sites without one. Customer
  containers on `--app docker` need the label too; the README and the
  Docker landing page (`apps/docker/www/index.html`) show it.
  Keep the global `log_credentials` option off: by default Caddy's access
  log redacts the Cookie, Set-Cookie, Authorization and Proxy-Authorization
  headers, and that option turns the redaction off.

Failure modes: none in warden (Z2 owns them).

Tests: theirs: proxy.bats lines for the label and the logging stanza,
`check-caddyfile.sh`, and an `rc update` test.

Proof: their CI passes, and on Z4's VM `journalctl CONTAINER_NAME=vps-apps-proxy-caddy-1`
shows JSON lines with logger `http.log.access`.

Files: vps-apps `base/proxy/compose.yml`, `apps/*/compose.expose.yml`,
`bin/rc.d/update.sh`, `tests/`. In warden, only the issue that tracks it.

Needs: [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12) answered. Gates: the maintainer accepts the
change.

## Z4: vps-apps lab scenario (v0.7)

Issue #305.

`make vm-lab-vpsapps` runs vps-apps at a pinned commit next to warden on
ubuntu-24.04.

- The lab VM is behind NAT and gets no ACME certificate, and
  `app_ready_check` curls HTTPS without `-k`. Use Caddy `tls internal` or
  pebble in the lab, never on a real order. The DNS wait takes 300 s.
- Apps: `docker` and `wordpress`.
- The lab lowers only Docker's journald budget, with a `docker.service`
  drop-in that sets `LogRateLimitIntervalSec=` and `LogRateLimitBurst=`, so
  the flood is sure to cause suppression while sshd and warden keep the
  default.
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

- Rules in monitor for apps whose failed login has its own HTTP response
  that Caddy logs: Forgejo, n8n and Grafana, from method, path and status.
  WordPress is Q7's.
- Nextcloud answers `POST /login` with a redirect on success and on failure
  alike, so its rule needs the `Location` response header (a redirect back
  to the login page), which Caddy logs in `resp_headers`, or Nextcloud's
  own log. The phase picks one after checking the pinned image.
- Uptime Kuma logs in over its socket.io connection, so Caddy sees one
  long request, not each attempt. It is left out unless its own log shows
  failed logins.
- Each rule names the response it matches, checked against the app's pinned
  image.
- Fixtures per rule. They go into `rules/http.yaml`, or into a pack if
  there are many.

Failure modes: none new.

Tests: `warden rules test --fixtures`, `warden rules coverage`.

Proof: a replay of recorded login failures for each covered app raises
signals in monitor, and a replay of successful logins raises none.

Files: `rules/http.yaml` or `packs/`, `testdata/`, docs/rules.md,
CHANGELOG.md.

Needs: Z2, Q7. Gates: each app's failed-login response checked on its
pinned image; for Nextcloud, the choice between the `Location` header and
its own log.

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
  v0.6. dnf 4 and yum already wait for their lock with no timeout; dnf 5
  (Fedora 41+) never waits and has no option for it, so only the retry
  helps there.
- **docs: vps-apps in the pilot runbook.** In this PR: install over SSH
  after `ready`, keep fail2ban on, seed never-touch with the ranges plus
  your own session, and restart warden if Docker was installed after it.
- **D11 (#173)** adds vps-apps hosts. It keeps the Cloud VM and Debian
  hosts it already lists. It is SSH only, so it doesn't wait for Z2–Z6.
  In dry-run, compare warden's "would block" addresses with fail2ban's bans,
  address by address. The numbers match but the two count different lines,
  so the lists overlap without being equal; explain the differences. Before
  SSH enforce, run `warden doctor` while the customer is logged in from
  their usual address. If it warns that the address is not in never-touch,
  add it to `policy.never_touch` and run
  `systemctl reload warden warden-enforcer`. vps-apps keeps password login
  on, so a customer who mistypes is a likely ban.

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

- **Upstream add-on step now.** vps-apps would own an opt-in warden step
  (`--with warden`). It gives the best end state, one order with warden
  visible in `rc`. It lost for v0.6 because the upstream change is large:
  the strict env parser, `render-recipe`, the install flags and the tests,
  in a repo with no outside contributions yet, and a pin bump in vps-apps
  for every warden release. It is now stage 2 of
  [How warden gets into a vps-apps order](#how-warden-gets-into-a-vps-apps-order),
  proposed upstream once the tail has run in the pilot.
- **Packaged units and a deferred init (Z1 as first written).** The
  bootstrap would install the package at once with `WARDEN_DEFER_INIT=1`,
  so postinstall wrote no config and started nothing. Packaged
  `warden-vpsapps.{path,service,timer}` units would then run init and start
  warden once vps-apps was done. It was replaced on 2026-11-29 by the
  recipe tail. The tail adds no installer setting, no postinstall branch
  and no new files to the five install lists. Its one timer replaces a
  path unit that could miss a status written milliseconds before the timer
  was disabled, plus the backstop timer it needed. And warden's own apt run
  waits until vps-apps is done, so it never competes with vps-apps for the
  dpkg lock.
- **`--app warden` now.** A console server is the only shape that is
  literally a vps-apps app. It lost for now because it protects nothing
  but itself, and sells an empty view until customers have fleets. It is
  stage 3, Z7.
- **warden as a container in the vps-apps stack.** warden would ship as a
  compose service that `rc update` moves. It lost because it breaks ADR
  0002's split: the root enforcer and the log parser would share a
  container, and reading container logs would need the Docker socket. The
  v0.6 brief rules out a single root container with both processes, and
  giving the Docker socket to the daemon. It is also blocked on D3, which
  waits on #168.
- **Everything in v0.6.** The same phases as this plan, with Z2–Z4 pulled
  into v0.6. It lost because Z2 needs H1 and H2, which are wave 2 and 3 of the
  v0.6 milestone. Z3 depends on a maintainer outside our control. D11
  doesn't need any of it.

## Order and milestones

| Phase | Issue | What | Size | Needs | Milestone |
|---|---|---|---|---|---|
| fix: dpkg lock | #301 | installer waits for the dpkg lock | S | — | v0.6, wave 2 |
| **Z1** | #302 | recipe tail installs warden after vps-apps; doctor names fail2ban, `vps_apps`, the drop-in, the Docker mask | M | — | v0.6, wave 2 |
| **Z2** | #303 | container services in the catalogue, `proxied_src`, journald drops | M | H1, H2, Z1 | v0.7 |
| **Z3** | #304 | upstream Caddy access log (issue, then PR) | M (their repo) | [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12) answered | v0.7 |
| **Z4** | #305 | `make vm-lab-vpsapps` | M-L | Z1, Z2, Z3 | v0.7 |
| **Z5** | #306 | login rules in monitor (Forgejo, n8n, Grafana; Nextcloud by header or log) | M | Z2, Q7 | v0.7 |
| **Z6** | #307 | upgrade runbook, `warden services` suggests missing sources | S | Z2, H2 | v0.7 |
| D11 | #173 | add vps-apps hosts | — | RareCloud access (agreed 2026-11-29) | not scheduled |
| Z7 | — | `--app warden` console server | L (both repos) | Q6, hub unix listener, upstream app accepted | not scheduled |

## Open questions

- Is warden on every vps-apps product, or a product variant the customer
  picks? The create-VPS API takes one recipe ID, so an opt-in needs a second
  recipe per app, with and without the tail. This plan assumes warden on
  every product. Ask RareCloud during D11.
- Does Virtualizor limit a recipe's size or format? The tail adds the
  bootstrap, about 4 KB, to a recipe of 326 lines. RareCloud doesn't know
  (2026-11-29). The first pilot order through the tail shows it.
- Would vps-apps take a `/etc/vps-apps/post-finish.d` hook, or rather own a
  `--with warden` step? [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12) asks. Z1 works without
  either.
- Which management, monitoring and support ranges must warden never ban?
  Ask RareCloud privately for D11, not in a public issue.
- Do IPv4 clients keep their source address through Docker's DNAT with
  `firewall-backend: iptables`? Docker's docs don't say. Z4 tests it.
- Will vps-apps accept access logs on customer servers, and with what
  retention? [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12) asks.

Answered on 2026-11-29:

- RareCloud's release endpoint will append the tail to the recipes it
  renders. Z1 depends on this.
- An earlier question, whether Virtualizor runs a plan-level and an
  order-level recipe on one server, no longer matters: with the tail, each
  server gets one combined recipe.
- RareCloud agrees to the first vps-apps issue, and gives access for the
  D11 pilot.
- caddy-docker-proxy turns an empty `caddy.log` label into a bare `log`,
  which logs as `http.log.access`. Its README says a label with an empty
  value gives a directive with no arguments. Z3's proof confirms it.
