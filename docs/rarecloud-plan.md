# Plan: RareCloud vps-apps servers (warden on any app, SSH first, web next)

Status: Z1 (#302) and the dpkg-lock fix (#301) are built in v0.6, wave 2
([brief](milestones/v0.6-coverage.md)), and shipped early in v0.5.1, a point
release for RareCloud. Z8 (#327) and Z9 (#328) are in v0.6, wave 2,
added on 2026-12-04. Z2–Z6 (#303–#307) are in v0.7. The operator
placed Z1–Z6 on 2026-11-28; see [Order and milestones](#order-and-milestones). Z1 was amended on
2026-11-29 to the recipe tail (see [Z1](#z1-vps-apps-hosts-ssh-side) and
[How warden gets into a vps-apps order](#how-warden-gets-into-a-vps-apps-order)). Z1, Z2 and Z3 were
amended again on 2026-11-29 after the first reply on
[vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12): the kit
also wakes on a `.path` unit, and Caddy writes its access log to a file
rather than to the journal. On 2026-12-04 a vps-apps maintainer said on
vps-apps#12 that no endpoint appends Z1's tail to vps-apps recipes and none
will be built. The operator then chose an opt-in `--with warden` step in
vps-apps for those orders ([Z8](#z8-opt-in---with-warden-in-vps-apps-their-repo-v06),
[Z9](#z9-wardens-side-of---with-warden-v06)). The tail stays for recipes
you control. Phases are marked Z1…Z9.
They build on the RareCloud kit (D5, #172), R6 setup discovery, and in
v0.7 on H2 (#149), perhaps H1 (#148).
Background and the business side are in
[rarecloud-integration.md](rarecloud-integration.md).

## Question

How does warden get onto [RareCloudio/vps-apps](https://github.com/RareCloudio/vps-apps)
servers, see the app each one runs, and protect it, starting in v0.6? And
how does the D11 pilot (#173) run on those servers?

## Short answer

Pilot first, integrate after. warden reads SSH on a vps-apps server with no
change to vps-apps' logs, so SSH comes first. The customer picks warden
per order with a checkbox. vps-apps' installer then runs one more step,
`--with warden`, which installs a pinned warden `.deb` in dry-run before
the app is reported ready (Z8, one PR in vps-apps). On our side Z9 prints
the pin for each release and documents the result. No endpoint appends
Z1's recipe tail to vps-apps orders. The tail still works on recipes you
control: a plain Virtualizor or cloud-init recipe, or a recipe you append
it to by hand. `warden doctor` names what vps-apps sets up
next to warden: fail2ban, the `vps_apps` nftables table, and an sshd
drop-in that sorts before warden's. A `fix:` makes the installer wait for
the dpkg lock. The D11 pilot adds vps-apps hosts and runs on that. Web
coverage comes in v0.7. vps-apps has no Caddy access log today, so we
opened an issue upstream first, then send one logging PR (Z3). Caddy
writes the access log to a rolled file that the `adm` group can read, so
journald's rate limit can't drop it in a flood. warden's side is a Caddy
entry in the catalogue for that file, with the false-source and journald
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
  Corrected on 2026-12-04: there is no such endpoint. Since vps-apps #19
  each app has one fixed recipe in the panel with `VERSION=stable`
  (danigeamanu on [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12)).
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
  `docker.service`, so a flood drops the proxy's lines, and every other
  container's, just when warden needs them (raised in
  [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12)).
  Nothing in warden counts the "Suppressed N messages" entries.
- The base Caddyfile (`base/proxy/Caddyfile.tmpl`, rendered by
  `set_site_mode` in `base/60-proxy.sh`) already has a global options
  block, and caddy-docker-proxy merges the labels into it. `rc update`
  re-renders neither it nor the proxy compose file
  (`bin/rc.d/update.sh:40-56` at `d9e62e7`). caddy-docker-proxy 2.13.1
  builds on Caddy 2.11.4 (its `go.mod`).

## Z1: vps-apps hosts, SSH side

Issue #302. Amended on 2026-11-29: the kit now waits from a tail on the
vps-apps recipe, instead of packaged units and a deferred init. The old
shape is under [Alternatives considered](#alternatives-considered).

Corrected on 2026-12-04: the premise of "The tail" below was wrong. No
RareCloud endpoint renders vps-apps recipes or appends the tail, and none
will be built. Since vps-apps #19 each app has one fixed recipe in the
panel with `VERSION=stable` (danigeamanu, a vps-apps maintainer, on
[vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12),
2026-12-04). The tail is also 13,041 bytes, not about 4 KB. Z1 shipped in
v0.5.1 and stays valid for plain Virtualizor and cloud-init recipes, and
for a vps-apps recipe you append it to by hand. vps-apps orders get warden
from [Z8](#z8-opt-in---with-warden-in-vps-apps-their-repo-v06) instead.
The text below is kept as built. Removing the kit's vps-apps mode is a
later follow-up, not part of Z8 or Z9.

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
    each value and rejects one holding `'`, a newline, `{{` or `}}`
    (Virtualizor fills `{{...}}` anywhere in a recipe). The render script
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
    for `/etc/vps-apps/env`. The wait applies only when it runs from
    `/usr/local/lib/warden-kit/bootstrap.sh`, where the tail puts it. The
    plain bootstrap as a recipe or user-data, any other host, or a run
    after vps-apps is done installs as today.
  - When vps-apps is not done, the bootstrap writes `warden-kit.service`
    (oneshot, runs `/usr/local/lib/warden-kit/bootstrap.sh`) and
    `warden-kit.timer` (`OnBootSec=1min`, `OnUnitInactiveSec=1min`,
    `AccuracySec=1s`, as vps-apps' own timer sets) to
    `/etc/systemd/system`. It runs `systemctl daemon-reload` and
    `systemctl enable --now warden-kit.timer warden-kit.path`, logs one line to
    `/var/log/warden-install.log`, and exits 0. From the tail this needs no
    network.
  - It also writes `warden-kit.path`, enabled with the timer, so the kit
    starts as soon as vps-apps reports instead of up to a minute later
    (suggested in [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12)).
    `PathChanged=` on the status file catches `ready` and the bootstrap's
    own final `failed:*`; vps-apps writes the file by atomic rename. A
    final failure that install.sh reported earlier never rewrites the
    file: `finish` only disables vps-apps' timer (`mark_failed` returns
    early, `recipe/recipe.sh.tmpl:86-93`). The timer covers that case. If
    vps-apps adds the finish marker the issue proposes (one file written
    last in `finish`), the path unit gains `PathExists=` on it, and the
    done check accepts it. Each trigger runs the same bootstrap and the
    same done check; a run that finds vps-apps not done exits 0.
  - It also writes `/etc/needrestart/conf.d/warden-kit.conf`, which tells
    needrestart never to restart `warden-kit.service`. The install runs apt
    from inside that oneshot, and a restart would wait on the dpkg lock its
    own apt run holds, the case vps-apps guards against for its installer.
  - Each timer run reruns the bootstrap. When vps-apps is done, it waits for
    DNS, downloads and checks `install.sh`, and runs it, as today. The
    install writes the config with `warden init --write` and starts warden,
    in dry-run. A failed app still needs SSH watched, so a final `failed:*`
    installs warden too.
  - After `install.sh` exits 0, the bootstrap disables the timer and the
    path unit, then
    removes the kit units, the needrestart file and
    `/usr/local/lib/warden-kit`, which holds the settings. The "already
    installed" check does the same cleanup, in case a run stopped halfway.
  - Two budgets end the wait. If vps-apps is still not done 3 hours after
    the first run (a stamp in `/var/lib/warden-kit/`), the bootstrap logs it
    and installs anyway, so SSH is watched. vps-apps' own budget is 45
    minutes, so this is only for a host where its timer was stopped by hand.
    After 30 failed runs once vps-apps is done (DNS, download, checksum or
    `install.sh`, counted in `/var/lib/warden-kit/failures`), the bootstrap
    logs "giving up" and disables the timer and the path unit. It keeps
    `/usr/local/lib/warden-kit` (root, 0700, holding the settings), so an operator can fix the cause and run it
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
    so setup can't import harden: the Include-order walk is shared as
    `setup.SSHDOrder` in `internal/setup/sshd.go`, which takes read and
    glob callbacks. harden's `sshdOrder` passes its own read, so the plan
    still records every file it read.
  - **Warn:** Docker is running (`systemctl is-active docker`), but a path in
    `warden.service`'s `InaccessiblePaths` that exists now is not masked in
    the daemon's `/proc/<MainPID>/mountinfo`: "restart warden". The check
    takes the paths from `systemctl show -p InaccessiblePaths warden` and
    names no Docker path itself, so `TestDaemonNeverReadsDocker` passes
    unchanged.
- No new config keys and no new installer settings. warden still installs
  in dry-run.

Failure modes: warden is not installed while the kit waits, so there is no
daemon to report on the wait. The signals are `warden-kit.timer` and
`warden-kit.path` being active and the kit log, which gets a line on each
change: waiting, vps-apps done, the 3-hour budget used, a failed run,
giving up. Add a failure-modes.md row with those signals. The doctor lines
above are new Info and Warn results, not failure paths.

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

Proof: `scripts/vm-lab.sh vpsapps` (also run at the end of `kit`), each
case on a fresh clone of one Ubuntu 24.04 VM, with a stand-in for vps-apps.
- The stand-in recipe runs under `set -eu` and `umask 077`. It writes
  `/etc/vps-apps/env`, installs fail2ban, adds a `vps_apps` table and
  `10-vps-apps.conf`, and enables a dummy `vps-apps-install.timer`. Then it
  runs the tail, with a webhook URL and an API key in the settings, before
  any status file exists: vps-apps writes it only from its first timer run.
- `vpsapps-wait`: warden is not installed and `warden-kit.timer` and
  `warden-kit.path` are active. The bootstrap is 0700 and the needrestart
  file is there. `installing`, then `failed:download` with the timer
  enabled, still don't install it. With `warden-kit.timer` stopped,
  writing `ready` by atomic rename, as vps-apps' `write_status` does,
  starts `warden-kit.service` within 10 seconds through the path unit.
  warden installs and starts within two minutes. `warden.yaml` is in
  dry-run with the webhook notifier, and `warden.env` (0600) holds the URL
  and the key. The kit timer, units, needrestart file and
  `/usr/local/lib/warden-kit` are gone. `warden doctor`, run as root, names
  fail2ban, `vps_apps` and the drop-in.
- `vpsapps-nogap`: writing `failed:download` and disabling the timer in
  one command, with no gap, still installs warden within two minutes.
- `vpsapps-offline`: with an unreachable warden mirror the stand-in recipe
  still exits 0, and the kit log names the failed download and counts a
  failed run.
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
agreed on 2026-11-29 (see [Open questions](#open-questions)). Corrected on
2026-12-04: no endpoint exists to append it (see the note at the top of
this section). Gates: none. Merges after #301 (both
touch the install path), and before Q14 and H2 (`internal/setup/doctor.go`).

## How warden gets into a vps-apps order

Three shapes. Shape 2 is the one for vps-apps orders, answered on
2026-12-04.

1. **Recipe tail (Z1, shipped in v0.5.1): for recipes you control.** The
   tail goes after the last line of a recipe, and warden waits for
   vps-apps from outside: a `.path` unit on the status file, with a timer
   as the backstop. It was planned on the premise that RareCloud's release
   endpoint would append it to every vps-apps recipe. On 2026-12-04 a
   vps-apps maintainer said no such endpoint exists or will be built, so
   the tail is never appended to vps-apps orders. It stays for plain
   Virtualizor and cloud-init recipes, and for a vps-apps test recipe you
   append it to by hand.
2. **`--with warden` in vps-apps (chosen, Z8).** vps-apps owns an opt-in
   warden step on any app. The customer ticks a box under the app choice.
   The recipe carries it as an optional `WITH` key, the bootstrap passes
   `--with warden` to install.sh, and a fatal, retried step installs a
   warden `.deb` pinned by sha256. `rc status` can show a warden line. There
   is no wait to poll. Each pin bump is a 3-line PR in vps-apps, opened on
   request, not on every release (Z9). The issue
   [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12)
   (opened 2026-11-29, as RareCloud agreed) raised it with the tail as the
   working example. On 2026-12-04 danigeamanu, a member of the
   RareCloudio org, answered: the flag "looks like the better path, not a
   later one", passed to the installer, with the pinned version riding
   vps-apps' `stable` channel, and "please send a PR and we'll review it".
   The issue also asked for a `/etc/vps-apps/post-finish.d` hook; it was
   dropped for a finish marker, which is in vps-apps' main since #19:
   `/var/lib/vps-apps/finished`, one line, `ready` or `failed:<reason>`.
   It is not written when the bootstrap gives up before it has code
   (`failed:download`, `failed:args`).
3. **`--app warden` as its own app (later, Z7).** A server whose one app
   is the customer's warden console: the hub's fleet view on the server's
   name, taking pushes from the customer's other warden hosts, with its own
   daemon guarding the console host. It installs a pinned host binary, as
   vps-apps' `ghrunner` app installs actions/runner natively, checked by
  sha256 (`apps/ghrunner/app.sh:21-27`), rather than as a container. It is a console, not
   protection for other apps: vps-apps runs one app per server, so each
   workload server still needs Z8. It is a premium tier with no value until
   a customer runs several warden hosts. Z7 is free and not scheduled; it
   comes after Q6 (#266) and a hub unix listener.

Whichever shape installs it, warden is the same: dry-run, rules in
monitor, the analyst idle. Shape 1 runs warden's `install.sh`. Shape 2
installs the pinned `.deb` itself, and the package's postinstall writes
the same dry-run config.

## Z2: the Caddy access log in the catalogue (v0.7)

Issue #303. Amended on 2026-11-29: Caddy writes its access log to a file
(Z3), so Z2 reads that file and no longer finds containers in the journal.

An operator on a vps-apps server gets the proxy's access log read without
naming it by hand, with gateway addresses and journald drops counted.

- **Entry:** `caddy-docker-proxy` in `catalogue/services.yaml`, a normal
  `logs:` entry for `/var/log/vps-apps/caddy/access.log`, profile `caddy`.
  The file is `root:adm` 0640 in a setgid directory (Z3), and
  `warden.service` already runs with `SupplementaryGroups=adm`. Under Z1,
  init runs after `ready`, and vps-apps' ready check has made a request by
  then, so the file exists. The rolled files sit next to it, gzipped, and
  the file source already follows rename rotation. Added on 2026-12-04:
  under Z8, warden installs after `app_expose` and before the ready check,
  so init may run before the first request. At phase start, check whether
  Caddy creates the file when it loads the logger; if not, init needs
  another sign that the service is there (the directory or the proxy
  compose file).
- **Proxied source.** init lists the host's addresses on Docker bridges. The
  rendered parser drops an `http.req` whose `src_ip` is one of them and
  counts it as `warden_parser_dropped_total{reason="proxied_src"}`. A
  health item says IPv6 visitors are seen as the gateway, and how to give
  the network IPv6.
- **journald drops.** The `journal-faults` source matches journald's
  "Suppressed N messages from <unit>" entries and adds them to
  `warden_journald_suppressed_total{unit}`. Sources turn `warn`. The access
  log no longer goes through the journal, but sshd's lines do.
- **Coverage.** H2's report shows "Caddy in Docker, no access log" when the
  vps-apps proxy compose file (`/opt/vps-apps-data/proxy/compose.yml`)
  exists but the access log doesn't: every server until Z3 lands and
  `rc update` runs. This is a lasting health item, not only a doctor line.
- Fix the catalogue's Caddy hint to the bare `log` form, or match the logger
  by prefix. The second is a parser.json change and goes in its own `fix:`.
- Dropped on 2026-11-29: `containers:` entries (an exact container name
  read from dockerd's journal entries). vps-apps no longer needs them.
  Reopen them for a Docker host whose proxy logs only through journald.

Failure modes: proxied source (metric above, health item); journald
suppression (metric above, `sources: warn`); the vps-apps proxy with no
access log (H2's blind status). Three failure-modes.md rows. At phase
start, check that an access log warden can't read (a server where the
directory isn't `adm`) already has a metric and a health item in the file
source; add them if not.

Tests: render tests for the entry; a parser test for `proxied_src`; a
journald test with a "Suppressed" entry; a fixture tree for Ubuntu 24.04
with vps-apps (H1's trees are Debian only).

Proof: in Z2's own PR, recorded lines from Caddy 2.11's bare `log`, with
Z3's query filter, replayed through the rendered config. `warden init` on
the fixture tree lists the service with its reason; the lines become
`http.req` events with real IPv4 client addresses; a line from the Docker
gateway address is counted as `proxied_src` and never reaches policy; a
"Suppressed N messages" entry raises `warden_journald_suppressed_total`.
Z4 later runs the same checks on real vps-apps.

Files: `catalogue/services.yaml`, `internal/setup/{services,detect,render}.go`,
`modules/parser/json`, docs/failure-modes.md, docs/install.md, CHANGELOG.md.

Needs: H2, Z1, and the log path agreed in
[vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12). H1 was
needed for `containers:`; at phase start, check whether anything else in
Z2 still needs it. Gates: none.

## Z3: upstream Caddy access log (vps-apps repo, v0.7)

Issue #304. Amended on 2026-11-29 after the first reply on
[vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12): a file,
not the journal, and named query keys removed.

vps-apps gets an access log for its own use, and warden can read it.

- First an issue in vps-apps that proposes the change and asks about
  retention and privacy: [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12),
  opened 2026-11-29. Then one PR, in their style (`feat(proxy): …`, bats,
  `check-caddyfile.sh`, the PR template).
- **A file, not the journal.** With the journald driver, a flood would push
  the proxy past `docker.service`'s rate limit and its lines would be
  dropped. So the `caddy` service in `base/proxy/compose.yml` mounts
  `/var/log/vps-apps/caddy` (`root:adm`, mode 2750, so new and rolled
  files get group `adm`) at `/var/log/caddy`, and keeps its json-file
  driver for everything else.
- **One logger in the base Caddyfile.** The global options block in
  `base/proxy/Caddyfile.tmpl` gets `log access`: `output file
  /var/log/caddy/access.log` with `mode 0640`, `roll_size 50MiB`,
  `roll_keep 5`, `roll_keep_for 336h`, the query filter below, and
  `include http.log.access`. `log default` gets `exclude http.log.access`.
  Retention is then Caddy's: at most 5 × 50 MiB, gzipped, 14 days, in line
  with the 15 days Loki keeps in the Grafana app.
- **A bare `log` on each site.** Each app's `compose.expose.yml` gets
  `caddy.log: ""`: 11 files at `bfaf6d8`. caddy-docker-proxy turns a label
  with an empty value into a directive with no arguments (its README).
  Grafana's two containers share one site, merged from their labels, so
  its label goes on one of them only. No snippet `import`: on an old server
  moved to new code the labels are new but the Caddyfile is old, and an
  import would break it. With an old base Caddyfile, a bare `log` writes to
  the default logger, where Caddy's output goes today, so nothing breaks.
- **`rc update` refreshes both files.** It re-renders the base Caddyfile
  with the current site mode and refreshes the stored proxy compose file.
  It does neither today (`bin/rc.d/update.sh:40-56` at `d9e62e7`), and
  `base/60-proxy.sh` writes them at install. Then servers ordered before
  the change get it.
- **Query keys, not the whole query.** The reply suggested dropping the
  query string, since some apps carry secrets there (WordPress reset links
  put `key` in it). warden's path-probe detector scores the whole URI, query
  included (`modules/detector/pathprobe/pathprobe.go:268-269`), so traversal
  and injection attempts in a query would go unseen. Caddy's `query` filter
  works key by key (`delete`, `replace`, `hash`), so the logger deletes
  named keys: `key`, and whatever others the maintainers name. Bearer
  paths (n8n's `/webhook/<id>`, Nextcloud's `/s/<token>`) stay in the log;
  the README says the log holds paths.
- Once any site has `log`, Caddy skips sites without one. Customer
  containers on `--app docker` need the label too; the README and the
  Docker landing page (`apps/docker/www/index.html`) show it.
  Keep the global `log_credentials` option off: by default Caddy's access
  log redacts the Cookie, Set-Cookie, Authorization and Proxy-Authorization
  headers, and that option turns the redaction off.
- **Not ours:** a journald drop-in (`SystemMaxUse=`, `MaxRetentionSec=`)
  for the rest of the journal. The reply offered to send it; warden reads
  from a cursor, so 500M and 14 days are fine for it.

Failure modes: none in warden (Z2 owns them).

Tests: theirs: proxy.bats lines for the mount, the label and the logger;
`check-caddyfile.sh` over the rendered base Caddyfile; an `rc update` test
in rc.bats.

Proof: their CI passes, and on Z4's VM
`/var/log/vps-apps/caddy/access.log` is `root:adm` 0640 and holds JSON
lines with logger `http.log.access`. A request with `?key=x` shows no `key`.
`journalctl CONTAINER_NAME=vps-apps-proxy-caddy-1` shows no access lines.

Files: vps-apps `base/proxy/compose.yml`, `base/proxy/Caddyfile.tmpl`,
`apps/*/compose.expose.yml`, `bin/rc.d/update.sh`, README.md,
`apps/docker/www/index.html`, `tests/`. In warden, only the issue that
tracks it.

Needs: [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12)
answered by a maintainer. Gates: the maintainer accepts the change.

## Z4: vps-apps lab scenario (v0.7)

Issue #305.

`make vm-lab-vpsapps` runs vps-apps at a pinned commit next to warden on
ubuntu-24.04.

Changed on 2026-12-04: the scenario runs vps-apps' real code, at a pinned
commit that has Z8, with `WITH=warden` in `/etc/vps-apps/env`. warden comes
from vps-apps' own step, not from Z1's stand-in recipe and tail.

- The lab VM is behind NAT and gets no ACME certificate, and
  `app_ready_check` curls HTTPS without `-k`. Use Caddy `tls internal` or
  pebble in the lab, never on a real order. The DNS wait takes 300 s.
- Apps: `docker` and `wordpress`.
- Assertions: `vps_apps` and `warden` tables are both loaded. An attacker
  in a network namespace on an RFC 5737 address is banned and can't reach
  443. Caddy lines arrive with real IPv4 addresses. An IPv6 client is
  counted as `proxied_src`. An HTTP flood loses no access lines: the file
holds one line per request sent. SSH
  brute force opens an incident with fail2ban present (check the log lines,
  not which tool bans first). No ban lands inside never-touch. Moving the
  server from an older vps-apps commit with `rc update` keeps all of this.

Failure modes: none new.

Tests: the scenario is the test.

Proof: `make vm-lab-vpsapps` exits 0 on a fresh VM.

Files: `scripts/vm-lab.sh`, `deploy/vm/guest-vpsapps.sh`,
`deploy/vm/warden-lab.yaml` (or a second template), Makefile, docs/vm-lab.md.

Needs: Z8 (was Z1's stand-in until 2026-12-04), Z2, Z3 (or its branch).
Gates: none.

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
  bootstrap never upgrades, and init doesn't run again. On a server from
  Z8, vps-apps' pin moves only new orders: vps-apps' install.sh doesn't run
  again on a ready server, and `rc update` doesn't touch warden. So the runbook
  covers those servers too.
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

## Z8: opt-in `--with warden` in vps-apps (their repo, v0.6)

Issue #327. Added on 2026-12-04, after danigeamanu, a vps-apps
maintainer, answered on
[vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12): no
endpoint appends Z1's tail, and the installer flag is "the better path,
not a later one". vps-apps facts are for `ab62c33` (`main` and `stable`),
checked 2026-12-04.

A customer who ticks warden when ordering any vps-apps app gets a server
whose app is ready and whose warden runs in dry-run, at a version pinned in
vps-apps' code. A server ordered without the box has no warden.

One PR in vps-apps, in their style: `feat(install): opt-in warden with
--with warden`, tests first, bats counts and the smoke result in the PR
text.

- **The recipe.** The bootstrap's env parser accepts an optional `WITH`
  key, once, as a plain name or a comma-separated list of plain names
  (`recipe/recipe.sh.tmpl:224-243`). The bootstrap adds `--with "$WITH"`
  to install.sh's arguments only when it is set, as it does for `--mode`
  (`recipe/recipe.sh.tmpl:357`). It checks only the form; install.sh holds
  the allowlist, as it does for apps. A list costs nothing now and saves a
  second panel re-render when a second add-on comes.
  - How the checkbox fills `WITH` is RareCloud's and the maintainers'
    choice: a panel token, or a second recipe per app rendered with
    `render-recipe --with warden`. See [Open questions](#open-questions).
  - Deploy order: the code that accepts `--with` reaches `stable` first.
    Only then are recipes rendered and loaded into the panel. Older code
    rejects an unknown argument with exit 2 (`install.sh:52-68`), which the
    bootstrap turns into a final `failed:args`.
  - Old recipes never write `WITH`, so the panel's current fixture
    (`tests/fixtures/recipe-stable-2026-12.sh`) still passes
    `recipe_contract.bats`. A new fixture follows once the new recipe is in
    the panel.
- **install.sh.** `parse_args` takes `--with`; only `warden` is allowed,
  and anything else exits 2. `record_install` writes `WITH=` to `app.env`;
  `read_app_env` ignores keys it doesn't know. After `parse_args`, `--with
  warden` appends `warden:base_warden` to `VA_STEPS`
  (`install.sh:205-210`). The step runs after `app_expose` and before
  `wait_until_ready` (`install.sh:273-277`), and `already_ready` checks the
  same list. Without the flag the list is unchanged.
- **The step, `base/85-warden.sh`.** `load_code` sources it with the other
  base steps (`install.sh:163-174`). Three constants at the top, in the
  style of ghrunner's `VA_GH_RUNNER_*`:
  ```
  VA_WARDEN_VERSION=0.5.1
  VA_WARDEN_SHA256_AMD64=5c4f580c9d5000a8d92374a2092e22983581a59e96e568037f0d1d69d33f1486
  VA_WARDEN_SHA256_ARM64=295afa332977c97d8c93d8d8094f8c9bbf2e9fc5a717f5ec7348794233818f65
  ```
  These are v0.5.1's `.deb` hashes from its `checksums.txt`. A pin bump is
  a 3-line diff. `base_warden`:
  - skips when `dpkg-query` shows warden fully installed
    (`install ok installed`) at the pinned version, so a half-configured
    package is installed again;
  - takes the architecture from `dpkg --print-architecture`: amd64 or
    arm64, anything else fails the step;
  - downloads
    `https://github.com/pax-k/warden/releases/download/v$V/warden_${V}_linux_$arch.deb`
    with `curl --retry` and `--max-time`;
  - checks its sha256 against the constant, and deletes the file on a
    mismatch;
  - installs it with `apt_safe install ./warden_….deb`, which waits for
    the dpkg lock, repairs an interrupted dpkg and suspends needrestart;
  - checks that `warden-enforcer` and `warden` are active.

  A header comment names the source (`pax-k/warden`) and its licence
  (Apache-2.0).
- **What the server gets.** The `.deb`'s postinstall runs `warden init
  --write` when there is no config. That gives dry-run, rules in monitor,
  never-touch seeded with the private ranges, the metadata address and the
  server's own addresses and gateways, and the analyst on but idle until a
  key is set (ADR 0011's named exception). The order carries only the
  flag. RareCloud's management ranges, a webhook and the Anthropic key are
  added over SSH afterwards. The ranges must not go into vps-apps' public
  repo.
- **Why the `.deb`'s hash, not warden's install.sh.** The maintainer wrote
  "installer hash". warden's install.sh checks the package against
  `checksums.txt` from the same release, and nothing pins that file
  ([install.sh:169-171](../scripts/install.sh)). It also refuses an
  unsigned release where cosign is installed
  ([install.sh:174-183](../scripts/install.sh)), and releases stay
  unsigned until #168 is fixed. vps-apps installs no cosign today, so that
  matters only if an image adds it. A sha256 per `.deb` pins the bytes that
  get installed. The cost is that vps-apps doesn't run warden's install.sh,
  so warden has two install paths. The PR says so, and the open question
  below confirms it with the maintainers.
- **Fatal, like every step.** On a failure `run_step` writes
  `failed:warden`, and the bootstrap's timer retries within its budget (45
  minutes or 30 attempts). A transient failure (GitHub, the dpkg lock)
  retries to `ready`. A persistent one ends `failed:warden`, with the app
  still serving: the step runs after `app_expose`, and `--site-failed`
  leaves a server in app mode alone (`install.sh:224-243`).
- **`rc status`.** One optional `warden:` line (active, dry-run, the
  version), shown only when `app.env` has `WITH=warden`. It can go in the
  same PR or the next.
- **README.** The options table, and a short warden section: dry-run, what
  it sends off the host, how to finish setup over SSH, and where warden's
  docs are.
- Not in Z8: upgrades on running servers (Z6), an `rc warden` command, and
  removing the kit's vps-apps mode.

Failure modes: all in vps-apps. A persistent download, checksum or apt
failure shows as `failed:warden` in the status file the panel reads and in
`/var/log/vps-apps-install.log`. warden isn't installed then, so it has no
metric or health item; Z9 adds the failure-modes.md row. A wrong pin fails
every order with the box ticked; vps-apps' smoke run before each `stable`
move catches it. If the budget runs out while dpkg runs, the package stays
half configured. A retry inside the budget repairs it (`apt_safe` runs
`dpkg --configure -a`); after the budget nothing does. warden's install.sh
doesn't run `dpkg --configure -a`, so the runbook's recovery runs it
before the SSH install.

Tests: theirs.
- A new bats file for the step: it requests exactly the pinned URL, for
  amd64 and for arm64 (the `dpkg` stub); a sha256 mismatch deletes the
  file, makes no `apt-get` call and fails the step; a stubbed download
  failure fails the step with no `apt-get` call; the pinned version
  already installed skips the download.
- `tests/stubs/curl` gets a branch that serves a fake `.deb` for the
  warden URL.
- args.bats: `--with warden` is accepted, `--with foo` exits 2.
- recipe.bats: renders with and without `WITH`; a repeated `WITH`, or one
  that is not a plain name, is `failed:args`.
- recipe_contract.bats passes unchanged, and the step count without
  `--with` stays the same.

Proof: vps-apps' real-server smoke (`tests/e2e/vps-smoke.sh`) on a fresh
Ubuntu 24.04 with `--with warden`: the app reaches `ready`, warden is
active at the pinned version, and `warden doctor` as root shows dry-run.
The same smoke without the flag leaves no warden. In bats, a stubbed
download failure fails the step and leaves no apt call. Not run: arm64 on
a real server; bats covers arm64 with the `dpkg` stub.

Files: vps-apps `recipe/recipe.sh.tmpl`, `bin/render-recipe` (if the
carrier is a second recipe), `install.sh`, `base/85-warden.sh`,
`bin/rc.d/status.sh` (optional), `tests/stubs/curl`, a new bats file,
`tests/args.bats`, `tests/recipe.bats`, `tests/e2e/vps-smoke.sh`,
`tests/e2e/README.md` (the run log), README.md, and a new fixture once the
new recipe is in the panel. In warden, only the issue that tracks it.

Needs: the maintainers agree the PR shape on
[vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12), and
RareCloud chooses how the checkbox reaches the recipe. Nothing in warden.
Gates: the maintainers agree the PR shape on vps-apps#12, and RareCloud
chooses how the checkbox reaches the recipe.

## Z9: warden's side of `--with warden` (v0.6)

Issue #328. Added on 2026-12-04 with Z8.

Whoever cuts a warden release can hand vps-apps a new pin with one
command. An operator with a vps-apps server finds in warden's docs what Z8
installed, and what to do before enforce.

- **`scripts/vpsapps-pin.sh VERSION`** prints the 3-line constant block
  (`VA_WARDEN_VERSION`, `VA_WARDEN_SHA256_AMD64`,
  `VA_WARDEN_SHA256_ARM64`) from that release's `checksums.txt`. It
  refuses a version with no published `.deb` for either arch, or whose
  `checksums.txt` lacks one. It reads `WARDEN_REPO` and `WARDEN_ARCHES`
  from release-facts.env, as scripts/release.sh does, so it repeats no
  release fact. Once releases are signed
  again (#168), it verifies `checksums.txt` with cosign before printing.
- **A release step.** docs/milestone-blueprint.md Step 5 and its "A point
  release between milestones" subsection get one step: when RareCloud or
  the operator asks, open the 3-line bump PR in vps-apps with the script's
  output, after the release's own checks pass. Not on every release: each
  bump costs vps-apps a review, a real-server smoke and a `stable` move.
- **Docs.** docs/install.md and docs/rarecloud-pilot.md get vps-apps
  sections for orders with the box ticked: what is installed, how to see
  it (`rc status`, `warden doctor`), how to finish setup over SSH, and how
  to recover from `failed:warden` (`dpkg --configure -a`, then the SSH
  install). docs/failure-modes.md
  gets a row: "warden requested on a vps-apps order but not installed".
  The signal is `failed:warden` in the status file; there is no warden
  metric, because warden isn't there.
- **Runbook rule.** Never promote a vps-apps server to enforce before
  never-touch holds RareCloud's management ranges, set over SSH. An order
  carries only the flag, so init seeds only the private ranges, the
  metadata address and the server's own addresses and gateways.
- A CHANGELOG line under Unreleased.
- Not in Z9: removing the kit's vps-apps mode. That is a later follow-up;
  the tail stays for plain recipes.

Failure modes: the failure-modes.md row above. The script has no path on
a host; it fails loudly on a missing asset.

Tests: a test in the style of `cmd/warden/vpsapps_tail_test.go`, against a
fixture `checksums.txt`: the block is printed; a release with no arm64
`.deb` is refused.

Proof: `scripts/vpsapps-pin.sh 0.5.1` prints constants that match
v0.5.1's `checksums.txt`. The release step is in the blueprint.

Files: `scripts/vpsapps-pin.sh` (new), its test, docs/milestone-blueprint.md,
docs/install.md, docs/rarecloud-pilot.md, docs/rarecloud-integration.md,
docs/failure-modes.md, CHANGELOG.md.

Needs: Z8 merged upstream, since the docs describe it. Gates: none.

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
  Z2 counts them, and Caddy's access log stays out of the journal (Z3).
- **Out of the traffic path.** warden keeps its own table and never edits
  vps-apps files. fail2ban and `10-vps-apps.conf` are reported, not changed.
- **Outbound data.** None new.

Checked again for Z8 and Z9 on 2026-12-04: none of these change. warden's
code doesn't change; the `.deb`'s postinstall writes the same dry-run
config; ADR 0011's named exception (the analyst on, idle until a key) is
unchanged, and no new data leaves the host. vps-apps' own code installs
warden; warden still never edits vps-apps files, and its table sits next
to `vps_apps`. Nothing is promoted out of monitor or dry-run.

## Alternatives considered

- **Upstream add-on step now.** Reversed on 2026-12-04: it is Z8 (see
  [How vps-apps installs warden](#how-vps-apps-installs-warden-decided-2026-12-04)).
  vps-apps would own an opt-in warden step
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
- **Caddy's access log through journald.** The first shape of Z2 and Z3:
  the `caddy` service on the journald driver, and Z2 finding the container
  by name in dockerd's journal entries. It lost on 2026-11-29: every
  container's lines count against `docker.service`'s rate limit, so a
  flood drops the proxy's lines when warden needs them, and the journal
  would have held access lines next to sshd's. Raising the limit only
  moves the point of loss.
- **Everything in v0.6.** The same phases as this plan, with Z2–Z4 pulled
  into v0.6. It lost because Z2 needs H1 and H2, which are wave 2 and 3 of the
  v0.6 milestone. Z3 depends on a maintainer outside our control. D11
  doesn't need any of it.

### How vps-apps installs warden (decided 2026-12-04)

After danigeamanu's answer on
[vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12), four
shapes were compared, and two reviews were run: one from vps-apps'
maintainers' point of view, one ranking the shapes.

- **A: a fatal step in vps-apps' install.sh (chosen, Z8).** It is what the
  maintainer asked for: a checkbox "passed to the installer as a flag". It
  reuses vps-apps' steps, retries and status, and ghrunner's
  download-and-check pattern. warden's code doesn't change. The review
  reshaped it three ways. The pin is three constants in the step file, not
  a `lib/warden.pin` file: vps-apps has no pin files, and ghrunner keeps
  its constants at the top of its `app.sh`. The step is fatal and retried
  like every other step, not non-fatal: in vps-apps a step that swallows
  its failure leaves a marker, never retries, and drops what the customer
  ordered without a trace. And `WITH` takes a list, the one idea kept from
  C. Costs: a warden release problem can delay an order or end it
  `failed:warden` (with the app serving); the 15 MB download falls inside
  the 45-minute budget; each pin bump is a vps-apps PR; warden has two
  install paths.
- **D: vps-apps fetches and runs warden's pinned kit (runner-up).** With
  `--with warden`, install.sh would fetch the released tail at a pinned
  sha256 and run it, as a non-fatal step. The kit would wait for vps-apps
  to finish, run warden's own install.sh, and retry 30 times. It isolates
  the app install best, uses one hash for both arches, matches the
  maintainer's "installer hash", and gives Z1's kit a user. It lost
  because vps-apps would run our shell as root and keep our kit alive
  inside their install, and the maintainer wants the flag in band, where
  steps are fatal and retried.
- **C: a generic add-on framework, warden first.** `addons/<name>/` with
  install, status and update hooks. It lost: it breaks vps-apps' rule of
  one fix or one improvement per pull request (their CONTRIBUTING.md), it
  fixes an API in their repo before a second add-on exists, and its update
  hook would upgrade warden before Z6 decides how.
- **B: after-finish starts a separate warden oneshot.** The app install
  would never wait on warden. It lost: vps-apps' after-finish hook is "no
  network" by contract (`lib/after-finish.sh:5-6`); a manual `install.sh
  --with warden` would install nothing, because only the bootstrap runs
  the hook; and a new unit that runs apt needs a needrestart entry, kept
  identical in the recipe's own copy.

## Order and milestones

| Phase | Issue | What | Size | Needs | Milestone |
|---|---|---|---|---|---|
| fix: dpkg lock | #301 | installer waits for the dpkg lock | S | — | v0.6, wave 2 |
| **Z1** | #302 | recipe tail installs warden after vps-apps (for recipes you control; not appended to vps-apps orders); doctor names fail2ban, `vps_apps`, the drop-in, the Docker mask | M | — | v0.6, wave 2 (shipped in v0.5.1) |
| **Z8** | #327 | opt-in `--with warden` in vps-apps: a `WITH` recipe key and a fatal step that installs a pinned `.deb` (one PR) | M (their repo) | maintainers agree the PR shape on [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12); RareCloud chooses the flag carrier | v0.6, wave 2 |
| **Z9** | #328 | `scripts/vpsapps-pin.sh`, the release step, docs, a failure-modes row, the enforce rule | S | Z8 merged upstream (the docs part) | v0.6, wave 2 |
| **Z2** | #303 | the Caddy access-log file in the catalogue, `proxied_src`, journald drops | M | H2, Z1, log path agreed in [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12) | v0.7 |
| **Z3** | #304 | upstream Caddy access log to a file (issue, then PR) | M (their repo) | [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12) answered | v0.7 |
| **Z4** | #305 | `make vm-lab-vpsapps`, vps-apps' real code with `WITH=warden` | M-L | Z8, Z2, Z3 | v0.7 |
| **Z5** | #306 | login rules in monitor (Forgejo, n8n, Grafana; Nextcloud by header or log) | M | Z2, Q7 | v0.7 |
| **Z6** | #307 | upgrade runbook, `warden services` suggests missing sources | S | Z2, H2 | v0.7 |
| D11 | #173 | add vps-apps hosts | — | RareCloud access (agreed 2026-11-29) | not scheduled |
| Z7 | — | `--app warden` console server | L (both repos) | Q6, hub unix listener, upstream app accepted | not scheduled |

## Open questions

- How does the order's checkbox reach the recipe (Z8's flag carrier)?
  RareCloud and the vps-apps maintainers choose. A panel token would fill
  `WITH`, but none is documented for an order option, and a token has to
  sit in a quoted heredoc and be checked. Or the checkbox picks a second
  recipe per app, rendered with `render-recipe --with warden` (about 26
  recipes instead of 13), which goes against vps-apps #19's one fixed
  recipe per app. A third option, an `APP=<app>-warden` suffix, needs no
  recipe change but overloads `APP`; offer it only as a fallback.
- Installer hash or `.deb` hash? The maintainer wrote "installer hash".
  Z8 pins each `.deb` by sha256, because warden's install.sh trusts an
  unpinned `checksums.txt` and refuses unsigned releases where cosign is
  installed. Confirm with the maintainers in the PR.
- Which management, monitoring and support ranges must warden never ban?
  Ask RareCloud privately for D11, not in a public issue.
- Do IPv4 clients keep their source address through Docker's DNAT with
  `firewall-backend: iptables`? Docker's docs don't say. Z4 tests it.
- Will the vps-apps maintainers take the access log as Z3 now describes it
  (on by default, a file, named query keys removed), and which query keys
  carry secrets in their apps besides WordPress's `key`? The first reply
  on [vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12) came from catalingmn, whom GitHub doesn't
  list as a member or contributor; main's commits are SysNestor's and
  danigeamanu's. Z3 waits for one of them.

Answered on 2026-12-04 by danigeamanu, a member of the RareCloudio org, on
[vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12), and by
the operator:

- Opt-in: the customer picks warden per order, with a checkbox under the
  app choice. Asked earlier as "warden on every product, or a variant the
  customer picks?"; the plan had assumed every product.
- vps-apps owns a `--with warden` step: "the better path, not a later
  one", with the pinned version riding vps-apps' `stable` channel. Z8 is
  that PR.
- The finish marker exists since vps-apps #19: `/var/lib/vps-apps/finished`,
  0644, replaced by a rename, one line `ready` or `failed:<reason>`,
  written last in `finish()`. It is not written when the bootstrap gives
  up before it has code (`failed:download`, `failed:args`).
- No endpoint appends the tail, and none will be built: each app has one
  fixed recipe with `VERSION=stable`. The tail is 13,041 bytes, not about
  4 KB, so a recipe plus the tail is about 32 KB, untried in the panel.
  The recipe-size question no longer matters for vps-apps orders, which
  don't carry the tail.

Answered on 2026-11-29 by the first reply on
[vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12) (advice, not a maintainer's decision):

- With the journald driver, journald's rate limit on `docker.service`
  would drop the proxy's lines in a flood. Write the access log to a file
  instead. Z3 does.
- Retention: a journald drop-in sized for the smallest disk (500M to 1G,
  14 days) for the rest of the journal. The reply offers to send it.
- Access logs on by default, with secrets kept out of the query string, and
  a README note that the log holds paths. Z3 removes named keys rather than
  the whole query.
- No hook directory: warden watches the status file with a `.path` unit.
  Z1 does.

Answered on 2026-11-29:

- RareCloud's release endpoint will append the tail to the recipes it
  renders. Z1 depends on this. Corrected on 2026-12-04: wrong. No such
  endpoint exists or will be built (danigeamanu on vps-apps#12); vps-apps
  orders get warden from Z8.
- An earlier question, whether Virtualizor runs a plan-level and an
  order-level recipe on one server, no longer matters: with the tail, each
  server gets one combined recipe. Corrected on 2026-12-04: vps-apps
  orders carry no tail; Z8 installs warden from vps-apps' own code.
- RareCloud agrees to the first vps-apps issue, and gives access for the
  D11 pilot.
- caddy-docker-proxy turns an empty `caddy.log` label into a bare `log`,
  which logs as `http.log.access`. Its README says a label with an empty
  value gives a directive with no arguments. Z3's proof confirms it.
