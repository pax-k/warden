# Installing warden

Tested on Debian 12, Ubuntu 22.04 and Ubuntu 24.04 in the VM lab
(`make vm-lab-matrix`, arm64) and on Rocky Linux 9, with systemd and nftables.
amd64 and arm64 builds ship for each; AlmaLinux 9 and CentOS Stream 9 use the
same packages.

> **Which release has what.** `install.sh`, the `.deb` / `.rpm` packages,
> `warden init` and `warden doctor` ship since **v0.3.0**. The latest release,
> **v0.4.0**, adds `warden init` profiles, `warden config explain`, the
> platform verdict in `warden doctor` and the RareCloud kit
> (`warden reset --for-image`, the first-boot unit). v0.2.0 has tarballs only:
> install it with the [manual steps](#manual-install).

## Quick install

```bash
curl -fsSL https://github.com/pax-k/warden/releases/latest/download/install.sh | sudo sh
```

Or download `install.sh` first, read it (it is short), and run `sudo sh install.sh`.
It:

1. picks the `.deb` (Debian, Ubuntu), the `.rpm` (RHEL family) or the tarball
   for this CPU;
2. checks the download's SHA-256 against the release's `checksums.txt`, and that
   file's signature when [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
   is installed;
3. installs it. The package creates the `warden` user, runs `warden init --write`,
   starts `warden-enforcer` and `warden`, and prints `warden doctor`.

**Nothing is blocked:** the config is always written in dry-run. When you
have reviewed what warden would have done, switch to enforce ([Going to enforce mode](#going-to-enforce-mode)).

Settings are environment variables, so the same command works unattended:

| Variable | Effect |
|---|---|
| `WARDEN_VERSION` | install this version (default: latest) |
| `WARDEN_NEVER_TOUCH` | comma-separated addresses or CIDRs never to ban, added to what init finds |
| `WARDEN_WEBHOOK_URL` | alerts to Slack, Discord or a JSON webhook (kept in `/etc/warden/warden.env`) |
| `WARDEN_WEBHOOK_FORMAT` | `slack`, `discord` or `json` (default: from the URL) |
| `WARDEN_TARGET` | deployment target for `warden init --target` (default: `auto`) |
| `WARDEN_ANTHROPIC_API_KEY` | the analyst's key, stored as `ANTHROPIC_API_KEY` in `/etc/warden/warden.env` (mode 0600) |
| `WARDEN_ANALYST` | `off` writes the analyst off; the default `anthropic` writes it on, idle until `ANTHROPIC_API_KEY` is set |
| `WARDEN_WEB=1` | enable the dashboard on 127.0.0.1:9478 and print its login token once |
| `WARDEN_NO_START=1` | install without starting (for images and snapshots) |
| `WARDEN_FORMAT` | `deb`, `rpm` or `tar` (default: detected) |
| `WARDEN_REPO` | GitHub `owner/name` to install from, such as a fork (default: `pax-k/warden`). With cosign installed, the signature must come from that repository's release workflow |

```bash
curl -fsSL https://github.com/pax-k/warden/releases/latest/download/install.sh | sudo WARDEN_NEVER_TOUCH=203.0.113.0/24 sh
```

Remove it with `sudo sh install.sh --uninstall` (or `apt remove warden` /
`dnf remove warden`). The config and state stay in `/etc/warden` and
`/var/lib/warden`; `apt purge warden` deletes them and the nftables table.

### Packages directly

Each release has `warden_<version>_linux_<arch>.deb` and `.rpm`:

```bash
sudo apt install ./warden_0.3.0_linux_amd64.deb
```

```bash
sudo dnf install ./warden_0.3.0_linux_amd64.rpm
```

| Path | What |
|---|---|
| `/usr/bin/warden` | the binary |
| `/usr/lib/systemd/system/warden*.{service,timer}` | units |
| `/usr/share/warden/rules/` | shipped rules (replaced on upgrade) |
| `/usr/share/warden/catalogue/` | deployment targets, the services `warden init` recognises, and the config profiles (replaced on upgrade) |
| `/etc/warden/warden.yaml` | your config, written once by `warden init --write`; upgrades never touch it |
| `/etc/warden/conf.d/*.yaml` | optional fragments merged before `warden.yaml` (see [profiles and conf.d](#profiles-confd-and-warden-config-explain)) |
| `/etc/warden/rules.d/` | your own rule packs |
| `/etc/warden/warden.env` | secrets (API key, webhook URL, dashboard token), mode 0600 |
| `/etc/warden/init.env` | settings the first-boot kit saved for clones (`WARDEN_NEVER_TOUCH`, ...) |
| `/var/lib/warden/host-id` | this host's generated id, made on the daemon's first start |
| `/usr/lib/systemd/system/warden-hub.service` | the hub (`warden hub serve`), not enabled by the package; its user `warden-hub` is created |
| `/usr/share/doc/warden/hub.example.yaml` | the hub's config, to copy to `/etc/warden/hub.yaml` |
| `/usr/lib/systemd/system/warden-firstboot.service` | enabled by `warden reset --for-image`: writes a config with `init --write` on a clone's first boot, then disables itself |
| `/usr/share/doc/warden/warden.example.yaml` | every option, commented |
| `/usr/share/doc/warden/{LICENSE,NOTICE,THIRD_PARTY_NOTICES}` | warden's licence (Apache-2.0) and the licences of the Go modules, dashboard packages and data it bundles |

Upgrade by installing the newer package the same way. The config, the store
in `/var/lib/warden` and active bans are kept, and new store migrations run
once at the first start. `make vm-lab-upgrade` tests this from v0.3.0 (see
[vm-lab.md](vm-lab.md)).

### Verify a release by hand

```bash
sha256sum --ignore-missing -c checksums.txt
```

```bash
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/pax-k/warden/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
```

### First boot: cloud-init and Virtualizor recipes

[deploy/rarecloud/warden-bootstrap.sh](../deploy/rarecloud/warden-bootstrap.sh)
installs warden on a new server's first boot. Edit the settings at its top
(at least `WARDEN_NEVER_TOUCH`: nobody is logged in at first boot, so init
cannot find your address), then use it as:

- **cloud-init user-data**: user-data may start with `#!`. To combine it
  with other cloud-config, use
  [deploy/rarecloud/cloud-init.yaml](../deploy/rarecloud/cloud-init.yaml).
- **a Virtualizor recipe** (VPS panels such as RareCloud's): Recipes > Add
  Recipe, shell `sh`, paste the script. It runs as root inside the VPS
  after it boots.

It waits for the network, downloads `install.sh` (pin `WARDEN_VERSION` and
`WARDEN_INSTALLER_SHA256` for a fleet; set `WARDEN_REPO` to install from a
fork), logs to
`/var/log/warden-install.log`, and does nothing if warden is already there.
`install.sh` waits up to 10 minutes for the package lock (first-boot
upgrades often hold it) and tries once more. If both tries fail, the
bootstrap also logs it to the journal: `journalctl -t warden-bootstrap`.
It saves the non-secret settings to `/etc/warden/init.env`.

`WARDEN_ANTHROPIC_API_KEY` in the script (or in the environment of
`install.sh`) stores the analyst's key in `/etc/warden/warden.env`. Any
process on a cloud VM can read user-data from the metadata service, so
read [the key](rarecloud-pilot.md#the-anthropic-key) first.

#### vps-apps servers: the recipe tail

The tail is for recipes you control: a plain Virtualizor or cloud-init
recipe, or a [vps-apps](https://github.com/RareCloudio/vps-apps) recipe you
append it to by hand, for example to test. RareCloud's vps-apps orders
don't carry it: no endpoint appends it, and none will be built. They will
get warden through vps-apps' own opt-in `--with warden` step, planned as
[Z8](rarecloud-plan.md#z8-opt-in---with-warden-in-vps-apps-their-repo-v06).

You put
[deploy/rarecloud/warden-vpsapps-tail.sh](../deploy/rarecloud/warden-vpsapps-tail.sh)
after the last line of the recipe. The tail is the bootstrap above
in a wrapper that can't fail the recipe. It writes the bootstrap to
`/usr/local/lib/warden-kit/bootstrap.sh` (root, 0700) and runs it.

Settings are filled in the same block as in the bootstrap. Each value is
single-quoted, and a value holding `'`, a newline, `{{` or `}}` is refused
(Virtualizor fills `{{...}}` anywhere in a recipe).
`scripts/render-vpsapps-tail.sh WARDEN_NEVER_TOUCH=... WARDEN_VERSION=...`
prints a filled tail and exits 2 on a refused value or an unknown key.

Run as that file (by any path) on a host with `/etc/vps-apps/env`, the
bootstrap waits for vps-apps instead of installing at once:

- vps-apps is done when its status reads `ready`, or a `failed:*` that
  `vps-apps-install.timer` won't retry. Then the bootstrap installs warden
  in dry-run, as above, and removes the kit: its units, the settings and
  `/var/lib/warden-kit`.
- Until then `warden-kit.timer` runs it every minute, and
  `warden-kit.path` runs it as soon as the status file changes. See it
  waiting with `systemctl status warden-kit.timer warden-kit.path`.
- The log is `/var/log/warden-install.log`, with one line on each change:
  waiting, vps-apps done, installing anyway, a failed run, giving up.
- If vps-apps is not done after 3 hours, it installs anyway.
- Every failed run after vps-apps is done (DNS, download, checksum,
  `install.sh`) counts in `/var/lib/warden-kit/failures`. After 30 it gives
  up: it disables the timer and path units and keeps
  `/usr/local/lib/warden-kit`. Fix the cause, then run
  `sudo sh /usr/local/lib/warden-kit/bootstrap.sh`: it counts failures
  from 0 again, and a new failure starts the timer again.
- If an earlier `install.sh` run stopped after warden's config was written
  (a reboot during the package install), the next run doesn't install
  again: it logs that the install did not finish, names what to check
  (`warden doctor`, the services, `dpkg --audit` on deb) and removes the
  kit.

The same bootstrap pasted as a plain recipe or user-data installs at once.

To make an image that each clone sets up for itself, stop the services, run
`warden reset --for-image` and `cloud-init clean --logs`, then snapshot. On
the clone's first boot `warden-firstboot.service` runs `warden init --write`
with the settings in `init.env`, and the daemon makes a new host id. The
[RareCloud pilot runbook](rarecloud-pilot.md) has the details, the Terraform
example and the rollback.

## `warden init` and `warden doctor`

`warden init` looks at the host and proposes `/etc/warden/warden.yaml`. It
prints the proposal and the reasons; `warden init --write` writes it (an
existing config is first copied to `warden.yaml.bak-<time>`). The package
runs `init --write` once, when there is no config.

- **Profiles:** init reads the services list in
  `/usr/share/warden/catalogue/services.yaml` and picks a profile for each
  service whose log the warden user can read: `ssh`, `nginx` (nginx and
  Apache, combined log format), `caddy` (JSON access log) and `traefik`
  (JSON access log). Active systemd units, installed packages and listening
  ports are added to the reason. A service that runs but has no readable
  log gets a note saying what to change (Caddy and Traefik write file
  access logs only when configured to). The config names the profiles
  (`profiles: [ssh, nginx]`), and the reasons are comments above that line.
- **SSH logs:** `/var/log/auth.log` or `/var/log/secure` if the warden user
  can read it, otherwise the journal. On RHEL `secure` is root-only, so
  init uses the journal. On a host where other people or untrusted programs
  run, use the journal (`source.journald`): any local user can write a fake
  sshd line into a syslog file with `logger -t sshd`, but warden checks the
  journal's own record of which process wrote each line.
- **Never-touch:** private ranges, the metadata address, this host's
  addresses, its gateways, and everyone logged in now (your SSH session),
  each with a comment saying why.
- **Listener audit:** the ports listening now become the expected ones.
- **Analyst:** the Anthropic analyst, on and idle until
  `ANTHROPIC_API_KEY` is set (see [What leaves the host](#what-leaves-the-host)).
  `--analyst=off` (or `WARDEN_ANALYST=off`) writes it off.
- **Target:** `--target auto` (the default) detects the platform and picks a
  target from `/usr/share/warden/catalogue/targets.yaml`: `host`, `docker`,
  `kubernetes-ingress`, `kubernetes-node` or `detect-only`. Each target lists
  what it needs for bans to work and what is lost compared to the packages
  on a host. On OpenVZ, gVisor, or in a container with its own network
  namespace, init writes `actuator.dryrun` instead of `actuator.nftables`
  and says why in the config. Name a target to override the detection.

The policy is always dry-run. `warden init --print` prints only the config.

### Profiles, conf.d and `warden config explain`

The daemon and the enforcer build the config from layers, in this order:

1. the `base` profile, then each profile `warden.yaml` names, from
   `/usr/share/warden/catalogue/profiles/` (replaced on upgrade);
2. `/etc/warden/conf.d/*.yaml`, in name order;
3. `/etc/warden/warden.yaml`.

Maps merge, a later value wins, and lists append: a fragment in `conf.d`
can add a never-touch entry or a source without copying the rest. Tag a
value `!replace` to replace what the earlier layers set instead:

```yaml
# /etc/warden/conf.d/10-office.yaml
policy:
  never_touch: [198.51.100.0/24]        # added to the list
# in warden.yaml, to drop the base profile's enrichers:
enrichers: !replace [{ module: enricher.geoip }]
```

`warden config explain` prints the merged config with the file each value
came from. A `warden.yaml` without `profiles:` and without a `conf.d`
directory is read on its own, as before.

`warden doctor` checks the install and exits 1 on a failure:

- the config;
- the warden user;
- whether each log is readable by that user;
- whether your current session is in never-touch;
- both services;
- the enforcer socket;
- daemon health;
- the platform (`metal`, `vm`, `lxc`, `openvz`, `container`, `k8s-pod`,
  `gvisor`, `wsl` or `unknown`) and the evidence for it;
- the network namespace: a container in its own namespace **fails**, since
  bans there never see attack traffic;
- kernel nftables, as root: a read-only check of `inet warden` if it exists,
  otherwise it creates and deletes a scratch table `inet warden_probe`;
- XDP or tc programs on interfaces, which see packets before nftables and
  can bypass bans (a warning);
- whether systemd, the journal and `/var/log` are visible;
- other firewalls;
- the clock.

Its `enforce` line sums it up: "bans work here", "dry-run only here:
<reason>" or "run warden on the host instead: <reason>". The daemon runs
the platform and namespace checks at startup too, so `warden ctl health`
and the dashboard show `platform: warn` on a bad deployment.

Run it after any change.

### Service faults

`warden init` adds a `journal-faults` source when journalctl is there, and
the base profile adds `parser.fault`:

```yaml
sources:
  - name: journal-faults
    module: source.journald
    config: { kernel: true, matches: [[SYSLOG_IDENTIFIER=systemd-coredump], [_PID=1]] }
  # nginx's own crash reports (and PHP-FPM's log, if you run it):
  - name: nginx-errors
    module: source.file
    tag: fault
    config: { path: /var/log/nginx/error.log }
```

Crashes become `service.fault` events (docs/rules.md, "Service faults"). The
dashboard shows them, the `faults` health item lists the last day's per
program, and `service-crash-loop` alerts when a program crashes 5 times in
10 minutes. They never lead to a ban. `matches` and `kernel` go in a source
of their own, without `units` or `identifiers`. `warden doctor` notes (info)
when `parser.fault` has no source feeding it.

### Exec auditing

The strongest sign that a web exploit worked is the web server's user
running a program. auditd records that, and `parser.auditd` turns it into
`proc.exec` events. warden does not install audit rules; add the one it
documents:

```bash
sudo apt install auditd
sudo cp /usr/share/doc/warden/warden-exec.rules /etc/audit/rules.d/   # keep only your service users
sudo augenrules --load
```

Then read the audit log (root:adm 0640 on Debian and Ubuntu; the daemon
is in `adm`):

```yaml
sources:
  - name: audit
    module: source.file
    tag: auditd
    config: { path: /var/log/audit/audit.log }
parsers:
  - module: parser.auditd
```

- The rule records only processes with no login uid (`auid=unset`): the
  web server and its workers, started by systemd. A cron job or an admin's
  `sudo -u www-data` has a login uid and is not recorded, so a `www-data`
  crontab raises nothing.
- Each exec becomes one event: `exe`, `argv`, `cwd`, `uid`, `auid`, `pid`, `ppid`,
  `comm`, `audit_key` and, when the parent's own exec was seen,
  `parent_comm`. `user` is the name from auditd's ENRICHED format (the
  default on Debian and Ubuntu), else the uid. The arguments are the
  process's own, so they stay quoted text, at most 64 arguments of 256
  bytes each.
- `rules/exec.yaml` alerts (critical, no ban: there is no address) when a
  user under the `warden-exec` key starts a shell, `curl`/`wget`/`nc`/`socat`,
  an interpreter with code on its command line (`python -c`, `perl`/`ruby`/`node`/`lua -e`,
  `php -r`), or anything in `/tmp`, `/var/tmp` or
  `/dev/shm`. Each user and program is its own incident.
- `warden doctor` says whether auditd is installed, whether the rule is
  loaded (as root) or in `/etc/audit/rules.d`, and whether a source feeds
  the parser.
- On Ubuntu 24.04 the journal gets no audit records by default, so read
  the file, not the journal.

### Container logs

warden reads what containers log through Docker's `journald` log driver.
It never reads `/var/lib/docker/containers` or the Docker socket: the
socket is as good as root, and `warden.service` makes both, and
containerd's, inaccessible to the daemon. Set the driver in
`/etc/docker/daemon.json` (it applies to containers created after a
`systemctl restart docker`):

```json
{ "log-driver": "journald" }
```

Then pick a parser for each container, by name or image glob. The first
rule that matches wins:

```yaml
sources:
  - name: containers
    module: source.journald
    config:
      containers:
        - { name: "shop-*", tag: nginx }   # CONTAINER_NAME
        - { image: "caddy*", tag: caddy }  # IMAGE_NAME
parsers:
  - module: parser.nginx
```

- Only lines that journald says the Docker daemon wrote as root count.
  Another process can put `CONTAINER_NAME` on its own lines; those are
  skipped and counted (`reason="container_untrusted"`).
- A container no rule covers is skipped and counted
  (`reason="container_unmatched"`). Add `{ name: "*", tag: ... }` last to
  catch the rest.
- Events get `container` and `image` fields, which rules can match.
  Incidents list the containers their signals came from. The dashboard's
  Events and Incidents pages filter on the container, as do
  `/v1/events?container=` and `/v1/incidents?container=`.
- A source with `containers` reads nothing else. Keep `units`,
  `identifiers`, `matches` and `kernel` in other sources.
- A container writes its own lines, as an app writes its own log file. A
  compromised container can print made-up addresses, so map only the
  containers whose logs you would trust as files, rather than `name: "*"`
  with a parser that leads to bans.
- journalctl can't filter on globs, so the source reads every container's
  output and drops what no rule covers. A very chatty container you don't
  map still costs a JSON decode per line.
- If a rule's tag reaches no configured parser, `warden ctl health` shows
  `parsers: warn` with the tag.

## What leaves the host

Every module declares what it sends off the host ([ADR 0011](adr/0011-outbound-data.md)):
`nothing`, `own` (only the host's own downloads), `attacker` (attacker
addresses or attacker text: log lines, user agents, paths) or `host` (facts
about this host: evidence, audit findings, config facts). Modules not listed
here send nothing. `warden doctor` prints a `sends` line for each one that is
enabled in your config.

<!-- sends-table: generated by `warden modules --sends`; TestSendsTableInInstallDoc checks it -->
| Module | Sends | To |
|---|---|---|
| `analyst.anthropic` | attacker | the Anthropic API (incident evidence and the events the model asks for) |
| `analyst.openaicompat` | attacker | the configured base_url (incident evidence and the events the model asks for) |
| `chat.anthropic` | host | the Anthropic API (what the operator asks, and the warden state the agent reads) |
| `chat.openaicompat` | host | the configured base_url (what the operator asks, and the warden state the agent reads) |
| `enricher.cdncheck` | own | raw.githubusercontent.com (the cdncheck ranges, from warden intel update) |
| `enricher.cve` | own | cisa.gov, empiricalsecurity.com, and security-tracker.debian.org or security-metadata.canonical.com (from warden intel update) |
| `enricher.geoip` | own | download.db-ip.com (from warden geoip update) |
| `enricher.iplist` | own | the list publishers (from warden intel update) |
| `exporter.http` | host | the configured SIEM endpoint (OCSF incidents, actions and findings) |
| `exporter.otlp` | host | the configured OTLP collector (OCSF incidents, actions and findings) |
| `exporter.syslog` | host | the configured syslog server (OCSF incidents, actions and findings) |
| `notifier.sighting` | attacker | the configured MISP or STIX target (addresses, counts, times, rule ids) |
| `notifier.webhook` | host | the webhook URL (alerts and digests) |
| `scorer.jev` | host | api.typesafe.ai (the scorer state: incident behaviour and host facts, without addresses, names or raw lines) |
<!-- /sends-table -->

Senders of `attacker` or `host` data are off unless you configure them, with
one exception: `warden init` writes the Anthropic analyst **on**
(`warden init --analyst=off` writes it off). It calls Anthropic only when
`ANTHROPIC_API_KEY` is set, normally in `/etc/warden/warden.env` (mode 0600).
Without a key it sends nothing, and `warden ctl health` shows
`analyst: off (no API key ...)` as information, not a warning. With a key,
the evidence of incidents at `high` or above (rule ids, counts, the
attacker's address, intel and CVE facts) and the stored events the model
asks for go to Anthropic, attacker text only through warden's sanitiser.
It never sends secrets, the config file or anything from the enforcer.
Anthropic keeps API inputs and outputs under its commercial terms and
retention policy; check them before you set a key. A config written by
hand without an `analyst:` block sends nothing.

`analyst.anthropic` and `chat.anthropic` have a `fallbacks` setting, **on
by default**: when the model declines a request (attack strings in logs
can trip its safety classifiers), the Anthropic API serves it again on a
fallback model it picks. The request stays with Anthropic. Set
`fallbacks: false` under `config:` to turn it off. Whether this stays on
by default is open in #294.


### The Jev scorer (shadow mode)

`scorer.jev` asks TypeSafe's Jev five typed questions about each incident
at `low` or above (intent, credential misuse, how far exploit probing got,
collateral, urgency) and records the answers with their probabilities. It
is off by default. In this release it runs in shadow mode only: the
answers show on the incident page ("Jev scores (shadow)") and in
`warden ctl decision-log`, and nothing acts on them.

```yaml
scorer:
  enabled: true
  module: scorer.jev
  config: { model: jev-1.13.0, api_key_env: TYPESAFE_API_KEY }   # key in /etc/warden/warden.env
```

What it sends is not the evidence the analyst sees. The state keeps the
behaviour and drops the identity: the incident key's type (`src_ip`), not
the address; counts and durations, not timestamps; path and User-Agent
classes, not the strings; whether the network is hosting, a CDN edge or an
anonymiser, and the hosting provider's name from the GeoIP data, but not the
country, ASN or organisation; and host facts from your config (the services warden reads logs
for, and whether `trusted_proxies` is set). No user name or log line is
sent. TypeSafe's privacy policy says inputs are not used to train models
and are kept as long as reasonably necessary; there is no zero-retention
option. Answers are cached by the state's hash, so the same behaviour from
another address costs no call. `daily_budget` (5000 calls) and
`llm.daily_tokens` bound the cost (about $0.0001 a call at jev-1.13.0's
price). Without the key it is idle and health shows `scorer: off`.

**The cascade** (`shadow: false`) lets the scores save LLM calls. The
scorer answers first; the analyst (or the agent's Investigate job) is
skipped only when the scores' malicious probability is at or above the
`act` cutoff in the thresholds file `warden eval` wrote, the intent is not
"not enough evidence", and a rule with label confidence 2 or more fired.
The incident then gets an assessment made from the scores
(`cascade:scorer.jev` in the decision log). Every other case runs the LLM
as before: the scores unsure, saying benign where a rule fired, failing, or
out of budget. The scores can agree with the rules; they can never be why a
serious incident skips the LLM. An incident below
`reporting.alert_min_severity` that the scorer rates most urgent (level 3)
with a confidence at or above `act` is reported at once (a notifier's own
`min_severity` still applies); urgency never holds a report back. The
cutoffs are for the model `warden eval` measured: when the scores come from
another model version, the LLM runs until `warden eval` is rerun. `warden
doctor` reads the file and says the cutoff in use.

```yaml
scorer:
  enabled: true
  module: scorer.jev
  shadow: false
  thresholds: /var/lib/warden/eval-thresholds.yaml
```

The first thresholds file (2026-11-19, 15 labels) has `act` at never: on
that corpus Jev called benign incidents hostile, so the cascade skips
nothing until a run on more labels says otherwise. `warden ctl health`
shows the cutoff in use.

To see how the scorer and the analyst do on your own incidents, label them
on the incident page (Malicious / Benign) or with `warden ctl mark`, then run
`warden eval --from <a copy of /var/lib/warden/warden.db> --no-forecaster`.
It makes no model call and reports accuracy, the false-positive rate and
calibration against your labels.

## Manual install

The steps the package performs, for hosts without a package manager or for a
custom layout.

### 1. Binary and files

```bash
make cross                                   # or download a release
sudo install -m 0755 dist/warden-linux-amd64 /usr/local/bin/warden
sudo useradd --system --no-create-home --shell /usr/sbin/nologin warden
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin warden-scan   # warden-scan.service
sudo install -d -m 0755 /etc/warden /etc/warden/rules /etc/warden/rules.d
sudo install -m 0644 rules/*.yaml /etc/warden/rules/
sudo install -d -m 0755 /usr/share/warden/packs
sudo install -m 0644 packs/*.yaml /usr/share/warden/packs/   # shipped packs (nuclei-cves, yara-*)
sudo install -d -m 0755 /usr/share/warden/catalogue /usr/share/warden/catalogue/profiles
sudo install -m 0644 catalogue/*.yaml /usr/share/warden/catalogue/   # targets and services for warden init
sudo install -m 0644 catalogue/profiles/*.yaml /usr/share/warden/catalogue/profiles/   # config profiles
sudo install -m 0644 deploy/systemd/*.service deploy/systemd/*.timer /etc/systemd/system/   # includes warden-firstboot, warden-hub and the timers
sudo useradd --system --no-create-home --shell /usr/sbin/nologin warden-hub   # only for the hub
sudo install -d -m 0755 /usr/share/doc/warden
sudo install -m 0644 LICENSE NOTICE THIRD_PARTY_NOTICES /usr/share/doc/warden/   # licences: warden's and what it bundles
sudo install -m 0644 deploy/hub.example.yaml /usr/share/doc/warden/          # the hub's example config
sudo install -m 0644 deploy/audit/warden-exec.rules /usr/share/doc/warden/   # the audit rule for exec auditing (not loaded)
sudo warden init --write                     # or copy and edit deploy/warden.example.yaml
```

Check `/etc/warden/warden.yaml`:

- **Add your own IPs to `policy.never_touch`** (home, VPN, monitoring, load
  balancers). init adds the session you ran it from, not the others.
- Leave `policy.mode: dryrun` for the first days.

Secrets (webhook URL, API key) go in `/etc/warden/warden.env` (mode 0600), referenced with `url_env` / `api_key_env`:

```
WARDEN_WEBHOOK_URL=https://hooks.slack.com/services/...
ANTHROPIC_API_KEY=sk-ant-...
```

### 2. Start

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now warden-enforcer warden
sudo warden doctor
journalctl -u warden -u warden-enforcer -f
```

The enforcer runs as root with only `CAP_NET_ADMIN` and no IP networking. The daemon runs as `warden` with no capabilities.

## Operate

Add yourself to the `warden` group to use `warden ctl`:

```bash
warden ctl status
warden ctl health                        # each component: ok, warn, fail or off
warden ctl incidents
warden ctl incident <id>
warden ctl decision-log --incident <id>  # analyst assessments: model, evidence hash, answers, labels
warden ctl mark <incident-id> malicious   # or benign; confirm|reject for an assessment or action
warden ctl labels --incident <id>        # your labels, newest first, with who gave them
warden ctl actions --status pending      # or dryrun, applied, denied, queued, failed
warden ctl approve <action-id>
warden ctl reject <action-id>
warden ctl bans
warden ctl unban 198.51.100.23
warden ctl audit                         # run an audit now
warden ctl findings                      # the latest audit findings
warden ctl runtimes                      # nginx, PHP-FPM, JVMs, …: stale or bundled ones first
warden ctl rules reload|reloads          # reload packs now; recent loads and errors
warden ctl feeds                         # feed sets: monitor counts or the set in place
warden ctl keys                          # integration keys
sudo nft list table inet warden          # the actual kernel state
```

Labels are feedback, not commands: they change no ban and no rule. They go
into the decision log with the actor (`ctl:<user>` from the socket, or `web`
for the dashboard, which has one shared token), so rules and models can be
measured later. The newest label on a target counts; older ones are kept.
Approve, reject and unban also record the actor in the action's decision.
The dashboard's **Decisions** page lists the whole log and every label, with
how often you marked each model right or wrong, and whether the cascade is
off, in shadow or on.

### Hardening plan

`warden harden plan` shows how warden would fix the sshd and sysctl audit
findings, and changes nothing:

```bash
sudo warden harden plan            # diffs, then each fix with its status
sudo warden harden plan -o plan.json
```

warden only ever writes two files: `/etc/ssh/sshd_config.d/10-warden.conf`
and `/etc/sysctl.d/99-warden.conf`. Each fix has a status:

- `apply`: written by a plain apply, and it takes effect.
- `risky`: it can lock you out (`PasswordAuthentication no` on a host
  whose users have no key) or can't be undone before a reboot. It is not in
  the diff; apply writes it only when you name it.
- `overridden`: a file read first sets the same key and wins. For sshd that
  is a drop-in sorting before `10-warden.conf`, the main file before its
  `Include`, or a `Match` block. For sysctl it is a file sorting after
  `99-warden.conf`, or `/etc/sysctl.conf`, which `sysctl --system` applies
  last. Change that file yourself.
- `skipped`: it can't take effect, for example when `sshd_config` has no
  `Include /etc/ssh/sshd_config.d/*.conf`.

Run it as root. Some drop-ins (cloud-init's `50-cloud-init.conf`) are
readable by root only; without root the plan lists them and says it is
partial. `-o` saves the plan with a SHA-256 of every file it read.

The dashboard's Posture page shows the same plan, worked out by the daemon
from the configured `auditor.sshd` and `auditor.sysctl`, and the applies
recorded on the host. The daemon is not root, so its plan may say it is
partial where `sudo warden harden plan` is not. The dashboard cannot apply.

To apply it:

```bash
sudo warden harden apply                 # works out the plan, shows it, asks
sudo warden harden apply plan.json       # a saved plan; refused if a file changed since
sudo warden harden apply --only password-auth   # a risky fix, by name
```

apply backs up both files and the live sysctl values under
`/var/lib/warden/harden/<time>/`, then writes them. For sshd it runs
`sshd -t` before the reload and reads the result back with `sshd -T`; any
failure puts the backup back. On Ubuntu 24.04, where only `ssh.socket` may
be running, there is nothing to reload: the next connection reads the new
file. `PasswordAuthentication no` is refused unless you (`SUDO_USER`) have a
key in `authorized_keys`.

After an sshd change apply opens a **confirm window** of 120 seconds. Keep
your session open, log in from a new one, and run:

```bash
sudo warden harden confirm
```

If you don't, a timer restores the backup. `--confirm 0` skips the window,
for config management.

```bash
sudo warden harden status                # backups, and an open window
sudo warden harden rollback              # the last apply (or --to <time>)
```

Nothing runs apply on its own: no unit, timer, API or agent does. If you
edit warden's files by hand or another file overrides a fix, the next audit
reports `warden-file-edited` or `warden-fix-lost`.

### Disk and retention

Raw events are kept for `pipeline.retention` (7 days). Everything else
(incidents, actions, audit runs, chat, rule drafts, the decision log) is kept
until you set a window under `store.retention`; `warden init` writes the
suggested windows as comments. The hourly prune deletes what is past each
window, then gives the space back to the disk. It always keeps open
incidents, incidents behind an active ban, a pending approval or an operator
label, applied and pending actions, the two latest audit runs, approved drafts,
labelled decisions and every label.

```yaml
store:
  warn_bytes: 2147483648   # the store health item warns past 2 GiB (0: off)
  retention:
    incidents: 2160h       # 90 days
    chat: 720h             # 30 days
```

`warden ctl health` shows the store size and the free space in `data_dir`;
it warns under 1 GiB free and fails under 100 MiB. Stores created before
v0.4 don't give freed space back on their own. Run this once (it needs free
space about the size of the database; stop the daemon first):

```bash
sudo systemctl stop wardend
sudo -u warden warden store vacuum
sudo systemctl start wardend
```

`pipeline.incident_retention` and `pipeline.action_retention` still work in
v0.4 as aliases of `store.retention.incidents` and `.actions`.

`warden doctor` lists files in the intel and geoip directories that no
configured source uses, and temp files left by an interrupted download.

How policy turns proposals into bans, asks and dry runs, and every matcher a
policy rule can use: [policy.md](policy.md). What happens when a part fails:
[failure-modes.md](failure-modes.md).

## Dashboard (optional)

Release binaries include the dashboard (build your own with `make build-ui`).
It listens on loopback only and needs a login token:

```bash
echo "WARDEN_WEB_TOKEN=$(openssl rand -hex 24)" | sudo tee -a /etc/warden/warden.env
```

```yaml
# /etc/warden/warden.yaml
web:
  listen: 127.0.0.1:9478
```

Restart the daemon, then reach it through an SSH tunnel and open
<http://localhost:9478>:

```bash
ssh -L 9478:127.0.0.1:9478 you@server
```

Anyone with the token can approve bans, unban addresses and approve rule
drafts, so treat it like an SSH key. To publish the dashboard behind a
TLS-terminating reverse proxy instead, set `web.allow_remote: true` and list
the proxy's host name under `web.hosts`.

Besides incidents, approvals and events, the dashboard shows the host
audit with the hardening plan, the YARA scan's last run and the running
services `auditor.runtime` found (Posture), the decision log and your
labels (Decisions), and which config files were merged and what each
enabled module sends off the host (System).

The dashboard shows country and network owner for addresses from the same
GeoIP files the `enricher.geoip` module uses (see "GeoIP and network owner"
below). For the map, point `web.geoip_db` at a City-level MaxMind-format
database (GeoLite2 City or DB-IP City Lite).

To enable the chat agent, add `ANTHROPIC_API_KEY=…` to `warden.env` and:

```yaml
chat:
  enabled: true
  module: chat.anthropic
```

The agent can read what warden has stored and put proposals in front of you
(blocks, rule drafts, watches). It cannot act without your approval. Log
excerpts it looks at are sent to the model provider.

To keep everything on the host, run it on a local model with any server that
speaks the OpenAI `/chat/completions` API with tool calls (Ollama, llama.cpp,
vLLM):

```yaml
chat:
  enabled: true
  module: chat.openaicompat
  config: { base_url: "http://127.0.0.1:11434/v1", model: "qwen3:14b" }
```

Small local models call tools less reliably than Claude; pick one trained
for tool use. `analyst.openaicompat` takes the same `base_url` and `model`,
plus `max_tokens`, `temperature` and `max_turns` (default 8, at most 32).
An answer cut off at `max_tokens`, or refused, ends the assessment without a
result.

### The proactive agent

With `agent.level: proactive` and a provider, warden runs jobs on its own
and leaves what it finds in an inbox. In this release the job is
**Investigate**: it takes new and escalated incidents over from the analyst,
with the same evidence and checks, and leaves a case item for each one. Its
block proposals wait for your approval, like the analyst's. It is off by
default.

```yaml
agent:
  level: proactive
  module: chat.anthropic          # the same key as the analyst; or chat.openaicompat
  daily_token_budget: 1000000     # optional: the agent's own daily cap
```

```bash
warden ctl agent status             # level, pause, tokens today
warden ctl agent inbox              # open items
warden ctl agent show <item>        # the item and the run behind it: tools, tokens
warden ctl agent dismiss <item> "not relevant"
warden ctl agent run investigate <incident-id>
warden ctl agent runs
warden ctl agent pause              # stops every job (kept across restarts); chat keeps working
warden ctl agent resume
```

In the dashboard, the **Inbox** is the home page while the agent runs:
pending approvals with the agent's case summary, its investigations, and
its briefings. Dismiss an item with a reason. "wrong" and "already handled"
also label the case's assessment (reject, confirm) in the decision log;
"not relevant" only closes it. **Agent activity** lists every run with its
trigger, tools and tokens, and has the pause switch.

The **briefing** takes the digest's place (`reporting.digest_every`, daily by
default). The agent writes what happened and what needs you, and warden
appends its own counts, so the numbers never depend on the model. It goes
to the configured notifiers and to the inbox. If a briefing fails, the
digest goes out as before.

`warden init` writes `agent.level: proactive` wherever it writes the
Anthropic analyst on (the same key, idle until it is set), and `level: off`
with `--analyst=off`.

When a login succeeds right after a burst of failures (a rule labelled
ATT&CK T1078, such as `ssh-login-after-failures`), the **Compromise
follow-up** puts a watch on the account (7 days), runs the sshd audit and
leaves an urgent item with the steps to take. warden does all three itself,
so they happen even if the model fails; the model only writes the summary
and the steps. Agent jobs can also schedule follow-ups on their own cases
(at most 3 per case), run a read-only auditor (each at most once an hour),
add notes and mark a case urgent. Urgent items reach your notifiers at most
`agent.urgent_per_day` times a day (default 5). The agent's watches expire
after 7 days and are capped by `agent.max_watches` (default 10).

When you reject a rule's proposal or unban an address a rule banned, the
agent reviews the rule and drafts a **narrower rule**, with its simulation
over your stored events, under Suggestions in the Inbox. You approve it on
the Rules page like any draft. It never suggests an allowlist, a never_touch
entry or disabling the rule. An answer that does is refused.

Three more jobs watch warden's own data. In each, code decides when it runs,
works out the facts and stores the item; the model explains them and lists
steps. If the model fails, the item still shows warden's facts.

- **Health triage:** when a health item turns warn or fail (a stopped
  source, dropped events, an unreachable enforcer, a stale feed), an FYI
  item gives the likely cause and the fix. The same reason is not
  triaged again within a day.
- **Intel retro-hunt:** every 10 minutes, the agent checks the CVEs your
  stored incidents of the last 30 days are labelled with. When one of them
  is newly in CISA KEV (after `warden intel update`), it looks at the
  requests each source sent while its incident was open. If a probe was
  answered 2xx, the item is urgent. Otherwise it is a low-priority FYI.
- **Posture × traffic:** when an audit adds findings, the agent ranks them
  by the requests of the last day. A newly listening port is matched on
  probe paths for its service (Elasticsearch `/_cat/`, Docker
  `/containers/json`, …). A file that matched a YARA rule is matched on
  requests for it, in its folder or at the top of the site. The item lists them, most exposed first.

```bash
warden ctl agent run health sources        # triage a health item now
warden ctl agent run retrohunt CVE-2026-1234
warden ctl agent run posture latest        # the latest audit against the one before
```

`warden ctl health` shows `agent: off (not configured: …)` when the level is
proactive but the provider has no key, and warns when its token budget is used
up or runs fail. `analyst:` still works, and runs as before at the other
levels.

Analyst, chat and agent tokens are counted together per UTC day. Each keeps
its own limit (`analyst.daily_budget` calls, `chat.daily_token_budget` and
`agent.daily_token_budget` tokens);
`llm.daily_tokens` adds one cap for all of them (0, the default, adds none):

```yaml
llm:
  daily_tokens: 3000000
```

## GeoIP and network owner

`enricher.geoip` (on in the example config) adds `geo.country`, `geo.asn`,
`geo.org`, and `geo.hosting` / `geo.provider` for known cloud and hosting
networks to events with a public source address. Rules can match them, e.g.
`match: { kind: auth.fail, geo.hosting: "true" }` or `geo.country: "CN|RU"`,
and the analyst and dashboard show them. Policy never blocks by geography on
its own.

It uses the free DB-IP Lite country and ASN databases (no account; about 17 MB
in memory). Download them once and then monthly:

```bash
sudo -u warden warden geoip update
sudo install -m 0644 deploy/systemd/warden-geoip.{service,timer} /etc/systemd/system/
sudo systemctl enable --now warden-geoip.timer
warden geoip lookup 8.8.8.8
```

The daemon starts without the files and reloads them within five minutes of a
change. Downloads are checked before they replace the old files.

IP geolocation by DB-IP (<https://db-ip.com>), licensed CC BY 4.0. If you show
this data to others, keep that credit (the dashboard does).

## Threat intel and warninglists

Three enrichers add reputation facts. They are evidence for rules and the
analyst; only the CDN check changes what policy allows, and only by refusing
bans.

**`enricher.warninglist`** (on in the example config) marks addresses of CDNs
and proxies (Cloudflare, Fastly, Akamai, …), search crawlers (Googlebot) and
research scanners (Shodan, Censys, Shadowserver, …) with `intel.benign`. The
data is a subset of the MISP warninglists (CC0), bundled in the binary. Policy
then asks before automatically blocking such an address, unless the rule is
confident (`labels.confidence: 3`). Blocking a CDN address blocks every real
user behind it. These decisions are logged and counted
(`warden_policy_benign_ask_total`). `never_touch` is unchanged.

**`enricher.cdncheck`** (on in the example config and in `warden init`) marks
addresses of CDNs, WAFs and clouds with `cdn.kind` (`waf`, `cdn` or `cloud`)
and `cdn.provider` (`cloudflare`, `cloudfront`, `aws`, …), from ProjectDiscovery
cdncheck's range data (MIT). A snapshot is bundled; `warden intel update`
fetches a newer copy daily and keeps the last good one if a download is wrong.

- **A CDN or WAF edge is never banned.** It forwards many sites' users, and the
  attacker is behind it. Policy denies `block_ip` on such an address with the
  reason "target is a CDN/WAF edge" (logged, counted as
  `warden_policy_edge_deny_total`). A rule that names edges explicitly still
  lets it through: `- match: { kind: block_ip, edge: "waf:cloudflare" }`.
- `cloud` ranges (AWS, Azure, Google, …) change nothing: a lot of attack
  traffic comes from cloud hosts. They show up in the evidence.
- **Behind a CDN.** When more than half of the web requests in 24 hours come
  from CDN or WAF edges and `trusted_proxies` is unset, `warden ctl health`
  and the dashboard warn that bans cannot reach the attackers. Set
  `trusted_proxies: [waf:cloudflare]` (or the proxy's CIDRs) to acknowledge
  it; from v0.9 warden will use it to read the client address from the
  forwarding headers.

**`enricher.iplist`** (off by default) marks addresses on IP reputation lists
with `intel.lists` and `intel.confidence`. Built-in lists need no account:

| List | What | Confidence |
|---|---|---|
| `spamhaus-drop`, `spamhaus-drop-v6` | Spamhaus DROP: netblocks run by criminals | 3 |
| `feodo` | abuse.ch Feodo Tracker botnet C2 servers (CC0) | 3 |
| `blocklist-de` | addresses fail2ban users reported in the last 48h | 2 |
| `threatfox` | abuse.ch ThreatFox IP IOCs of the last day (mostly malware C2); **needs your free abuse.ch Auth-Key** in `THREATFOX_AUTH_KEY` | 2 |
| `abuseipdb` | AbuseIPDB blacklist (abuse confidence ≥ 90); **needs your AbuseIPDB APIv2 key** in `ABUSEIPDB_KEY`; its terms forbid redistributing it, and the free plan allows a few downloads a day (refresh is 24h) | 2 |
| `cins-army` | CINS Army: addresses attacking Sentinel IPS sensors (about 15k) | 2 |
| `et-compromised` | Proofpoint Emerging Threats: known compromised hosts | 2 |
| `greensnow` | GreenSnow: brute force and scanning seen on its sensors | 2 |
| `tor-exits` | Tor exit relays. **A label, not a listing:** sets `net.anon=tor` only | — |

`cins-army`, `et-compromised` and `greensnow` publish no licence, so warden
treats them as `no_redistribute`: a feed set made from one is never served to
bouncers. Check their sites before commercial use.

Each list has a provider (`warden intel lists` shows it), and
`intel.count` says how many *independent* providers list the address: abuse.ch
runs both `feodo` and `threatfox`, so an address on both counts once. The rule
`intel-corroborated` proposes a ban for any traffic from an address that two
or more providers list. A list you add yourself is its own provider unless you
set `provider:`.

A Tor exit carries many people's traffic, and an attacker's next attempt comes
from another exit, so `tor-exits` does not count as a reputation hit and no
built-in rule acts on it, and ordinary rules still ban a Tor exit that
attacks (with the usual escalation). It shows in evidence and on the dashboard,
and your own rules can use it, for example an alert, without a ban, for a
successful SSH login through Tor: `match: { kind: auth.ok, service: ssh, net.anon: tor }`
with no `propose`. Any list can be such a label with `anon: <label>`.

Keys are read by `warden intel update` only, from the environment of
`warden-intel.service`; the daemon never sees them:

```bash
sudo systemctl edit warden-intel.service   # add: [Service] Environment=THREATFOX_AUTH_KEY=…
```

Enable the lists you want in the config, then download them and keep them
current. The timer runs hourly; each list is only fetched when its refresh
interval has passed:

```bash
sudo -u warden warden intel update
sudo install -m 0644 deploy/systemd/warden-intel.{service,timer} /etc/systemd/system/
sudo systemctl enable --now warden-intel.timer
warden intel lists                 # licences, local copies
warden intel lookup 1.19.0.1       # which lists and warninglists hold an address
```

A download is used only if it parses, stays under `max_bytes`, is not
suddenly empty, and has at least `min_ratio` (default 0.5) of the previous
copy's entries; otherwise the previous copy stays. A list that halves overnight
is more often broken upstream than suddenly clean. Lists that had fewer than
100 entries are not shrink-checked. If a source really did shrink, accept it
once with `warden intel update --allow-shrink`, or lower `min_ratio` for that
list. The daemon reloads changed lists within five minutes and keeps the last
good copy if one fails to load. It stops using a list older than `max_age`
(default 7 days).

`warden ctl health` and the dashboard report the lists as `intel`:

- **warn** when a list was never downloaded, its reload failed (the last good
  copy is still in use), or it is late: not updated for two refresh intervals
  plus an hour. Downloads are failing or `warden-intel.timer` is not running;
  see `journalctl -u warden-intel`.
- **fail** when a configured list is no longer used: older than `max_age`, or
  it does not load and there is no good copy. Rules that need it (such as
  `intel-listed-ssh-bruteforce`) have stopped firing for its addresses.

Your own lists take `name`, `url` (`https://` or `file://`), `format` (`plain`
or `spamhaus-json`), `confidence`, `refresh`, `min_ratio`, `provider` and
`licence_note`. A list that
needs an account key takes `key_env` (the environment variable holding the key)
and `key_header` (the request header it goes in); without the variable set,
nothing is downloaded. Put the variable in the `warden-intel.service`
environment (for example with `systemctl edit warden-intel.service`), not in the
config. Each local copy's metadata records a SHA-256 of its content.

`rules/intel.yaml` uses them: a single request from a DROP or Feodo address
fires `intel-drop-listed`, and two failed SSH logins from any listed address
fire `intel-listed-ssh-bruteforce` (instead of five).

**`enricher.cve`** (on in the example config and in `warden init`) says
which CVEs are exploited in the wild (CISA's Known Exploited Vulnerabilities
catalog, with the date added and known ransomware use) and how likely
exploitation is (FIRST EPSS). `warden intel update` fetches both daily, no key
needed; until then the module answers nothing. It is used for incidents whose
rules name CVEs (the shipped `nuclei-cves` pack):

- evidence lists them under `incident.exploits`, KEV first;
- policy rules can match `kev: true` (or `false`), e.g. block a probe for a
  known exploited CVE at once while other CVE probes wait for approval:

  ```yaml
  - match: { kind: block_ip, by: "rule:nuclei-cves-*", kev: true }
    decide: auto
  ```

- the analyst and the chat agent can look CVEs up with the read-only
  `cve_info` tool;
- `auditor.updates` says which CVEs each pending update fixes, KEV ones first
  (finding `update-fixes-cves:<package>`, high when one is known exploited):
  on dnf systems from `dnf updateinfo --with-cve`; on Debian from the Debian
  Security Tracker feed for the host's release (source `debian-security`,
  fetched only on Debian; set `debian_release` to override or `none`); on
  Ubuntu from Canonical's Ubuntu Security Notices OVAL for the host's release
  (source `ubuntu-security`, about 2 MB a day, CC BY-SA 4.0; fetched only on
  Ubuntu and derivatives that name their Ubuntu base; set `ubuntu_release` to
  override or `none`). The Debian feed lists only vulnerabilities still open
  in the release, so an update on a long-unpatched host may fix more than it
  shows. The Ubuntu feed lists every notice, but notices that match kernel
  packages by name pattern are skipped, so kernel updates show only as
  counts. A feed copy older than 7 days is no longer used, so turning a feed
  off (or a timer that stopped) can't leave findings from old data.

  Each of these downloads has a shrink guard: one with fewer than
  `min_ratio` (default 0.8) of the last copy's entries is refused and the
  last copy stays. Set it per source, or accept a real shrink once with
  `warden intel update --allow-shrink`:

  ```yaml
  - module: enricher.cve
    config:
      min_ratio: { ubuntu-security: 0.5 }   # cisa-kev, first-epss, debian-security, ubuntu-security
  ```

- `auditor.runtime` (off by default) takes an inventory of the long-running
  programs: nginx, PHP-FPM, JVMs, Node,
  Python, Ruby, Apache, MySQL/MariaDB, PostgreSQL, Redis and sshd. For each it
  records where the code came from: a package and its version, or a runtime
  bundled inside an application (a JVM's version comes from its `release`
  file). A service that started before its package's last upgrade still
  runs the old code: finding `runtime-stale:<unit>`, with the CVEs that
  upgrade fixed (from dpkg's log and the feeds above), and high when one is
  known exploited. Restarting the unit resolves it. A bundled runtime gets
  an info finding, `runtime-bundled:<path>`, because no package update
  reaches it. `warden ctl runtimes` lists the last inventory, and
  `warden audit runtime` runs just this auditor.

  It doesn't run in the daemon: `warden.service` has `ProtectProc=invisible`,
  so the daemon can't see other users' processes. Add the auditor to the
  config and enable its timer. Every 6 hours, `warden-runtime.service`
  (`User=warden`, no network, without `ProtectProc=invisible`) runs
  `warden audit runtime --submit` and sends the inventory and findings to
  the daemon over the ctl socket. The nightly audit then reports them.

  ```yaml
  auditors:
    - module: auditor.runtime
      # config:
      #   proc_root: /proc        # where processes are read
      #   root_fs: /              # where executables and the package database are read
      #   intel_dir: /var/lib/warden/intel   # enricher.cve's dir, for the CVEs an update fixed
  ```

  ```bash
  sudo systemctl enable --now warden-runtime.timer
  ```

  What it sends is unit names, executable paths, package names and
  versions, and start and install times: never command lines or
  environments. The `runtime` health item warns when no inventory has
  arrived for a day.

  It runs as the `warden` user, so it sees what any user sees: process names,
  command lines, start times and systemd units, and the package database. It
  can't read another user's `/proc/PID/exe` or memory maps, so it judges by
  start time against install time, not by the replaced file itself. It
  doesn't see a service that loaded a library (OpenSSL, glibc) an update
  replaced, or a process outside systemd that dpkg's log doesn't cover.
  Those checks need root, and come as a one-shot job later (E1c). On rpm
  systems, `rpm -qf` names the package, but the CVEs aren't listed: the
  version it replaced isn't known.

**Indicator feeds: TAXII, OpenCTI, MISP.** A list can also come from your own
threat-intel platform, with your token:

```yaml
- module: enricher.iplist
  config:
    lists:
      # OpenCTI (or any TAXII 2.1 server): a collection's objects endpoint
      - name: opencti-c2
        url: https://opencti.example/taxii2/root/collections/<id>/objects/?match[type]=indicator
        format: taxii
        key_env: OPENCTI_TOKEN          # value "Bearer <token>"
        key_header: Authorization
        confidence: 2
      # MISP: attribute search, IP attributes marked for detection
      - name: misp-ids
        url: https://misp.example/attributes/restSearch
        format: misp
        key_env: MISP_KEY
        key_header: Authorization
        post_body: '{"returnFormat":"json","type":["ip-src","ip-dst","ip-src|port","ip-dst|port"],"to_ids":true,"last":"30d"}'
```

- Only indicators that are **pure IP equality** become entries
  (`[ipv4-addr:value = '…']`, joined by `OR`); anything else (other objects,
  `AND`, ports, time qualifiers) is ignored, so a feed cannot widen what it
  matches. Revoked indicators and those past `valid_until` (OpenCTI's decay
  moves it) are left out; MISP attributes count only with `to_ids`.
- TAXII collections are read page by page (`more` / `next`) on each refresh.
- They are lists like any other: evidence by default, a feed set if you mark
  them `block_set: true` and promote them.
- **Sigma indicators** do not load on their own. `warden intel pull-rules
  opencti-c2 --out pulled.yaml` converts them into a draft pack in monitor
  mode (with the `rules import sigma` converter) for normal review; YARA
  indicators are counted and left for file scanning (v0.5).

**Telling your threat-intel platform what you saw.** `notifier.sighting`
(opt-in) sends a **sighting** for each incident at or above `min_severity`
(default high) whose key is a source address, and a **false-positive
sighting** when you reject a proposal or unban an address:

```yaml
notifiers:
  - module: notifier.sighting
    config: { target: misp, url: "https://misp.example", key_env: MISP_KEY }
  # or STIX 2.1 bundles, one per line, for OpenCTI's STIX import connector or
  # a TAXII pipeline:
  # - module: notifier.sighting
  #   config: { target: stix-file, path: /var/lib/warden/sightings.jsonl }
```

Only the address, the number of matching signals, first and last time and
the rule ids leave the host; never log lines, usernames, paths or hostnames.
Set `negative: false` to send no false-positive sightings. Other notifiers
never receive these reject / unban notices.

## YARA file scanning

`warden scan` matches files against the YARA rules in your rule packs and
reports webshells, packed PHP backdoors and miner configs it finds. It is
off until you list roots. It runs as a nightly one-shot job,
`warden-scan.service`, outside the daemon:

- as the `warden-scan` user, with no network (`PrivateNetwork=yes`,
  `IPAddressDeny=any`), `Nice=19`, `CPUQuota=25%`, `IOWeight=10` and
  `MemoryMax=768M`;
- it follows no symlinks, skips files over `scan.max_file_size`, gives each
  file `scan.file_timeout` and stops at `scan.budget`; the next run carries
  on from its cache;
- an mtime + hash cache (`/var/lib/warden-scan/cache.json`) means a night's
  run reads only new and changed files;
- it sends hits to the daemon over the ctl socket. That user may call
  nothing else there: no bans, no reloads, no reads.

```yaml
scan:
  roots: [/var/www, /tmp, /var/tmp, /dev/shm]
```

```bash
sudo systemctl enable --now warden-scan.timer
sudo systemctl start warden-scan.service      # a first run now
journalctl -u warden-scan -n 5
```

The job reads what `warden-scan` can read. A webroot owned by another group
needs that group added to the unit:

```bash
sudo systemctl edit warden-scan.service       # [Service] SupplementaryGroups=www-data
```

The daemon checks each hit: the rule must be a YARA rule it loaded and the
file must be under `scan.roots`. Each hit becomes an audit finding
(`yara:<rule>:<path>`, auditor `scan`) with the rule's author and licence
and the file's hash. A new or changed file also gives a `file.yara` event.
warden never quarantines or deletes a file.

The rules come from `yara:` sections in rule packs (see
[rules.md](rules.md#yara-rules)). The shipped `warden-webshells` pack
starts in monitor, so its findings are `info` until you promote it with
`warden ctl packs promote warden-webshells`. `warden scan /var/www/html`
runs the same match by hand and prints the hits, with no cache and nothing
sent. `warden rules check FILE` refuses a rule yargo can't run.

The `scan` health item warns when no results arrived for two days, when a
run ran out of budget, when hits were dropped or refused, and when a pack
did not run although `scan.yr` is set.

### The yr engine and the curated packs

Three more YARA packs ship in monitor, vendored from third-party rule sets
at pinned commits:

| Pack | From | Rules | Licence |
|---|---|---|---|
| `sigbase-webshells` | [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) | 68: PHP, ASP and JSP webshells (Arnim Rupp), Linux and script miners (Florian Roth) | Detection Rule License 1.1 |
| `rl-linux` | [reversinglabs/reversinglabs-yara-rules](https://github.com/reversinglabs/reversinglabs-yara-rules) | 22 Linux backdoors, trojans, ransomware and rootkits | MIT |
| `bartblaze-webshells` | [bartblaze/Yara-rules](https://github.com/bartblaze/Yara-rules) | 1: a webshell inside an image file | MIT |

Each finding names its rule's author and licence. These rules use YARA
features yargo lacks (the `math`, `hash` and `elf` modules, `uint32`, `at`,
`for` loops, hex jumps), so they run with `engine: yr`: the
[YARA-X](https://github.com/VirusTotal/yara-x) command-line tool,
BSD-3-Clause, which warden does not ship. Without it these packs are loaded
but not run: `warden scan` prints a warning for each, and the `scan` health
line lists them.

To run them, install `yr` from a YARA-X release, check it, and pin its
sha256:

```bash
# Example: YARA-X v1.23.0 for arm64 (use x86_64-unknown-linux-gnu on amd64).
curl -fLO https://github.com/VirusTotal/yara-x/releases/download/v1.23.0/yara-x-v1.23.0-aarch64-unknown-linux-gnu.tar.gz
sha256sum yara-x-v1.23.0-*.tar.gz   # compare with the digest on the release page
tar -xzf yara-x-v1.23.0-*.tar.gz yr
sudo install -D -m 0755 -o root -g root yr /usr/local/lib/warden/yr
sha256sum /usr/local/lib/warden/yr  # the value for scan.yr.sha256
```

```yaml
scan:
  roots: [/var/www, /tmp, /var/tmp, /dev/shm]
  yr:
    path: /usr/local/lib/warden/yr
    sha256: 66402b61f6a26d676b6b46bd86c2775b23f9ac47d0f1e64118575cdfd6c2c01a   # v1.23.0, linux arm64
```

yr compiles rule conditions to machine code, so the scan unit needs
executable memory:

```bash
sudo systemctl edit warden-scan.service    # [Service] MemoryDenyWriteExecute=no
```

Without that drop-in, yr fails ("unable to make memory executable") and
the `scan` health item warns. The unit keeps its other limits: no network,
its own user, CPU and IO quotas.

Each run, the job reads `scan.yr.path`, checks its sha256, and runs the copy
of the bytes it checked from `/var/lib/warden-scan/yr/`. A different sha256
means yr is not run at all: the yr packs are listed as not run and the
health item warns. The job compiles the yr packs with `yr compile` and
keeps the result next to the copy until yr or the packs change. It scans
in batches of 500 files with `yr scan --scan-list`; a batch also ends with
`scan.budget` (plus a minute). After yr
reads a file, the job checks that it is still the file it read and hashed;
if not, yr's hits for it are dropped and it is read again next run.

`warden rules check --yr /usr/local/lib/warden/yr FILE` compiles a pack's
yr rules the same way. Your own packs can use `engine: yr` too (see
[rules.md](rules.md#yara-rules)). Larger rule sets (YARA Forge, Elastic)
are not vendored; they are planned as signed feeds fetched at runtime (R10).

YARA rules can also come from drafts: the chat agent or the Rules page
drafts one rule. The nightly scan runs pending drafts over `scan.roots` as a
clean scan and shows on the draft how many files each would match. Approving
one writes a pack in monitor to `/var/lib/warden/packs.d/`, which warden
loads next to `rules.dirs`. See [rules.md](rules.md#yara-rules).

A new YARA pack is backtested before it alerts. Keep a known-clean copy of
what you scan, such as a pristine release of your CMS with the plugins you
run, outside `scan.roots`, readable by `warden-scan`:

```yaml
scan:
  roots: [/var/www, /tmp, /var/tmp, /dev/shm]
  clean_roots: [/srv/warden-clean/wordpress]   # e.g. unpacked wordpress-6.x.tar.gz
```

The nightly job scans the clean copies after the roots, within the same
budget. Their hits are never findings. The first scan after a pack loads
records its backtest: its hits on the clean copies, and on files unchanged
since the scan before. The pack card on the Rules page shows them, and
`warden scan --submit` prints the clean copies' count. See
[rules.md](rules.md#yara-rules).

To scan files as they are written, not only at night, watch the upload and
tmp dirs with `source.fswatch` (inotify; Linux). The daemon only sees the
names; it never opens the files. It queues each path under `scan.roots`, and
`warden-scan-queue.service` takes up to 100 of them each minute and scans
just those, as the same `warden-scan` user with the same limits. Their
findings replace those for the same files in the last nightly run. A queue
run never waits for the nightly scan: while that holds the cache, the paths
stay queued.

```yaml
sources:
  - name: uploads
    module: source.fswatch
    config: { paths: [/var/www/html/wp-content/uploads, /tmp, /dev/shm] }   # recursive by default; max_watches: 4096
parsers:
  - module: parser.fswatch
```

```bash
sudo systemctl enable --now warden-scan-queue.timer
```

The `scan` health item warns when written files wait more than 10 minutes,
which means the timer isn't running. The daemon's user must be able to list
the watched dirs.

To act on what a scan finds, add `detector.filetraffic`. A request for a
flagged file, and a POST to an upload endpoint followed by a flagged file
in an upload dir, become critical incidents keyed on the requester, with a
ban proposal. The detector starts in monitor (dry runs). See
[rules.md](rules.md#files--traffic).

```yaml
detectors:
  - module: detector.filetraffic   # mode: monitor by default
```

## Feed sets: dropping whole lists

A list in `enricher.iplist` can also be dropped in the firewall before any of
its addresses does anything on this host ([ADR 0007](adr/0007-feed-derived-blocking.md)).
Mark it with `block_set: true`:

```yaml
- module: enricher.iplist
  config:
    lists:
      - spamhaus-drop
      - { name: feodo, block_set: true }
```

- **It starts in monitor mode.** Nothing is dropped. `warden ctl feeds` and the
  Rules page show how many of its prefixes would be dropped and how many stored
  events of the last 24 hours came from them.
- **You promote it.** `warden ctl feeds promote feodo` (or the Rules page). The
  enforcer then drops the list's addresses in `table inet warden`, sets
  `feeds4` / `feeds6`, and every new download replaces the set in one atomic
  step. `warden ctl feeds demote feodo` removes it. The promotion is kept for
  the list's name and URL; a different URL starts in monitor again. The chat
  agent and the analyst cannot promote feeds.
- **What is never dropped.** Ranges overlapping `never_touch` and the bundled
  warninglists (CDNs, crawlers, research scanners) are cut out first, in the
  daemon and again in the enforcer, which refuses a set that overlaps its own
  `never_touch`.
- **Expiry.** A set lives three refresh intervals and is renewed on each
  download. A list that stops updating expires; the enforcer removes it even
  if the daemon is down.
- **Caps** come from the enforcer's config, so a poisoned feed or a compromised
  daemon can block at most this much:

  ```yaml
  enforcer:
    feeds: { max_sets: 8, max_prefixes_per_set: 100000, max_prefixes: 200000 }
  ```

Global `policy.mode: dryrun` records promoted feeds as dry-run too.

## Integrations: SOAR, EDR and SIEM with scoped keys

Other systems talk to warden on their own listener with **integration keys**,
never with the dashboard token ([ADR 0008](adr/0008-deployment-model-and-integrations.md)):

```yaml
integrations:
  listen: 127.0.0.1:8085          # off when empty; off loopback it needs:
  # tls_cert: /etc/warden/tls/cert.pem
  # tls_key:  /etc/warden/tls/key.pem
```

Create a key per system with only the scopes it needs. The secret is printed
once; warden stores only its hash. Revoking takes effect at once, and a name is
never reused:

```bash
warden ctl keys create soar-playbooks --scope proposals:write
warden ctl keys create crowdstrike    --scope findings:write
warden ctl keys                       # scopes, uses, last use
warden ctl keys revoke soar-playbooks
```

The dashboard's System page does the same.

| Scope | Allows | Endpoint |
|---|---|---|
| `proposals:write` | a SOAR or script proposes `block_ip` | `POST /v1/proposals` `{"kind":"block_ip","target":"198.51.100.7","ttl":"24h","reason":"…"}` |
| `findings:write` | an EDR or SIEM reports an alert; it becomes an event of kind `integration.finding` (fields `title`, `severity`, `host`, `ref`, `src_ip`, `user`) that rules can match and the analyst sees, never a verdict on its own | `POST /v1/findings` `{"title":"…","severity":"high","src_ip":"…"}` |
| `decisions:read` | proxy bouncers read the bans in force | `GET /v1/decisions/stream`, `GET /v1/decisions?ip=` |

Send the key as `X-Api-Key: wk_…` or `Authorization: Bearer wk_…`. Each key
is rate limited (a burst of 30 requests, then 5 a second; `429` beyond that),
bodies are capped at 64 KiB, every use is recorded and logged, and **no key can approve,
unban, allowlist, change config or touch rules**.

**Blocking in your proxy.** The decisions stream speaks the part of
CrowdSec's Local API v1 that bouncers use, so the existing open-source
bouncers for nginx, Traefik, Caddy, HAProxy or Cloudflare work unchanged
(this is wire compatibility only; warden is not CrowdSec). Point the bouncer's
API URL at `integrations.listen` and give it a `decisions:read` key:

```yaml
# e.g. /etc/crowdsec/bouncers/crowdsec-nginx-bouncer.conf
API_URL=http://127.0.0.1:8085
API_KEY=wk_…
MODE=stream
```

It serves the IP bans in force (`Ip`) and promoted feed sets (`Range`, one
per prefix), with the time left; never pending or dry-run decisions, and never
feeds whose terms forbid passing them on (`no_redistribute`, set for
`abuseipdb`). After a warden restart a bouncer gets the full set again as
new; bans removed while warden was down run out on their own duration.

A SOAR proposal (`soar:<key>`) goes through policy like any other
(never_touch, TTL caps, the rate limit) and **waits for approval** unless a
policy rule names it. A catch-all rule or the default never makes it
automatic:

```yaml
policy:
  rules:
    - match: { kind: block_ip, by: "soar:soar-playbooks", max_ttl: 24h }
      decide: auto
```

## warden-hub: one view of several hosts

`warden hub serve` (the same binary) collects one customer's hosts'
incidents and actions, pushed with the `exporter.http` they already have,
and shows them through a small fleet API. It runs as its own unprivileged
user (`warden-hub`), keeps its own `hub.db`, sends nothing off its host and
has no privilege on the hosts ([ADR 0013](adr/0013-thin-hub.md)).

On the hub machine:

```bash
sudo install -m 0644 /usr/share/doc/warden/hub.example.yaml /etc/warden/hub.yaml   # edit customer, listen, TLS
echo "WARDEN_HUB_TOKEN=$(openssl rand -hex 24)" | sudo tee /etc/warden/hub.env >/dev/null; sudo chmod 600 /etc/warden/hub.env
sudo systemctl enable --now warden-hub          # creates /var/lib/warden-hub
sudo -u warden-hub warden hub key add web1     # prints the key once; repeat per host
```

It listens on `127.0.0.1:9480`; any other address needs `tls_cert` and
`tls_key`, since host keys travel in headers. On each host, put the key in
`/etc/warden/warden.env` as `WARDEN_HUB_KEY=...` and add:

```yaml
exporters:
  - module: exporter.http
    config: { url: https://hub.example.net:9480/hub/v1/ingest, token_env: WARDEN_HUB_KEY }
    # with a hub certificate your own CA signed: ca_file: /etc/warden/hub-ca.pem
```

`ca_file` pins the CA: the exporter then trusts only certificates it
signed, not the system roots.

What the hub keeps and enforces:

- The key decides the host: a record naming another host is stored under
  the key's own. `warden hub key list` and `key revoke HOST` manage keys;
  a revoked host's data stays.
- Only incident and action records are kept (findings and the rest are
  counted and dropped). Each record is stored once, so the outbox's retries
  change nothing. Bodies are capped at 4 MiB, lines at 64 KiB, and each
  key at 120 requests a minute.
- Exported actions carry `approved_by` and `approved_at` when an operator
  approved them.

The fleet API, with `Authorization: Bearer <WARDEN_HUB_TOKEN>`:
`GET /hub/v1/hosts` (each host with first and last seen and its open
incidents), `GET /hub/v1/incidents[?host=web1&limit=500]` (newest first, at
most 1,000; `more` says whether the list was cut), `GET /hub/v1/bans`
(applied `block_ip` actions still in force, from every host; a host key
with the `bans:read` scope may read it too) and `GET /metrics`. An address
that fails authentication 30 times in a minute is refused for the rest of
it. Record ids are kept for a week for deduplication.

### Shared bans

A ban an operator approves on one host can be offered on the customer's
other hosts. The host's key needs the `bans:read` scope, which
`warden hub key add` gives by default with `ingest`
(`--scopes ingest` leaves it out). On the host, add:

```yaml
hub:
  url: https://hub.example.net:9480   # empty (the default) turns this off
  # token_env: WARDEN_HUB_KEY          # this host's key, in warden.env
  # pull_every: 1m                     # at least 10s
  # ca_file: /etc/warden/hub-ca.pem
```

Every minute the host asks the hub (`GET /hub/v1/bans/stream`) what is new.
What it gets and does:

- Only bans an operator approved are shared: a ban a rule applied on its
  own is not, so one brute force doesn't become a question on every host.
  A ban that itself came from the hub is never shared again, and a host
  never gets its own back.
- Each one becomes a `block_ip` proposal `by: hub:<origin>`, with the reason
  "approved on <origin> by <who>" and the time left at the origin, capped
  by this host's `max_ttl`. Policy always asks for it, whatever your rules
  say. never_touch refuses it, as do an invalid address, a ban already run
  out, a target this host already has pending or banned, and an offer you
  already rejected here while it lasts.
- A pending hub proposal does not hold the address: if it attacks this host
  too, this host's own rules decide at once.
- An unban or expiry at the origin withdraws the proposal while it is still
  pending, as does a ban this host makes itself on the same address. One
  you approved stays until its own TTL; unban it here. The TTL is not
  escalated for repeat offenders: it is the time left at the origin.
- At most 100 hub proposals wait at once; the rest are dropped and counted.
- The pull sends this host's key and nothing else. `warden doctor` prints a
  `sends hub` line with the URL, and `warden ctl health` shows `hub`: `ok`,
  or `warn` after 10 minutes of failed pulls.

### The fleet dashboard

A hub built with the dashboard (the release packages are) serves it on its
own address, `http://127.0.0.1:9480/` by default. Log in with
`WARDEN_HUB_TOKEN` (at least 16 characters; with a shorter one the hub logs
a warning and serves only the API). It shows one page, the fleet, and
nothing else:

- each host with when it last pushed (`quiet` after 15 minutes), its open
  incidents, its bans in force, and the shared bans waiting there for its
  operator, from which host;
- hosts with shared bans waiting come first, then those with the most open
  incidents.

It is read only: approve, reject and unban on each host's own dashboard.
To link each host to its dashboard, add its URL to `hub.yaml`:

```yaml
dashboards:
  web1: https://web1.example.net:9478
```

The same view is `GET /hub/v1/fleet` with the operator token.

## Sending warden's conclusions to a SIEM

Exporters ship **incidents, actions and audit findings** (not raw log lines)
as [OCSF](https://schema.ocsf.io) 1.3 records: incidents as Detection Finding
(2004), blocks and other actions as Network Remediation Activity (7003, with
the status and the policy's reason), audit findings that appear or are
resolved as Compliance Finding (2003). Each record carries a stable id; the
engine keeps a cursor per exporter in the store and moves it only after a
batch is delivered, so a SIEM outage delays exports (retried with backoff up
to 5 minutes) without losing them for a week and never slows detection.
`warden ctl health` warns while an exporter keeps failing.

```yaml
exporters:
  - module: exporter.otlp                  # OpenTelemetry collector (OTLP/HTTP)
    config: { endpoint: "http://127.0.0.1:4318/v1/logs" }
  - module: exporter.http                  # Splunk HTTP Event Collector
    config: { url: "https://splunk:8088/services/collector/event", format: splunk_hec, token_env: SPLUNK_HEC_TOKEN }
  - module: exporter.http                  # Elasticsearch bulk API (OCSF plus ECS fields)
    name: elastic
    config: { url: "https://es:9200/_bulk", format: elastic_bulk, index: warden-ocsf, token_env: ES_API_KEY, auth_scheme: ApiKey }
  - module: exporter.syslog                # RFC 5424, JSON or CEF
    config: { address: "siem:514", network: tcp, format: cef }
```

`exporter.http` also sends plain JSON lines (`format: json_lines`) to any
HTTP endpoint, such as a Microsoft Sentinel data collection endpoint behind a
collector.

## Rule packs

New detection can ship as a file instead of a release. A rule pack is one
YAML file with a `pack:` header (id, version, description, references, mode,
optional expiry) plus sections: `threshold:` rules, `pathprobe:` patterns and
`ua_classes:` (User-Agent classes that come before the built-in ones, for
example your own monitoring); see
[packs/examples/example-cms-cve.yaml](../packs/examples/example-cms-cve.yaml).
A key no engine knows is refused as an unknown section.

```bash
sudo install -d -m 0755 /etc/warden/rules.d
sudo install -m 0644 my-pack.yaml /etc/warden/rules.d/
warden rules list                       # packs, versions, modes, and why one failed
warden rules test --repeat 3 '<a log line>'   # what the pack's rules do with it
```

- Each pack is checked on its own: a syntax error, an unknown field or a rule
  id that is already in use fails that pack only, and the others still load.
- A pack starts in **monitor** mode: it decides as if enforcing but only
  records dry-run decisions (`warden ctl actions --status dryrun`). Its
  incidents are recorded but send no alerts and are not sent to the
  analyst until the pack is promoted.
- When a pack loads (or its file changes), warden **backtests** it against
  the last 7 days of stored events and shows on the dashboard's Rules page
  what it would have blocked, for how many sources, and whether it would have
  hit never-touch addresses (a sign it is too broad).
- **Promote** a pack to enforce on the Rules page (or `curl -X POST
  --unix-socket /run/wardend/ctl.sock http://w/v1/packs/<id>/promote`). The
  promotion holds for that pack version; a new version starts in its declared
  mode again. Writing `mode: enforce` in a pack you put in `rules.dirs` works
  too. The chat agent can draft rules but cannot promote packs.
- **Shipped packs** live in `/usr/share/warden/packs` (replaced on upgrade);
  `warden init` adds that directory to `rules.dirs`. Today it holds
  `nuclei-cves`: the literal paths of about 3,000 Nuclei CVE templates, each
  labelled with its CVE ids. A probe scores like any path probe (weight 3 for
  templates tagged KEV), and `nuclei-cves-cve-probe-answered` (critical)
  fires when the server answers such a path with 2xx, meaning this host may
  run the vulnerable software. It ships in monitor mode: look at what it would
  have done on the Rules page, then promote it. Regenerate it from a newer
  templates release with `warden packs gen nuclei` (see the rules reference).
- Before deploying a pack, check it against what this server has seen:
  `warden rules test --pack my-pack.yaml --since 7d`.
- Packs past their `expires` date stop loading.
- Changes are picked up **without a restart**: warden watches the rules
  directories, and `systemctl reload warden` or `warden ctl rules reload` reload
  on demand. A reload is all or nothing: if any pack is broken, the running set
  stays and the error shows in `warden ctl rules reloads` and on the dashboard's
  Rules page. Rules whose definition didn't change keep their counters.
- The built-in path-probe patterns and User-Agent classes are packs too
  (`warden rules list` shows them as data for their modules).

## Going to enforce mode

After a few days in dry-run, review `warden ctl actions --status dryrun`. If nothing there would have hurt you, set `policy.mode: enforce` and `systemctl reload warden` (SIGHUP reloads policy).

Attackers seen during dry-run are banned at their next detection, starting at the first escalation step (dry-run decisions don't count as prior offenses once you enforce).

Test what a rule would do with a real line before relying on it:

```bash
warden rules test --repeat 5 'Nov 18 10:00:01 web1 sshd[1]: Failed password for root from 198.51.100.23 port 4 ssh2'
```

## Changing configuration

| Change | Apply with |
|---|---|
| `policy` (mode, rules, escalation, rate limit) | `systemctl reload warden` (also reloads rule packs) |
| `policy.never_touch` / `policy.max_ttl` | `systemctl reload warden warden-enforcer` (both check the list) |
| GeoIP database files | nothing: reloaded automatically within 5 minutes |
| rule packs in `rules.dirs` | nothing: reloaded on file change (or `warden ctl rules reload`) |
| anything else (sources, enrichers, `rule_files`, analyst, notifiers) | `systemctl restart warden` |
| `conf.d/*.yaml` and `profiles:` | as for the keys they set; check the result with `warden config explain` |
| `integrations` (listener, TLS), `trusted_proxies` | `systemctl restart warden` |
| feed promotion | nothing: `warden ctl feeds promote\|demote NAME` |
| integration keys | nothing: `warden ctl keys create\|revoke` |
| actuators, `enforcer.feeds` caps | `systemctl restart warden-enforcer` |

**Find out which address your own machines appear as** before adding them to `never_touch`: check the web server or `journalctl -u ssh` for your own requests. Behind NAT, VPNs or VM networking it is often not the address you expect.

## Recovering from a mistake

Bans always expire on their own (kernel set timeouts). To clear everything immediately:

```bash
sudo nft delete table inet warden && sudo systemctl restart warden-enforcer
```

Note that the daemon re-pushes active bans on restart; use `warden ctl unban <ip>` to drop them from the database too.
