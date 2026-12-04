# RareCloud pilot runbook

warden is an independent project, not affiliated with RareCloud.

How to install warden on RareCloud servers for the pilot, what to measure,
and how to back out. The kit is in `deploy/rarecloud/`. It is built from
RareCloud's public documentation and tested on the local VM lab
(`make vm-lab-kit`); nothing in it has run on RareCloud yet.

For warden on [vps-apps](https://github.com/RareCloudio/vps-apps) servers
see [vps-apps servers](#vps-apps-servers) below and the
[plan](rarecloud-plan.md). The open-source and premium tiers are in
[rarecloud-integration.md](rarecloud-integration.md) (notes).

warden is installed in **dry-run** everywhere. It records what it would
block and blocks nothing until an operator switches `policy.mode` to
`enforce` on a host.

## Install paths

| Product | Path | File |
|---|---|---|
| Cloud VM | `userData` at create, run once by cloud-init | `warden-bootstrap.sh` (a `#!` script) or `cloud-init.yaml` (to combine with other cloud-config) |
| Cloud VM with Terraform | `rarecloud_server.user_data` | `terraform/` |
| Linux VPS (Virtualizor) | a recipe: Recipes > Add Recipe, shell `sh`, paste the script | `warden-bootstrap.sh` |
| Linux VPS from an image | the snapshot recipe below | `warden reset --for-image` |
| Any server over SSH | `curl -fsSL .../install.sh \| sudo WARDEN_NEVER_TOUCH=... sh` | `scripts/install.sh` |

Fill in the settings block at the top of `warden-bootstrap.sh` (or the
`export` lines in `cloud-init.yaml`), nothing else:

| Setting | What it does |
|---|---|
| `WARDEN_NEVER_TOUCH` | **Required in practice.** Ranges warden must never ban: RareCloud's management and monitoring ranges, your bastions and office. Nobody is logged in at first boot, so init cannot find your session the way it does over SSH. |
| `WARDEN_VERSION`, `WARDEN_INSTALLER_SHA256` | Pin the release and its `install.sh` for a fleet. Empty installs the latest. |
| `WARDEN_ANTHROPIC_API_KEY` | Optional. The LLM analyst's key, written to `/etc/warden/warden.env` (mode 0600). See [the key](#the-anthropic-key). |
| `WARDEN_ANALYST` | `off` writes the analyst off. Empty leaves it on and idle until a key is set ([ADR 0011](adr/0011-outbound-data.md)). |
| `WARDEN_WEBHOOK_URL` | Optional alerts webhook. Not set by default (operator, 2026-11-19). |
| `WARDEN_BASE_URL` | Optional mirror that holds `install.sh`, the packages and `checksums.txt` (needs `WARDEN_VERSION`). |
| `WARDEN_REPO` | GitHub `owner/name` to install from. |

The script logs to `/var/log/warden-install.log`, waits up to 5 minutes for
the network and up to 10 minutes for the package lock, and does nothing if
warden is already installed. A failed install is also in the journal
(`journalctl -t warden-bootstrap`). It saves the
non-secret settings to `/etc/warden/init.env` for clones.

### RareCloud's management ranges

Not known yet: they are asked for when there is RareCloud access (D11).
Until then the kit leaves `WARDEN_NEVER_TOUCH` empty, and you must fill it
in. warden also never bans private ranges, the metadata address, the
server's own addresses and its gateways, which init seeds on every host.

### vps-apps servers

A [vps-apps](https://github.com/RareCloudio/vps-apps) order runs its own
recipe, one fixed recipe per app. No endpoint appends warden's tail to it,
and none will be built (a vps-apps maintainer on
[vps-apps#12](https://github.com/RareCloudio/vps-apps/issues/12),
2026-12-04). Orders will get warden from vps-apps itself, through an
opt-in `--with warden` step
([Z8](rarecloud-plan.md#z8-opt-in---with-warden-in-vps-apps-their-repo-v06)).
Until Z8 ships, install warden over SSH once the app is ready (below).

To test the kit's wait, append `warden-vpsapps-tail.sh` by hand to a test
recipe ([Z1](rarecloud-plan.md#z1-vps-apps-hosts-ssh-side),
[the recipe tail](install.md#vps-apps-servers-the-recipe-tail)). On a
host with the tail, check:

- `/var/log/warden-install.log` shows the wait, `vps-apps is ready`, the
  install and `removed the warden kit`. `systemctl status warden-kit.timer`
  finds no unit.
- `sudo warden doctor` names fail2ban and its ban time, `inet vps_apps`
  under other nftables tables, and warns about `10-vps-apps.conf` if it
  sets a key harden manages. A `docker mask` warning means: restart warden.

On any other vps-apps server, install warden over SSH once the app is up:

1. Wait until `rc status` says `ready`, or
   `http://<ip>/.well-known/rarecloud-app-status` does.
2. Install from your own SSH session, so init adds your address to
   never-touch along with the ranges you pass:
   `curl -fsSL .../install.sh | sudo WARDEN_NEVER_TOUCH=... sh`.
3. Leave fail2ban on. vps-apps sets an sshd jail at 5 failures in 10
   minutes, the same numbers as warden's `ssh-bruteforce`. The two count
   different lines: fail2ban also counts `Invalid user` lines, and warden
   has separate rules for invalid-user sprays and pre-auth churn. So in
   dry-run, warden's "would block" list and fail2ban's bans overlap but are
   not the same. Compare them address by address.
4. If Docker was installed after warden started, run
   `systemctl restart warden`. Otherwise the daemon's block on Docker's
   files is not applied until the next restart.

What to know:

- warden reads SSH on these servers, not web traffic. vps-apps' Caddy writes
  no access log yet (see the [plan](rarecloud-plan.md)).
- warden's ban table works alongside the `vps_apps` firewall table and also
  covers ports that Docker publishes.
- vps-apps keeps password login on when root has no SSH key. Before you move
  SSH rules to enforce, run `warden doctor` while the customer is logged in
  from their usual address. doctor doesn't add the address: if it warns that
  the address is not in never_touch, add it to `policy.never_touch` and run
  `systemctl reload warden warden-enforcer`, so a mistyped password doesn't
  ban them.
- `/etc/ssh/sshd_config.d/10-vps-apps.conf` is read before warden's
  `10-warden.conf`, and sshd keeps the first value it reads. So
  `warden harden apply` skips settings that vps-apps' file already sets;
  `warden harden plan` lists them as `overridden`.

### The Anthropic key

RareCloud's API does not store user-data, but the provider documents two
places where it is still visible:

- any process on the VM can read it from the metadata service;
- Terraform keeps `user_data` in its state file as plain text.

So a key in user-data is readable by everything on that server and by
whoever holds the state. On a pilot host you own that may be acceptable.
Otherwise leave `WARDEN_ANTHROPIC_API_KEY` empty and copy the key in
afterwards:

```bash
ssh root@HOST 'umask 077; echo ANTHROPIC_API_KEY=sk-ant-... >> /etc/warden/warden.env; systemctl restart warden'
```

Without a key the analyst sends nothing, and `warden doctor` says so.

## Terraform

`deploy/rarecloud/terraform/` creates one Cloud VM with the bootstrap as
user-data and a firewall that keeps the default 22/80/443 rules. It is
written for provider `RareCloudio/rarecloud` 0.6.0 (checked 2026-11-19).

```bash
cd deploy/rarecloud/terraform
export RARECLOUD_TOKEN=...
terraform init
terraform apply -var 'ssh_public_key=ssh-ed25519 AAAA...' -var 'never_touch=203.0.113.0/24'
```

`terraform validate` passes; `apply` has not run yet. The firewall and
warden do not conflict: the firewall is a static allow list at the
provider's edge, and warden adds expiring bans on the host.

## Snapshot recipe (VPS images)

To make an image that each clone sets up for itself:

```bash
# on a server installed with the kit
systemctl stop warden warden-enforcer
warden reset --for-image
cloud-init clean --logs        # if the image uses cloud-init
poweroff                       # then take the snapshot in the panel
```

`warden reset --for-image` removes what belongs to this server: the store,
the host id, `warden.yaml` and its backups (the never-touch list seeded
with this server's addresses is in it) and the dashboard token. It keeps
`conf.d/`, `rules.d/`, approved drafts, `init.env`, the rest of
`warden.env` and downloaded intel and GeoIP data. It enables
`warden-firstboot.service`.

On a clone's first boot `warden-firstboot.service` sees there is no config
and runs `warden init --write` with the settings in `/etc/warden/init.env`,
before the two services start, then disables itself. The daemon then makes
a new host id. `warden doctor` and `warden ctl health` show it.

## Pilot timeline

Targets to agree with RareCloud, not promises. On hold until there is
RareCloud access.

1. **Week 0:** the lab is green on Debian 12, Ubuntu 22.04 and 24.04
   (`make vm-lab-matrix`, `make vm-lab-kit`), and the 12-hour lab soak
   (`scripts/lab-soak.sh 12h`) shows flat memory and no drops.
2. **Week 1:** install on a few Cloud VMs and VPSs in dry-run.
3. **Week 2:** review the dry-run decisions with RareCloud
   (`warden ctl actions --status dryrun`), then switch the SSH rules to
   enforce on agreed hosts. Watch for false positives and lockouts. The
   target is zero.
4. **Weeks 2 to 3:** Helm on a test Managed Kubernetes cluster in dry-run.

## What to measure

| What | How | Target |
|---|---|---|
| Create to doctor green | the time the VM is created until `warden doctor` exits 0 | under 2 minutes, no manual edits (the lab: see the PR for D5) |
| Memory and CPU | `ps -C warden -o rss,%cpu`, or the soak CSV | flat over 12 hours |
| Store size | `du -k /var/lib/warden/warden.db*`, the `store` health item | bounded by retention |
| Drops | `warden_records_dropped_total`, `warden_store_events_dropped_total` | 0 |
| Unparsed lines | `warden_records_unparsed_total` | low and explained |
| What would be banned | `warden ctl actions --status dryrun` | reviewed with RareCloud |
| False positives, lockouts | rejected proposals, support tickets | 0 |

`scripts/lab-soak.sh [DURATION] [CSV]` samples the same numbers on the lab
VM every 5 minutes while it replays the traffic corpus and runs SSH brute
forces, with the SSH rules on enforce (web rules stay dry-run) and events,
incidents and actions kept for `SOAK_RETENTION` (default 30m). It also counts
bans, bans inside never_touch (must stay 0) and never_touch refusals, and
fails at the end if a ban landed inside never_touch, nothing was banned, or
the store kept events past its window. It changes `/etc/warden/warden.yaml`
on the lab VM for the run and puts it back after.

### Provisional `MemoryMax`

From the 2-hour lab soak on 2026-11-19 (debian-12, arm64, 2 vCPU, 2 GiB,
SSH rules on enforce, the corpus at about 20 lines a second and an SSH brute
force every 5 seconds): the daemon peaked at 61.9 MiB RSS and stayed flat
(57.5 to 61.9 MiB over the run); daemon and enforcer together peaked at
89.7 MiB. The provisional limit for `warden.service` is **`MemoryMax=256M`**,
four times the daemon's peak. It is not in the shipped unit yet: D11 sets the
real value from the smallest RareCloud plan and a 12-hour soak. The enforcer
unit already has `MemoryMax=512M`.

## Rollback

```bash
apt remove warden      # stops and removes the services and the binary;
                       # keeps /etc/warden and /var/lib/warden
apt purge warden       # also deletes them and the inet warden nftables table
```

Bans already in the kernel expire on their own. The provider firewall is
never touched. On RPM hosts `dnf remove warden`, then
`rm -rf /etc/warden /var/lib/warden` by hand.
