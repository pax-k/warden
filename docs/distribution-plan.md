# Plan: installing warden on Linux, in Docker and in Kubernetes

Status: D1 and D2 shipped in v0.3.0 (2026-11-18), with the first-boot bootstrap from
D5 (cloud-init and Virtualizor recipes); the rest proposed. Phases are marked D0…D5. They pull part of R6
(`warden init`, v0.4) and R7 (container logs, v0.5) forward and use X1 (the
decisions stream, [ADR 0008](adr/0008-deployment-model-and-integrations.md)).
The first pilot is [RareCloud](https://rarecloud.io). Facts about RareCloud
were taken from its site and `llms.txt` on 2026-11-18; check them with RareCloud
before relying on them.

## Question

Today an install is the eight manual steps in [install.md](install.md): build
or download, create a user, copy files, edit YAML, start two units. That works
for the author. It doesn't work for an operator who wants warden running in two
minutes on a fresh VM, in a Docker host, or across a Kubernetes cluster. And it
doesn't work for a hosting provider rolling it out to many machines without
anyone editing YAML.

What should the install be on each target, and what must stay the same on all
of them?

## Short answer

| Target | How it installs | Enforces with | Phase |
|---|---|---|---|
| Linux host (VM, VPS, bare metal) | `.deb` / `.rpm`, or `install.sh` which picks one; `warden init` writes the config | nftables via the enforcer | D1, D2 |
| Cloud VM at create time | cloud-init `#cloud-config` that runs the same installer | nftables | D1, D5 |
| Docker host | `ghcr.io/pax-k/warden` image, compose file from `warden init --target docker` | nftables in the host namespace | D3 |
| Kubernetes | Helm chart: a DaemonSet with the daemon and enforcer as two containers | node nftables, or the ingress via the decisions stream | D4 |
| RareCloud pilot | cloud-init + Terraform for Cloud VMs, the one-liner for legacy VPS, Helm for Managed Kubernetes | as above | D5 |

These stay the same everywhere:

1. **One binary, two processes** (ADR 0002). In containers the enforcer and the
   daemon are separate containers sharing only the socket volume. They never
   merge into one root container.
2. **Starts in dry-run, always.** No installer, package, image or chart turns
   on enforcement. The operator switches to enforce, as now.
3. **No lockout by default.** `warden init` puts the installing session's own
   address, the default gateway, the cloud metadata address and (in
   Kubernetes) the node, pod and service ranges into `never_touch` before
   anything starts.
4. **Every path ends with `warden doctor`.** It runs the same checks on every
   target and exits non-zero when something is wrong, so cloud-init,
   Terraform and Helm tests can fail loudly.
5. **Verifiable.** Releases are checksummed and signed. Packages are the
   first-class path. `curl | sh` is offered but never required, and the script
   is short enough to read.

## Where we are

- goreleaser builds `linux/amd64` and `linux/arm64` tarballs with the UI,
  units, docs and rules (`.goreleaser.yaml`). There are no packages, no image
  and no signatures.
- The units hard-code `/usr/local/bin/warden` and `/etc/warden/warden.yaml`.
- `source.file` takes one fixed `path`, so there are no globs, and it can't decode Docker or CRI
  log lines.
- `source.journald` runs `journalctl`, so any image needs that binary.
- Auditors read host paths directly. `auditor.listeners` has `proc_root`, and
  the others assume they run on the host.
- `make vm-lab` tests an install on Debian 12 under real systemd
  ([vm-lab.md](vm-lab.md)).

## D0: Test matrix first

The installers are only as good as the distros they're tested on. Before
writing them, widen the lab:

- `scripts/vm-lab.sh` takes `WARDEN_VM_DISTRO=debian-12|ubuntu-24.04|rocky-9`
  with one Lima template each. These match RareCloud's curated images, which
  are `ubuntu-24.04`, `ubuntu-22.04`, `debian-12`, `rocky-9`, `almalinux-9`
  and `centos-stream-9`.
- **What differs on RHEL-family:** sshd logs go to `/var/log/secure`, not
  `auth.log`. The `adm` group doesn't exist, so the log group is `root` and the
  service needs `wheel` or an ACL. SELinux is enforcing. And `nftables` is
  there, but `firewalld` also owns a table.
- **CI:** run the guest install and smoke scripts in a systemd container for
  each distro on every release tag. They already pass there. Lima stays for
  local runs, where the hardening checks matter.
- G10 (#133, [extensibility map](extensibility-map.md#g10-one-source-for-release-facts))
  goes with D0: one architecture list for goreleaser, the Makefile and
  install.sh, `WARDEN_REPO` in install.sh, and actions pinned by SHA.

## D1: Packages, signed releases, `install.sh` ✅

**Packages** (goreleaser `nfpms`): `.deb` and `.rpm` for amd64 and arm64.

- Binary in `/usr/bin/warden` and units in `/usr/lib/systemd/system/`. The
  units are generated at build with the right paths, and the tarball keeps
  `/usr/local/bin` for manual installs.
- `/etc/warden/warden.yaml` is not in the package at all. postinst writes it
  once with `warden init`, so upgrades never touch it and dpkg never prompts
  about it. (A generated file can't be a conffile.) The example config goes to
  `/usr/share/doc/warden/`. `rules/` goes to `/usr/share/warden/rules`, which
  upgrades replace. Operator packs stay in `/etc/warden/rules.d`.
- **postinst:** create the `warden` user. If there is no config, run
  `warden init --non-interactive` (D2). Enable the units, start them in
  dry-run, run `warden doctor` and print its summary.
- **prerm / postrm:** stop and disable. `purge` removes `/var/lib/warden` and
  the `inet warden` table. A plain remove keeps the state.
- **Repositories:** GitHub Releases first. An apt/yum repo comes later, and
  could be hosted on S3-compatible object storage, RareCloud's included.

**Signed releases:**

- Sign `checksums.txt` with cosign (keyless, via the GitHub Actions OIDC
  identity) and publish the bundle.
- Add an SBOM per archive (goreleaser `sboms`).
- Document a two-line verification in install.md.

**`scripts/install.sh`** (POSIX sh, under ~200 lines, no other dependencies
than `curl` or `wget`, `tar` and `sha256sum`):

```bash
curl -fsSL https://github.com/pax-k/warden/releases/latest/download/install.sh | sudo sh
```

1. Detect the arch, the distro and the package manager. Use `.deb` on
   Debian/Ubuntu, `.rpm` on RHEL-family, and the tarball otherwise.
2. Download the package and `checksums.txt` for `WARDEN_VERSION` (default:
   latest) and check the checksum. If `cosign` is present, also check the
   signature. If it isn't, say the signature was not checked.
3. Install the package. The postinst runs `warden init` and `warden doctor`.
4. Print the essentials: dry-run is on, how to watch, how to open the
   dashboard through an SSH tunnel, and how to switch to enforce.

It is driven by environment variables so it works unattended (cloud-init,
Ansible): `WARDEN_VERSION`, `WARDEN_NEVER_TOUCH` (comma-separated, added to
what init detects), `WARDEN_WEBHOOK_URL`, `WARDEN_WEB=1` (enables the
dashboard and prints a generated token once), `WARDEN_NO_START=1`. It also
takes `--uninstall`.

No flag turns on enforce mode. A fleet operator who wants it changes the
config afterwards, deliberately.

## D2: `warden init` and `warden doctor` ✅

This is the part that makes the install effortless: nobody edits YAML to get a
working, safe config.

**`warden init`** is a scoped version of R6. It fingerprints the host and writes
`/etc/warden/warden.yaml`.

- **Log sources:**
  - `/var/log/auth.log` if it exists, else `/var/log/secure`, else
    `source.journald` with sshd identifiers.
  - nginx or Apache access logs if they exist.
  - Docker container logs (D3) if Docker is running.
- **Never-touch, seeded automatically:**
  - the address in `$SSH_CLIENT` / `$SSH_CONNECTION` (the person installing)
    and the logged-in users from `who`;
  - the default gateway, `169.254.169.254`, the host's own addresses, and the
    RFC 1918 ranges as now;
  - anything in `WARDEN_NEVER_TOUCH`.

  Every seeded entry carries a comment saying why it is there.
- **Listener audit:** the expected ports are set from what is listening right
  now. A fresh host's own services aren't findings.
- **Policy:** `mode: dryrun`, always.
- **Flags:** `--print` (stdout only), `--target host|docker|kubernetes`,
  `--force` to overwrite. Without `--force`, init never overwrites an existing
  config.
- **`warden config explain`** (R6) stays in v0.4. init writes comments
  instead.

**`warden doctor`** checks and prints one line each, exiting 1 on any failure
(warnings don't fail):

| Check | Fails when |
|---|---|
| kernel nftables | `nf_tables` not available, or the enforcer cannot create `inet warden` |
| enforcer | not running, socket missing, or socket not reachable by the daemon user |
| daemon | not running or `ctl health` unhealthy |
| sources | a configured log is missing or unreadable *by the warden user* (the common failure today) |
| never-touch | the current SSH client address is not covered (warn), or covers `0.0.0.0/0` (fail) |
| other firewalls | ufw, firewalld or kube-proxy tables are present (info: warden's table is separate) |
| clock | not synchronised (warn: windows and TTLs depend on it) |
| client IPs (after a day; later) | most events come from a few never-touch addresses: a proxy or load balancer is hiding client IPs (warn) |

doctor makes no network calls, so it never reports newer releases.

## D3: Docker

**Image** `ghcr.io/pax-k/warden:<version>`, multi-arch, built by goreleaser:

- Base `debian:12-slim` plus `journalctl`. `source.journald` shells out to it.
  A pure-Go journal reader would allow a distroless image later.
- Non-root user `warden` (fixed uid 10001). The same image runs the enforcer
  as root by overriding the user.
- Signed with cosign; SBOM attached.

**Compose** (`deploy/docker/compose.yaml`, also printed by
`warden init --target docker`):

```yaml
services:
  enforcer:
    image: ghcr.io/pax-k/warden:${WARDEN_VERSION:-latest}
    command: [enforcer, -c, /etc/warden/warden.yaml]
    user: "0"
    network_mode: host            # bans must land in the host's netns
    cap_drop: [ALL]
    cap_add: [NET_ADMIN, CHOWN]
    read_only: true
    security_opt: [no-new-privileges:true]
    volumes: [./warden.yaml:/etc/warden/warden.yaml:ro, run:/run/warden]
    restart: unless-stopped
  daemon:
    image: ghcr.io/pax-k/warden:${WARDEN_VERSION:-latest}
    command: [daemon, -c, /etc/warden/warden.yaml]
    network_mode: host            # loopback dashboard/metrics; listeners audit sees host sockets
    group_add: ["4"]              # adm: read /var/log/auth.log (host gid)
    cap_drop: [ALL]
    read_only: true
    security_opt: [no-new-privileges:true]
    volumes:
      - ./warden.yaml:/etc/warden/warden.yaml:ro
      - run:/run/warden
      - state:/var/lib/warden
      - /var/log:/host/var/log:ro
      - /etc/ssh:/host/etc/ssh:ro
    restart: unless-stopped
volumes: { run: {}, state: {} }
```

**Code changes:**

- A top-level `host_root:` setting (default `/`), used by every auditor that
  reads host files: sshd, suid, sysctl, updates. init sets it to `/host` for
  the docker target.
- `source.file` reads Docker's `json-file` logs (`format: docker-json`) and
  takes a glob, with the container name from the path in `Meta`. This is the
  smallest useful part of R7.

**What is lost compared to systemd:** `IPAddressDeny`, `ProtectSystem` and the
seccomp allow-list. Docker's default seccomp profile, `read_only` and dropped
capabilities cover part of it. install.md says so, and recommends the package
on hosts where there's a choice.

## D4: Kubernetes

**Helm chart** `charts/warden`, published as an OCI artifact on ghcr.io.

- **DaemonSet,** one pod per node with two containers:
  - `enforcer`: root, only `NET_ADMIN` and `CHOWN`, read-only root filesystem,
    `RuntimeDefault` seccomp, no service account token.
  - `daemon`: non-root, no capabilities, read-only root filesystem, logs read
    from a hostPath mounted read-only.
- **Pod-wide settings:** `hostNetwork: true`, because bans must apply to the
  node's network namespace. The enforcer socket is shared over an `emptyDir`.
  State lives in a hostPath, `/var/lib/warden`, so it survives pod restarts.
  Tolerations cover every node.
- **Namespace:** labelled `pod-security.kubernetes.io/enforce: privileged`,
  which hostNetwork and hostPath require. The chart creates its own namespace.
  It never relabels an existing one.
- **Config:** a ConfigMap rendered from `values.yaml`. The webhook URL, API keys
  and dashboard token go in a Secret.
- **Kubernetes ranges:** the daemon gets a ServiceAccount allowed only to
  `get`/`list` nodes, used to add node addresses and pod CIDRs to
  `never_touch`. The service CIDR comes from values. That's the only API access.

**Sources on a node:**

- Pod logs under `/var/log/pods/<ns>_<pod>_<uid>/<container>/*.log` in CRI
  format. This adds `format: cri` to `source.file` and pod metadata from the
  path.
- A values list picks which pods count. For example, the ingress controller
  namespace parsed as nginx is the main web signal in a cluster.
- Node sshd through journald, where nodes have SSH at all. Managed clusters
  often don't.

**How bans are enforced.** This is the main design choice per cluster:

| Mode | When | Notes |
|---|---|---|
| `nftables` (default) | client IPs reach the nodes: `externalTrafficPolicy: Local`, or the LB passes them through | a ban on node A does not exist on node B; see sharing below |
| `ingress` | the ingress controller supports a CrowdSec-compatible bouncer | needs X1 (decisions stream); one decision applies cluster-wide at the ingress |
| `dryrun` | evaluating, or client IPs are not visible | detection still useful for posture and alerts |

**Risks to check on each cluster:**

- **The load balancer hides client IPs.** If the L4 LB SNATs, every request
  comes from the LB or a node address. Those are in `never_touch`, so warden
  bans nothing. That is safe but useless, and `warden doctor` reports it.
  Without the never-touch seeding it would ban the LB, which is the outage this
  plan exists to prevent.
- **CNI datapath.** With Cilium's kube-proxy replacement or XDP acceleration,
  some traffic is handled before netfilter's `prerouting`. Test on the pilot
  cluster's CNI that a node ban actually drops traffic, both to a NodePort and
  to a LoadBalancer service.
- **Bans are per node.** Until warden-hub (v1.0), each node bans what it
  sees. A cheap interim, if the pilot needs it: each daemon pulls its peers'
  decisions streams (X1) and turns them into `peer:` proposals, which go
  through policy like any other. That is a separate decision, made after the
  pilot shows whether it's needed.

## D5: RareCloud pilot kit

RareCloud has three products warden can run on, each needing a different
install path:

| Product | Facts that matter | Install |
|---|---|---|
| **Cloud VM** (Bucharest) | `userData` at create: `#cloud-config` or `#!`, plain text, ≤ 32 KiB, run once by cloud-init, not stored; Terraform provider `rarecloudio/rarecloud`, CLI `rarecloud`, REST API | cloud-init runs `install.sh` |
| **Linux VPS** (11 cities, "legacy") | Virtualizor; no user-data, but **recipes**: shell scripts (sh by default) run as root inside the VPS after it boots, attached to a plan or picked at create | `warden-bootstrap.sh` as a recipe; `install.sh` over SSH; or a snapshot image |
| **Managed Kubernetes** (Gardener, upstream) | admin kubeconfig from the API; node OS, CNI, node SSH and whether privileged DaemonSets are allowed are not documented | Helm (D4) |

**Deliverables in `deploy/rarecloud/`:**

- ✅ `warden-bootstrap.sh`: one POSIX script that is both a Virtualizor recipe
  and `#!` user-data. It waits for the network, fetches `install.sh` (pin
  `WARDEN_VERSION` and `WARDEN_INSTALLER_SHA256`), logs to
  `/var/log/warden-install.log`, and does nothing if warden is already
  installed. Nobody is logged in at first boot, so `WARDEN_NEVER_TOUCH` must
  carry RareCloud's management ranges.
- ✅ `cloud-init.yaml`: about 15 lines that call `install.sh` with
  `WARDEN_NEVER_TOUCH` and an optional `WARDEN_WEBHOOK_URL`. RareCloud
  doesn't store user-data, so it's safe to put the webhook URL in it. It must
  be sent again on reinstall.
- `terraform/`: an example creating one Cloud VM with that user-data, plus a
  firewall that keeps the default 22/80/443 rules. Check the provider's
  attribute names against v0.6.0 before writing it.
- **Snapshot recipe for VPS:** install, `systemctl disable` the units,
  `warden reset --for-image`, then `cloud-init clean`. `warden reset` is a new
  subcommand that clears state, the generated host id and the seeded
  never-touch entries. On first boot of a clone, init runs again for the new
  host.
- `docs/rarecloud-pilot.md`: a runbook covering the timeline, rollback (`apt
  remove`, which leaves the provider firewall untouched) and what to measure.

**RareCloud's firewall and warden.** RareCloud firewalls are static allow rules
at the provider's edge. warden adds expiring bans on the host. They don't
conflict.

A later option is an actuator that pushes bans into a RareCloud firewall
through its scoped, expiring API tokens. Traffic would then stop before it
reaches the VM, and that would cover Kubernetes nodes too. But the enforcer has
no network by design (ADR 0002, `IPAddressDeny=any`). A cloud actuator would be
a third component with its own token, which needs an ADR and is not part of
the pilot.

**Pilot timeline** (targets to agree with RareCloud, not promises):

1. **Week 0:** D0 lab green on debian-12, ubuntu-24.04 and rocky-9. D1 and D2
   done.
2. **Week 1:** install on a few RareCloud Cloud VMs and VPSs **in dry-run**.
   Measure the time from create to `doctor` green (target under 2 minutes with
   no manual edits), memory and CPU, and what would have been banned.
3. **Week 2:** review the dry-run decisions with RareCloud, then switch SSH
   rules to enforce on agreed hosts. Watch for false positives and lockouts.
   The target is zero.
4. **Weeks 2–3:** Helm on a test Managed Kubernetes cluster in dry-run.
   Resolve the client-IP and CNI checks before any enforcement there.

## Questions for RareCloud

1. **What should warden protect?** RareCloud's own infrastructure (control
   plane, hypervisors, panel), customer VMs as an offering (a "warden VPS"
   image next to OpenClaw and n8n), or both? This decides whether D5
   leans to snapshots and images or to fleet rollout.
2. **Managed Kubernetes nodes:** the node OS, the CNI and its kube-proxy mode,
   whether privileged DaemonSets with hostNetwork are allowed on Shoots, and
   whether nodes keep sshd.
3. **L4 load balancers:** do they preserve the client IP (direct routing,
   PROXY protocol, `externalTrafficPolicy: Local`)?
4. **Alerts:** where do they go (Slack, a webhook, their SIEM)? Exporters are
   X2.
5. **LLM analyst:** may log excerpts leave the host for Anthropic's API, should
   they use a local model, or should it stay off? It is off by default either
   way.

## Out of scope

- **Running warden as an inline proxy or an in-container agent** (ADR 0008).
- **A single root container with both processes.** It's simpler to ship but
  breaks ADR 0002.
- **Self-update.** Upgrades go through the package manager, image tags or Helm,
  so they're auditable and roll back the usual way.
- **Turning on enforce from any installer.**
