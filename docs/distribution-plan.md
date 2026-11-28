# Plan: installing warden on Linux, in Docker and in Kubernetes

Status: D1 and D2 shipped in v0.3.0 (2026-11-18), with the first-boot bootstrap from
D5 (cloud-init and Virtualizor recipes). D5 (the RareCloud kit, PR #197) and D6 (PR #187) shipped in
v0.4.0 (2026-11-19), with G10 (PR #188); D11 (#173) is deferred until there is RareCloud access. The rest is proposed. Phases are marked D0…D10. They pull part of R6
(`warden init`, v0.4) and R7 (container logs, v0.5) forward and use X1 (the
decisions stream, [ADR 0008](adr/0008-deployment-model-and-integrations.md)).
D6–D10 (proposed 2026-11-18, issues #157–#163) make the platform a detected
fact instead of a code path; see [Platforms](#platforms-detect-then-configure).
The first pilot is [RareCloud](https://rarecloud.io). Facts about RareCloud
were taken from its site and `llms.txt` on 2026-11-18; check them with RareCloud
before relying on them. Replanned 2026-11-19: see [MVP plan](mvp-plan.md).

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
| Docker host | The package on the host, reading container logs (R7, D7); or the `ghcr.io/pax-k/warden` image with a compose file from `warden init --target docker` | nftables in the host namespace | D3, D7 |
| LXC, Incus, Proxmox containers; microVMs (Firecracker, Cloud Hypervisor) | The package, as on a VM; `warden doctor` says whether bans work there | nftables in the container's or guest's own namespace | D6, D10 |
| Kubernetes, ingress mode | An unprivileged Deployment; the ingress controller sends its access log over syslog | the ingress, through a bouncer on the decisions stream | D8 |
| Kubernetes, node mode | Helm chart: a DaemonSet with the daemon and enforcer as two containers | node nftables | D4 |
| PaaS behind an edge (Fargate, Cloud Run, Railway) | Nothing on the platform; the edge pushes its logs to a warden host | the edge, through a bouncer on the decisions stream | D9 |
| RareCloud pilot | cloud-init + Terraform for Cloud VMs, the one-liner for legacy VPS, Helm for Managed Kubernetes | as above | D5 |
| OpenVZ, gVisor, a container in its own network namespace | Detection only; doctor says why and what to do instead | none (dry-run) | D6 |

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
6. **The platform is detected, not assumed** (D6). `warden doctor` says on
   every target whether bans work there. It fails when they would land in a
   network namespace that attack traffic never passes through.

## Where we are

- goreleaser builds `linux/amd64` and `linux/arm64` tarballs, `.deb` and
  `.rpm` packages, a signed `checksums.txt` and SBOMs (`.goreleaser.yaml`).
  There is no image.
- The tarball's units use `/usr/local/bin/warden`; `scripts/pkg-units.sh`
  rewrites them to `/usr/bin` for the packages.
- `warden init --target` picks a profile: `auto`, `host`, `docker`,
  `kubernetes-ingress`, `kubernetes-node` or `detect-only` (D6;
  [setup.go:144](../cmd/warden/setup.go)).
- `warden doctor` checks that timeout sets work. If warden's inet table
  exists, it checks its chain and timeout sets, read-only. Otherwise it
  creates a scratch `warden_probe` table with a timeout set and deletes it
  ([nft_linux.go:19-23](../internal/setup/nft_linux.go)).
- Doctor reports the platform through `checkPlatform`
  ([doctor.go:84](../internal/setup/doctor.go),
  [:462](../internal/setup/doctor.go)).
- Without systemd, doctor skips the service checks
  ([doctor.go:378-380](../internal/setup/doctor.go)).
- `source.file` takes one fixed `path` (`path`, `start_at`, `poll`;
  [file.go:34-36](../modules/source/file/file.go)), so there are no globs,
  and it can't decode Docker or CRI log lines.
- The decisions stream (X1) has shipped
  ([internal/integrations/decisions.go](../internal/integrations/decisions.go)),
  so CrowdSec-compatible bouncers in nginx, Traefik, Caddy, HAProxy and
  Cloudflare Workers can already pull warden's bans.
- `source.journald` runs `journalctl`, so any image needs that binary.
- Auditors read host paths directly. `auditor.listeners` has `proc_root`, and
  the others assume they run on the host.
- `make vm-lab` tests an install on Debian 12 under real systemd
  ([vm-lab.md](vm-lab.md)).

## D0: Test matrix first

The installers are only as good as the distros they're tested on. Before
writing them, widen the lab:

- `scripts/vm-lab.sh` takes `WARDEN_VM_DISTRO=debian-12|ubuntu-22.04|ubuntu-24.04`
  (G10), with one image file each in `deploy/vm/images/`; `rocky-9` and the
  rest of the RHEL family come with G10b. These match RareCloud's curated images, which
  are `ubuntu-24.04`, `ubuntu-22.04`, `debian-12`, `rocky-9`, `almalinux-9`
  and `centos-stream-9`.
- **What differs on RHEL-family:** sshd logs go to `/var/log/secure`, not
  `auth.log`. The `adm` group doesn't exist, so the log group is `root` and the
  service needs `wheel` or an ACL. SELinux is enforcing.
  No RHEL-family image is in the lab yet (`deploy/vm/images/` has only
  Debian and Ubuntu), so the `adm` claim is unverified. Today the unit grants
  `SupplementaryGroups=adm systemd-journal`
  ([warden.service:15](../deploy/systemd/warden.service)); G10b checks what
  that does on Rocky. And `nftables` is
  there, but `firewalld` also owns a table.
- **CI:** run the guest install and smoke scripts in a systemd container for
  each distro on every release tag. They already pass there. Lima stays for
  local runs, where the hardening checks matter.
- G10 (#133, [extensibility map](extensibility-map.md#g10-one-source-for-release-facts))
  goes with D0: one architecture list for goreleaser, the Makefile and
  install.sh, `WARDEN_REPO` in install.sh, and actions pinned by SHA.
  Split on 2026-11-19: G10 covers Debian and Ubuntu in v0.4; G10b (#175)
  adds Rocky, AlmaLinux and CentOS Stream in v0.6.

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
  config. (`--target` was not built in v0.3.0; D6 adds it, with `auto` as the
  default.)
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
| platform (D6) | bans would land in a network namespace traffic never reaches, or the kernel can't hold sets with timeouts (fail); systemd hardening is overridden (warn) |

doctor makes no network calls, so it never reports newer releases.

## D3: Docker

Milestone: v0.7 Runtime exploits (#160, moved from v0.6 on 2026-11-28). The
image can't be signed or published while GitHub Actions is off (#168).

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

**Code changes** come from the platform phases, so D3 itself is the image,
the compose file and the docs:

- D6: `warden init --target docker` and doctor's network-namespace check,
  which fails a compose file without `network_mode: host` on the enforcer.
- D7: `host_root:` (init sets `/host`), so the auditors read the host and not
  the image; `format: docker-json` and globs in `source.file`.

**What is lost compared to systemd:** `IPAddressDeny`, `ProtectSystem` and the
seccomp allow-list. Docker's default seccomp profile, `read_only` and dropped
capabilities cover part of it. install.md says so, and recommends the package
on hosts where there's a choice.

## D4: Kubernetes

Start with **ingress mode** (D8). It needs no privileged pod and no per-node
state, and one ban applies to the whole cluster at the ingress. Node mode,
below, is for self-managed clusters where the nodes see client IPs and an
operator wants bans in node nftables. It builds on D6 (doctor's namespace and
datapath checks) and D7 (`format: cri`, globs, fields from the path).

**Helm chart** `charts/warden`, published as an OCI artifact on ghcr.io. Its
`mode: ingress` renders D8's Deployment; `mode: node` renders the DaemonSet
below.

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
  `never_touch`. The service CIDR comes from values. That's the only API access,
  and it is two plain REST calls with the pod's token: no `client-go` in the
  daemon.

**Sources on a node:**

- Pod logs under `/var/log/pods/<ns>_<pod>_<uid>/<container>/*.log` in CRI
  format. This adds `format: cri` to `source.file` and pod metadata from the
  path.
- A values list picks which pods count. For example, the ingress controller
  namespace parsed as nginx is the main web signal in a cluster.
- Node sshd through journald, where nodes have SSH at all. Managed clusters
  often don't.
- **Open:** kubelet writes pod logs as root, mode 0640 on the nodes we know
  of. A daemon with no capabilities can't read them. The choices are
  `CAP_DAC_READ_SEARCH` on the daemon container (read-only, but a
  capability), a group ACL set by an init container, or staying with ingress
  mode. Decide in D4 after checking the pilot cluster's node OS.

**How bans are enforced.** This is the main design choice per cluster:

| Mode | When | Notes |
|---|---|---|
| `ingress` (recommended first; D8) | the ingress controller supports a CrowdSec-compatible bouncer and can send its access log over syslog | X1 has shipped; one decision applies cluster-wide at the ingress; no DaemonSet |
| `nftables` (node mode) | client IPs reach the nodes: `externalTrafficPolicy: Local`, or the LB passes them through | a ban on node A does not exist on node B; see sharing below |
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
  to a LoadBalancer service. D6's doctor warns when XDP or tc BPF programs are
  attached to an interface, so an operator knows to run that test.
- **Bans are per node.** Until warden-hub (a thin hub in v0.5, which shares
  bans as `ask` proposals; the rest in v1.0), each node bans what it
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
- ✅ `terraform/`: one Cloud VM with the bootstrap as user-data, plus a
  firewall that keeps the default 22/80/443 rules. Written for provider
  0.6.0 (checked 2026-11-19); `terraform validate` passes, `apply` waits
  for access. The provider documents that `user_data` is readable by any
  process on the VM and is kept in the state file, so the key option says so.
- ✅ **Snapshot recipe for VPS:** install, stop the units,
  `warden reset --for-image`, then `cloud-init clean`. `warden reset` clears
  the store, the host id (new: `/var/lib/warden/host-id`, made by the
  daemon), `warden.yaml` with its seeded never-touch entries, and the
  dashboard token, and enables `warden-firstboot.service`. The units stay
  enabled: on a clone's first boot `warden-firstboot.service` runs init
  again with the settings the kit saved in `/etc/warden/init.env`, then
  disables itself (enabled for good, it would order both services after
  network-online on every boot).
- ✅ The kit takes `WARDEN_ANTHROPIC_API_KEY` (to `warden.env`, 0600, ADR
  0011), `WARDEN_ANALYST` and a `WARDEN_BASE_URL` mirror.
- ✅ `docs/rarecloud-pilot.md`: the runbook (install paths, the key caveat,
  the timeline, rollback with `apt remove`, what to measure).
- ✅ `scripts/lab-soak.sh` and `make vm-lab-kit` (built in v0.4, D5).

**RareCloud's firewall and warden.** RareCloud firewalls are static allow rules
at the provider's edge. warden adds expiring bans on the host. They don't
conflict.

A later option is an actuator that pushes bans into a RareCloud firewall
through its scoped, expiring API tokens. Traffic would then stop before it
reaches the VM, and that would cover Kubernetes nodes too. But the enforcer has
no network by design (ADR 0002, `IPAddressDeny=any`). A cloud actuator would be
a third component with its own token, which needs an ADR and is not part of
the pilot.

**Pilot timeline** (targets to agree with RareCloud, not promises; on hold until there is RareCloud access, 2026-11-19):

1. **Week 0:** D0 lab green on debian-12, ubuntu-22.04 and ubuntu-24.04
   (rocky-9 waits for G10b, v0.6). D1 and D2 done.
2. **Week 1:** install on a few RareCloud Cloud VMs and VPSs **in dry-run**.
   Measure the time from create to `doctor` green (target under 2 minutes with
   no manual edits), memory and CPU, and what would have been banned.
3. **Week 2:** review the dry-run decisions with RareCloud, then switch SSH
   rules to enforce on agreed hosts. Watch for false positives and lockouts.
   The target is zero.
4. **Weeks 2–3:** Helm on a test Managed Kubernetes cluster in dry-run.
   Resolve the client-IP and CNI checks before any enforcement there.

## Platforms: detect, then configure

Where warden can enforce depends on three things:

- a Linux kernel with nf_tables;
- `CAP_NET_ADMIN` for the enforcer in the network namespace where attack
  traffic arrives;
- read access to the logs, for the daemon.

Bans work where the platform gives warden its own kernel, or lets it into the
host's network namespace. Everywhere else warden can still detect.

### Where warden can run

| Platform | Today | Phase |
|---|---|---|
| Bare metal; VMs on KVM/QEMU, Xen, VMware, Hyper-V, VirtualBox; cloud VMs | Works. Tested on Debian 12 under Lima | D0 adds Ubuntu and Rocky (G10, #133) |
| Docker host, warden on the host | Bans work, including on Docker-published ports, because the chain hooks `prerouting` at raw priority ([nftables.go:144-150](../modules/actuator/nftables/nftables.go)). Container logs are read only as plain files or through the journald driver, without the container name | R7, D7 |
| Privileged container | `make itest` and `make smoke` run this way, in the container's own namespace. That is a test rig, not a deployment | D3 packages it with host networking |
| LXC, Incus, Proxmox containers | Bans work in the container's own namespace if the host has nf_tables loaded (the container can't load modules). Runs on OrbStack's LXC machines, where systemd hardening is overridden | D6 detects it; lab run |
| microVMs (Firecracker, Cloud Hypervisor, Kata) | Works if the guest kernel has nf_tables with set support. Minimal guest kernels often don't. Not tested | D6 probes the kernel; D10 covers guests without systemd |
| WSL2; Docker Desktop and OrbStack on macOS | Runs in the Linux VM and protects only that VM | D6 names it; nothing else planned |
| Kubernetes | Bouncers can pull the decisions stream, but nothing installs warden on a cluster | D8 ingress mode, D4 node mode |
| PaaS (Fargate, Cloud Run, App Runner, Railway, Heroku-style) | There is no host to install on | D9: edge log intake, bouncer at the edge |
| A container in its own network namespace; rootless Docker or Podman | Bans land in a namespace traffic never reaches, or the enforcer has no `CAP_NET_ADMIN` there | D6 fails doctor: run on the host |
| OpenVZ / Virtuozzo containers | Shared host kernel; nf_tables is usually unavailable inside | Detection only; D6 says so |
| gVisor | Its user-space network stack doesn't offer the kernel's nf_tables netlink | Detection only; D6 says so |
| macOS, Windows, BSD | Linux-only code | Not planned |

The OpenVZ, gVisor and microVM rows come from what those platforms document,
not from a lab run here. D6 checks them where a lab can.

### The rule: facts, not code paths

No module grows a `switch` on the platform. Platforms differ in facts: the
kernel, the network namespace, the service manager, where host files are
mounted. Each fact has one place:

1. D6 detects the facts and probes what works.
2. Target profiles, kept as data, turn facts into config defaults.
3. Modules take generic settings that mean the same thing everywhere:
   `host_root`, `format`, globs, which actuator.

The enforcer and `policy.Decide` never learn what platform they run on.
Adding a platform means a detector, a profile and at most a decoder.

## D6: platform facts, probes and the doctor verdict

- **Platform facts** in `internal/inventory` (created by D6; H1 #148 and
  E1a #118 extend it). One `Platform` value
  holds:
  - a kind: `metal`, `vm`, `lxc`, `openvz`, `container`, `k8s-pod`,
    `gvisor`, `wsl` or `unknown`;
  - a detail, such as the hypervisor or the container runtime;
  - the evidence lines it came from.

  The evidence:
  - containers: `container=` in `/proc/1/environ`, `/.dockerenv`,
    `/run/.containerenv`, `KUBERNETES_SERVICE_HOST`;
  - OpenVZ: `/proc/vz` present and `/proc/bc` absent;
  - VMs: the `hypervisor` CPU flag, DMI `sys_vendor` and `product_name`,
    `/sys/hypervisor/type`. A microVM without DMI shows as `vm` with an
    unknown hypervisor;
  - WSL: `microsoft` in the kernel release.

  Everything is read through `setup.System`, so a test describes a platform
  as a directory tree.
- **Capability probes** in `internal/setup`, used by doctor and init:
  - **nftables.** If `inet warden` exists, check read-only that its chain and
    its sets with timeouts are there. Otherwise, as root, create and delete a
    scratch table `inet warden_probe` holding a set with a timeout. No other
    table is touched.
  - **Network namespace.** When the host's `/proc` is visible under
    `host_root`, compare this process's namespace with that of the host's
    PID 1. In a container without it, warn when every non-loopback address
    is on a container bridge. See the open questions.
  - **Datapath.** Warn when an XDP program or a `clsact` / `ingress` qdisc
    (where tc BPF classifiers run) is attached to an interface (read over
    rtnetlink): bans may be bypassed.
  - Whether systemd, journald and host paths are visible.
- **Doctor verdict.** A `platform` line gives the kind and the evidence. An
  `enforce` line says one of:
  - "bans work here";
  - "dry-run only here: <reason>";
  - "run warden on the host instead: <reason>".

  A wrong namespace fails doctor. Other platform findings warn or inform.
- **The daemon reports it too.** The namespace check needs no root, so the
  daemon runs it at startup and shows `platform: warn` in `ctl health` and on
  the dashboard. A bad deployment is then visible without running doctor.
- **Target profiles as data:** `catalogue/targets.yaml`, installed to
  `/usr/share/warden/catalogue/` (embedded in the binary too). H1's service
  catalogue joins it in v0.6. Each target lists:
  - the facts it matches;
  - init defaults: `host_root`, sources, actuators, never-touch seeds;
  - what is lost compared to systemd;
  - why enforcement isn't possible, where it isn't.

  The targets are `host`, `docker`, `kubernetes-ingress`, `kubernetes-node`
  and `detect-only`.
- **`warden init --target auto|host|docker|kubernetes-ingress|kubernetes-node`**,
  with `auto` as the default. The detected platform picks the profile, and
  init prints which one and why. On a `detect-only` platform init writes a
  dry-run config without `actuator.nftables` and says why.
- **Never-touch seeding as a list of providers.** `neverTouch`
  ([detect.go:255](../internal/setup/detect.go)) becomes a list: session,
  gateway, metadata and private ranges, as today. D4 adds a Kubernetes
  provider.
- **Tests:**
  - fake `setup.System` trees for each kind;
  - probe tests with fake netlink answers;
  - lab runs of doctor in four places: a Docker container on a bridge
    (expect "run on the host"), a privileged container with host networking
    (ok), an OrbStack LXC machine, and the Lima VM.
- **Failure path:** a probe that errors reports `unknown` with the reason and
  never blocks startup. It gets a line in [failure-modes.md](failure-modes.md).

## D7: host root and container log formats

- **`host_root:`** at the top level of the config, default `/`. Every module
  gets it as `module.Deps.HostRoot`. That is an added field, so `pkg/module`
  stays compatible. The auditors that read host files use it: sshd, suid,
  sysctl, updates, listeners and lynis. `proc_root` in listeners and sysctl
  ([listeners.go:28](../modules/auditor/listeners/listeners.go),
  [sysctl.go:62](../modules/auditor/sysctl/sysctl.go)) stays as an override
  and defaults to `{host_root}/proc`.
- **`source.file`:**
  - **Globs.** `path` accepts a glob, rescanned every `rescan` (default 10 s).
    Files that appear after start are read from the beginning. At most
    `max_files` are open (default 256). Files past that are skipped and
    counted.
  - **Formats.** `format: line|docker-json|cri`, default `line`. The
    `docker-json` and `cri` decoders rebuild split lines, up to the 64 KiB
    record cap. Docker splits at 16 KiB; CRI marks a part `P` and the last
    one `F`. Records carry the stream (stdout or stderr) and the runtime's
    timestamp.
  - **Fields from the path.** `fields_from_path:` takes a template such as
    `/var/log/pods/{k8s.namespace}_{k8s.pod}_{k8s.uid}/{container}/*.log`
    and copies the named parts into `Meta`.
  - The extensibility map's `framing: json|multiline` stays a later seam.
- **Who can read the logs.** Docker's `json-file` logs are root-only, so
  R7's journald driver stays the default for Docker hosts. `docker-json` is
  for operators who grant a group ACL (H7 suggests the command), and for
  replaying captured logs.
- **Failure paths:**
  - a glob matches more than `max_files`;
  - a file disappears mid-read;
  - a split line goes over the cap.

  The first two are new: `warden_source_files{source}` and
  `warden_source_files_skipped_total{source}`. A rebuilt line over the cap
  uses the existing `warden_source_lines_skipped_total{source,reason="truncated"}`
  ([file.go:174](../modules/source/file/file.go)). Each shows as
  `sources: warn` in health, and failure-modes.md gets the new lines.
- **Tests:**
  - decoder tables with split lines and bad JSON;
  - globs with rotation, and with new and deleted files;
  - a `host_root` fixture tree for each auditor;
  - the replay golden unchanged.

## D8: syslog intake and Kubernetes ingress mode

- **`source.syslog`:**
  - RFC 5424 and RFC 3164, over UDP and TCP, with octet-counting or newline
    framing.
  - Off unless configured. It listens on loopback by default. Any other
    address needs `allow:` CIDRs, and TCP may use TLS.
  - Messages are capped at 64 KiB, hardcoded.
  - Records carry the hostname and app-name in `Meta`. The parser comes from
    an explicit `parser:` on the source (the parser-routing seam in the
    extensibility map).
  - Lines are untrusted like any log: they go through the same parsers, and
    through `pkg/llmsafe` before reaching any model.
- **Backpressure.** The source never blocks:
  - drops are counted in `warden_records_dropped_total{source}`;
  - rejections are counted in `warden_syslog_rejected_total{reason}`
    (sender not allowed, too large, malformed);
  - both show as `sources: warn` in health, with a line in failure-modes.md.
- **`actuator.edge`.** The decisions stream serves the enforcer's active
  receipts ([core/decisions.go:37-39](../internal/core/decisions.go)). Where
  the bouncer enforces, the enforcer needs an actuator that changes no kernel
  state. Its receipt means "published for bouncers". The enforcer keeps its
  checks: never-touch, TTL caps and the caller.
  - It runs with no root and no capabilities.
  - It handles `block_ip` and `block_set`. No new action kind.
  - Today the same effect needs `actuator.dryrun` with the policy in enforce,
    which reads wrong and which doctor can't tell apart from a mistake.
- **Ingress mode,** in `deploy/kubernetes/ingress/` and later as D4's
  `mode: ingress`:
  - **The pod.** One Deployment with two containers, `enforcer` (only
    `actuator.edge`) and `daemon`. Both run as non-root, with no
    capabilities, no hostPath and no hostNetwork. That passes the
    `restricted` Pod Security level.
  - **Services.** One for syslog and one for the integrations listener. The
    bouncer's `decisions:read` key comes from a Secret.
  - **Ingress controllers.**
    - ingress-nginx and HAProxy send access logs to syslog natively.
    - Caddy does it through its `net` log writer.
    - Traefik writes access logs to a file or to OTLP. Check its options when
      D8 starts.
  - **Client IPs.** The ingress logs real client addresses only with
    `externalTrafficPolicy: Local` or PROXY protocol at the load balancer.
    doctor's client-IP check applies.
  - **A guide in install.md:** ingress-nginx → syslog → warden → a ban → a
    CrowdSec-compatible bouncer returns 403.
- **Tests:**
  - syslog framing tables: RFC 5424, RFC 3164, octet counting, oversize,
    sender not allowed;
  - `actuator.edge` receipts on the decisions stream;
  - a kind (Kubernetes in Docker) run in CI or the lab. ingress-nginx logs a
    probe, and warden records a dry-run decision. With enforce on, the
    bouncer blocks the next request.

## D9: edge log intake

For platforms where the edge is the only place warden can see traffic and
act on it: Fargate, Cloud Run, Railway-style PaaS.

- **`POST /v1/logs`** on the integrations listener
  ([ADR 0008 §4](adr/0008-deployment-model-and-integrations.md)), with a new
  scope, `logs:write`.
  - The body is NDJSON, optionally gzip. A fixed size cap, larger than the
    finding endpoint's 64 KiB, is chosen in D9.
  - Rate limits and per-use records are the same as for the other keys.
  - Each line becomes a raw record of a named stream. A `parser.json`
    mapping (G1, #128) turns it into events.
- **A mapping preset for Cloudflare HTTP request logs:** client IP, path,
  status, user agent, ray id. Other edges are added later, as data.
- **The guide:** Cloudflare Logpush to an HTTP destination → warden on a
  small VM → `actuator.edge` (D8) → the Cloudflare Workers bouncer pulls the
  decisions stream. Check Logpush availability per plan, and its field
  names, when D9 starts.
- **Exposure.** Here the listener faces the internet. TLS is required, as
  ADR 0008 already says for remote edges.
- **Failure paths:** `503` when the event queue is full (as for findings) and
  `413` over the cap. Both are counted per key, and the integration-client
  line in failure-modes.md is extended.
- **Gate:** ADR 0008 §4 amended with `logs:write`. Accepting the amendment is
  the operator's call.

## D10: service managers other than systemd

- **`ServiceManager` on `setup.System`:** `systemd`, `openrc` and `none`
  (containers and microVMs supervised from outside). Doctor asks it instead
  of calling `systemctl` directly: the service checks
  ([doctor.go:378](../internal/setup/doctor.go)) and the firewalld check
  ([doctor.go:541-542](../internal/setup/doctor.go)). `DaemonGroups`
  ([system.go:162](../internal/setup/system.go)) is chosen per distro family.
- **OpenRC scripts** in `deploy/openrc/`: `warden-enforcer` as root, then
  `warden` as the `warden` user, started after it. An `.apk` package for
  Alpine through nfpm.
- **What is lost without systemd** (`IPAddressDeny`, `ProtectSystem`, the
  seccomp allow-list) is listed in install.md, as D3 does for Docker.
- **A runbook for guests with no init system,** as in some microVM images:
  start the two processes from the image's own init. A `warden supervise`
  parent that starts both would run as root, so it needs an ADR first
  (ADR 0002). It is not part of D10.
- **Tests:** fake `System` trees for each manager; Alpine in the VM lab
  (Lima has an Alpine template), covering the install, a ban and an unban.

## Order (D3, D4, D6–D10)

| Phase | Issue | Depends on | Milestone |
|---|---|---|---|
| D6 platform facts and doctor verdict | #157 | creates or extends `internal/inventory` with H1 and E1a | v0.4 Production on RareCloud, next to R6 |
| D7 host root and log formats | #158 | — | v0.6 Coverage and posture |
| D8 syslog intake and ingress mode | #159 | D6 | v0.6 Coverage and posture |
| D3 Docker image | #160 | D6, D7 | v0.7 Runtime exploits (moved 2026-11-28: no signing or publishing while Actions is off, #168) |
| D9 edge log intake | #161 | D8, G1 (#128); ADR 0008 amendment | later (no milestone) |
| D4 Kubernetes node mode and chart | #162 | D6, D7, D8; pilot cluster answers | later (no milestone) |
| D10 OpenRC and no-systemd | #163 | D6 | later (no milestone), on demand |

D0 is G10's distro matrix (#133, v0.4; G10b #175, v0.6). The rest of the D5
kit (#172) is in v0.4 Production on RareCloud, built from RareCloud's public
docs and tested on the local VM lab. The pilot soak D11 (#173) waits for
RareCloud access (deferred 2026-11-19).

## Open questions (D6–D10)

1. ~~**The namespace check in a container that can't see the host's `/proc`.**~~
   Decided in D6 (2026-11-19): interface heuristics, no host `/proc` needed.
   First compare `/proc/self/ns/net` with `/proc/1/ns/net` when both are
   readable. Inside an application container, if every addressed
   non-loopback interface is a veth (`iflink` differs from `ifindex` in
   `/sys/class/net`), the container has its own namespace. LXC containers
   are not checked this way: their own namespace is where traffic arrives.
   A macvlan or ipvlan container also shows as its own namespace.
2. ~~**Recognising gVisor.**~~ Decided in D6 (2026-11-19): by gVisor's fixed
   `/proc/version` string. Only the label changes; its probes fail anyway.
3. **Reading pod logs in node mode** without giving the daemon a
   capability. (D4)
4. **`actuator.edge` receipts.** Do they fit ADR 0008 §2's wording ("bans the
   enforcer has applied") as they stand, or do they need the same amendment
   as `logs:write`? (D8)
5. **Logpush.** Which Cloudflare plans include an HTTP destination, and with
   what limits? (D9)

## Questions for RareCloud

Answered by the operator on 2026-11-19: **1** customer VMs; **4** no webhook
alerts for now; **5** Anthropic, with the analyst on by default
([ADR 0011](adr/0011-outbound-data.md), accepted 2026-11-19). 2 and 3 wait for D4.
Still to ask when access comes: soak hosts and dates, management ranges for
never-touch, and whether Virtualizor VPSes run on KVM or OpenVZ.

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
- **Enforcing on OpenVZ, gVisor or in a container's own network namespace.**
  doctor says so and suggests the host, dry-run or the edge.
- **Orchestrator client libraries in the daemon** (`client-go`, the Docker
  SDK). Container facts come from H7's root one-shot job; the two Kubernetes
  API reads in D4 are plain REST.
- **Native macOS, Windows or BSD ports.**
