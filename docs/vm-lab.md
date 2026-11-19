# VM lab

A disposable VM for testing warden the way it runs on a server, on Debian 12,
Ubuntu 22.04 or Ubuntu 24.04:
the real systemd units, `/var/log/auth.log` written by rsyslog, and nftables
on a full kernel. Use it for what the Docker targets can't show, mainly that
the unit hardening (`ProtectSystem`, `PrivateTmp`, `NoNewPrivileges`,
`IPAddressDeny`, seccomp) actually applies. OrbStack's LXC machines override
it, and `make smoke` runs without systemd.

| Target | Runs in | Covers |
|---|---|---|
| `make itest` | privileged container | nftables actuator and enforcer integration tests |
| `make smoke` | privileged container | both processes started by hand, ban and unban |
| `make vm-lab` | Lima VM | install per [install.md](install.md), systemd hardening, ban and unban |
| `make vm-lab-matrix` | one Lima VM per distro | `make vm-lab` on every lab distro |
| `scripts/vm-lab.sh harden` | the Lima VM, after `install` | `warden harden` plan, apply, confirm from a new SSH login, rollback, and an unconfirmed window rolling back |
| `make vm-lab-upgrade` | a fresh Lima VM | v0.3.0 package with a ban, upgraded to this tree's package |

## Requirements

[Lima](https://lima-vm.io) 1.0 or newer and Go. On macOS:

```bash
brew install lima
```

On Apple Silicon the VM is arm64 and on Intel it is amd64; the script builds
the matching binary. The first start downloads the distro's cloud image
(400 to 700 MB) and installs `nftables` and `rsyslog`. `make vm-lab-upgrade`
also needs [goreleaser](https://goreleaser.com) and Node with pnpm, because
it builds the package the way a release does.

## Use

```bash
make vm-lab
```

That runs `scripts/vm-lab.sh all`:

1. **up**: creates and starts the `warden-lab` VM from
   [deploy/vm/images/debian-12.yaml](../deploy/vm/images/debian-12.yaml)
   followed by [deploy/vm/warden-lab.yaml](../deploy/vm/warden-lab.yaml).
   No host directories are mounted.
2. **install**: builds `linux/<vm arch>`, copies the binary, units, example
   config and rules to `/opt/warden-lab` in the VM, and runs
   [guest-install.sh](../deploy/vm/guest-install.sh). That script follows
   install.md with one change: `policy.mode: enforce`. It then restarts
   both services.
3. **smoke**: runs [guest-smoke.sh](../deploy/vm/guest-smoke.sh) and exits
   non-zero if any check fails:
   - **Hardening, read from the running processes**: user, `NoNewPrivs`,
     capabilities and the seccomp state from `/proc/<pid>/status`.
     `/usr` and `/etc` must be read-only, the host's `/tmp` and block devices
     hidden, and `/home` handled as each unit declares. These are checked
     with `nsenter` in each service's mount namespace. It also prints
     `systemd-analyze security` exposure scores.
   - **Detection to enforcement**: six failed SSH logins sent through
     `logger` → journald → rsyslog → `auth.log`, both from a documentation
     address and from one in `never_touch`. The first must land in the
     `inet warden blocked4` set and the second must not. Then
     `warden ctl unban` must remove the ban.
   - **Reload**: `systemctl reload warden` keeps the daemon up and
     answering.

After changing code, run `install` and `smoke` again. The VM stays up between
runs:

```bash
scripts/vm-lab.sh install
```

```bash
scripts/vm-lab.sh smoke
```

Other commands: `logs` (follow both journals), `shell`, `stop`, `destroy`
(also `make vm-lab-destroy`). Set `WARDEN_VM` to run more than one lab.

## Distros

The lab distros are `WARDEN_LAB_DISTROS` in
[release-facts.env](../release-facts.env), one image file each in
`deploy/vm/images/`. Pick one with `WARDEN_VM_DISTRO`:

```bash
WARDEN_VM_DISTRO=ubuntu-24.04 make vm-lab
```

Each distro gets its own VM: `warden-lab` for debian-12, and
`warden-lab-ubuntu-2204` or `warden-lab-ubuntu-2404` for the others.
`make vm-lab-matrix` runs `all` on each in turn, stops each VM after its
run, and prints a PASS or FAIL line per distro.

The VM has the host's architecture. `WARDEN_VM_ARCH=x86_64` (or `aarch64`)
creates the other one, emulated and much slower. Run that once per release,
not per change.

## Upgrade test

```bash
make vm-lab-upgrade
```

On a fresh VM (`warden-lab-upgrade` for debian-12; `WARDEN_VM_DISTRO` picks
another distro, `WARDEN_UPGRADE_VM` another name; the VM is deleted and
recreated on every run), [guest-upgrade.sh](../deploy/vm/guest-upgrade.sh):

1. installs the v0.3.0 `.deb` from the GitHub release, checked against that
   release's `checksums.txt` and cached in `build/vm-lab/`;
2. switches it to enforce and gets an SSH brute force banned;
3. installs this tree's `.deb`, built with `goreleaser release --snapshot`,
   over it;
4. checks that the config is unchanged (content, mode and owner), the store
   is the same file with its incidents and actions, the attacker is still in
   the nftables set and in `warden ctl bans`, and each migration in
   `schema_version` ran once;
5. restarts both services and checks that no migration ran again and the
   ban is still there.

`WARDEN_UPGRADE_FROM=0.3.0` sets the release it starts from.

## MVP demo

```bash
make demo-mvp FAKE=1      # chat.offline and a recorded Jev answer, no keys
make demo-mvp             # live: ANTHROPIC_API_KEY and TYPESAFE_API_KEY set
```

[deploy/demo/mvp/run.sh](../deploy/demo/mvp/run.sh) runs the 14 steps of the
v0.5 brief's milestone demo on two Debian 12 VMs, `warden-mvp1` and
`warden-mvp2` (`WARDEN_DEMO_VM1`, `WARDEN_DEMO_VM2`). Host 1 gets nginx,
php-fpm, auditd and Docker, a PHP site with an upload form that keeps any
file, and warden with the v0.5 features on in their default posture
(monitor detectors, the scorer's cascade, the agent at `proactive`, every
ban `ask`). Host 2 runs `warden-hub` with TLS from a CA it makes, and its
own warden. Host 1 reaches the hub through Lima's port forward as
`host.lima.internal:9480`, so that port must be free on the Mac.

The attackers send from inside host 1; nginx takes their address from
`X-Forwarded-For`, trusted from loopback only. Each step prints PASS, FAIL
or NOTE (it ran, but needs a model to show everything), and a table ends
the run. `deploy/demo/mvp/run.sh 7 8` runs single steps after a `setup`.
In live mode the keys reach host 1's `warden.env` over stdin and are never
printed.

## Notes

- The images follow Debian's `latest` bookworm build and Ubuntu's current
  `release` build. Pin a dated image in `deploy/vm/images/` when a result
  must be reproducible.
- The lab enforces and is reachable only from the host. Lima's SSH arrives
  from a `192.168.x.x` address, which is in the example `never_touch` list,
  so a ban can't lock you out of the VM.
- To add a distro, add `deploy/vm/images/<distro>.yaml` and its name to
  `WARDEN_LAB_DISTROS`. The guest scripts expect apt, rsyslog and
  `/var/log/auth.log`; the RHEL family comes with G10b (#175).
