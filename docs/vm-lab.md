# VM lab

A disposable Debian 12 VM for testing warden the way it runs on a server:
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

## Requirements

[Lima](https://lima-vm.io) 1.0 or newer and Go. On macOS:

```bash
brew install lima
```

On Apple Silicon the VM is arm64 and on Intel it is amd64; the script builds
the matching binary. The first start downloads the Debian cloud image (about
400 MB) and installs `nftables` and `rsyslog`.

## Use

```bash
make vm-lab
```

That runs `scripts/vm-lab.sh all`:

1. **up**: creates and starts the `warden-lab` VM from
   [deploy/vm/warden-lab.yaml](../deploy/vm/warden-lab.yaml). No host
   directories are mounted.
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

## Notes

- The image follows Debian's `latest` bookworm build. Pin a dated image in
  the template when a result must be reproducible.
- The lab enforces and is reachable only from the host. Lima's SSH arrives
  from a `192.168.x.x` address, which is in the example `never_touch` list,
  so a ban can't lock you out of the VM.
- To try another distro, copy the template and change `images`. The guest
  scripts expect apt, rsyslog and `/var/log/auth.log`.
