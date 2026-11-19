# ADR 0012: Hardening fixes are applied only by an operator command

**Status:** accepted (2026-11-19, under the v0.5 brief's Autonomy grant; not read by a human). Proposed 2026-11-19 by `/shape #60 --auto`. Extends ADR 0002 and ADR 0006.

**Context.** The sshd and sysctl auditors find settings that weaken a host,
and #60 asks warden to show the fix and apply it with a backup and a
rollback ([harden plan](../harden-plan.md)). Applying means writing
root-owned files (`/etc/ssh/sshd_config.d`, `/etc/sysctl.d`) and reloading
sshd. A wrong sshd change can lock everyone out of a remote host, and
`sshd -t` only checks syntax, not whether anyone can still log in.

warden has three places that could do this, and none fits:

- **The daemon** is unprivileged, networked and runs with
  `ProtectSystem=strict` (ADR 0002). Giving it write access to `/etc/ssh`
  would give everything that reaches it (logs, the dashboard, models) a path
  to sshd's config.
- **The enforcer** applies typed bans and re-checks them. A config writer
  would make it much bigger and harder to audit by eye (ADR 0002).
- **A one-shot job** (ADR 0006) has least privilege and no network, but jobs
  "never act". A job that writes `sshd_config` on an approval from the
  dashboard would let anyone holding the web token change how the host is
  logged into.

**Decision.**

1. **Only `sudo warden harden apply` writes.** It runs in the operator's own
   shell, as root, and only when the operator runs it. The daemon, the
   enforcer, jobs, the ctl and web APIs, rules, the analyst, chat and the
   agent never start it and have no endpoint that does. They may show
   `warden harden plan` output or mention the command in text.
2. **Fixed targets.** apply writes two files whose paths are in code: an sshd
   drop-in (`/etc/ssh/sshd_config.d/10-warden.conf`) and a sysctl file
   (`/etc/sysctl.d/99-warden.conf`). The settings it may write are a fixed
   list in the auditors, each with a test. Neither the paths nor the list is
   configurable.
3. **Backup, check, read back.** apply backs up both files and the live
   sysctl values before writing, and runs `sshd -t` before any reload. It
   reads the effective values back, and restores the backup when any step
   fails.
4. **A rollback that needs no human.** When apply changes sshd, it starts a
   transient systemd timer (`systemd-run`) that runs `warden harden
   rollback` after a window (default 120 s) unless the operator runs `warden
   harden confirm` from a new SSH session. This timer is the one automatic
   step, and it can only restore a backup apply made. `--confirm 0` turns it
   off for config-management runs.
5. **The daemon is told, not asked.** apply, rollback and an expired window
   send a typed event over the ctl socket so the daemon can count them and
   show them. The daemon cannot reply with anything that changes what apply
   does.
6. **Nothing runs on its own.** There is no unit, schedule or config key that
   applies fixes.

**Consequences.**

- An operator gets the exact diff and a safe way to apply it without handing
  warden's long-running processes any write access to sshd or kernel
  settings.
- Fleet-wide or dashboard-approved hardening is not possible under this ADR.
  If operators ask for it, it needs a new ADR that deals with the web token
  being able to change how the host is logged into.
- The confirm timer is a root process started by apply. It runs the same
  binary with a fixed rollback command and a backup id; it reads no input
  from the network or the daemon.
- #176 (v0.6) extends the same `model.Fix` to other auditors. Every new
  target file is an amendment to point 2.
