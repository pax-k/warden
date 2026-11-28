# Plan: harden (fix diffs for audit findings, applied only by the operator)

Status: F1 (PR #230, already in the v0.4.0 tag) and F2 (PR #234) shipped in
v0.5.0 (2026-11-19). Shaped 2026-11-19 by `/shape #60 --auto` under the v0.5 brief's
Autonomy grant; [ADR 0012](adr/0012-operator-applied-hardening.md) accepted
under the same grant, not yet read by a human. Phases are marked F1…F3.
F1 and F2 are placed in v0.5 MVP, the milestone #60 is in; F3 (#176) is in
v0.7 and has no plan section yet. They build on the sshd and
sysctl auditors (v0.1) and `internal/setup` (R6, D6). Issues #199–#200;
#60 closes with F2.

## Question

The nightly audit tells an operator that `PasswordAuthentication` is on or
that `kernel.randomize_va_space` is 0, but only as text. Can warden show the
exact change and make it, safely, when the operator asks? #60 scopes this to
the sshd and sysctl auditors; the other auditors and CIS profiles are F3
(#176, v0.7).

## Short answer

The two auditors attach a typed **fix** to each finding they can fix: a
setting, its value and the warden-owned file it goes in. `warden harden plan`
runs them and prints a unified diff of those files. `sudo warden harden
apply` is the only thing that writes. It runs from the operator's shell,
never from the daemon, the enforcer, a job or the dashboard (ADR 0012). It
backs up, writes two files only (an sshd drop-in and a sysctl.d file),
checks `sshd -t` before reloading, and rolls sshd changes back on its own
unless the operator confirms from a new SSH session. `warden harden
rollback` restores any backup. Nothing is applied on its own, and nothing is on by default: plan
only reads.

## What warden has today

Checked on origin/main 84c499b, 2026-11-19.

- `model.Finding` has `Remediation` as free text and no machine-readable fix
  (`pkg/model/model.go:294-301`).
- `auditor.sshd` parses `sshd_config` and its `Include`d files with
  first-value-wins, ignoring `Match` blocks (`modules/auditor/sshd/sshd.go:52-93`).
  It reports six checks, each with a text fix ("Set PasswordAuthentication no")
  (`sshd.go:113-131`).
- `auditor.sysctl` reads `/proc/sys` against a table of 15 expected values
  (`modules/auditor/sysctl/sysctl.go:29-45`). Its text fix is
  `sysctl -w … and persist it in /etc/sysctl.d/` (`sysctl.go:77`).
- Auditors are read-only by rule (`modules/CLAUDE.md`, "Rules for each kind").
- `internal/setup` already writes root-owned config from an operator command:
  `WriteConfig` copies the old file to `<path>.bak-<time>` and writes
  atomically (`internal/setup/write.go:22-36`, `:39`). `setup.System` has
  `Root` and `Run` so tests use a fake file tree and fake commands
  (`internal/setup/system.go:25-37`).
- The daemon runs with `ProtectSystem=strict` (`deploy/systemd/warden.service:29`),
  so it could not write `/etc/ssh` even if a bug tried.
- ADR 0006 (accepted) puts privileged or heavy work in one-shot jobs that
  "never act" (`docs/adr/0006-one-shot-jobs.md`, decision point 5). The job
  pattern is on main since I7 (#52): each job is its own subcommand and unit
  (`warden scan` with `warden-scan.service`, `warden audit runtime` with
  `warden-runtime.service`). There is no generic job runner.
- On the lab distros (Debian 12, Ubuntu 22.04 and 24.04), the stock
  `sshd_config` starts with `Include /etc/ssh/sshd_config.d/*.conf`, so a
  drop-in there wins over later lines. This is an assumption until F2 checks
  it on each lab VM; F1 does not rely on it (it reads the effective config).

## F1: typed fixes and `warden harden plan`

- `model.Fix`: `{kind: "sshd" | "sysctl", key, value, risk}`, at most one per
  finding, as `Finding.Fix *Fix` (omitted when nil). The text `Remediation`
  stays. `make gen-types` (`Finding` is in the dashboard's types).
- `auditor.sshd` and `auditor.sysctl` fill `Fix` for every check that has a
  safe single value. The auditors still only read. `PermitRootLogin` is
  fixed to `prohibit-password`, never `no`. Some fixes are **risky**, and
  apply takes them only when named with `--only`:
  - `password-auth` (a host whose users have no key would lock out);
  - `kbd-interactive` (depends on PAM);
  - sysctl keys that can't be undone until a reboot
    (`kernel.unprivileged_bpf_disabled`);
  - `rp_filter` (breaks some multi-homed, Docker and Kubernetes hosts).
- `internal/harden` (new package): takes findings and returns a plan, one
  entry per fix.
  - Each entry says which file it changes, the line it adds or replaces,
    whether it can take effect, and why not.
  - An sshd fix takes effect only if no file read earlier sets the key
    (another drop-in sorting before `10-warden.conf`, or the main file before
    its `Include`) and no `Match` block sets it. The planner checks this by
    walking sshd's read order itself, with the warden drop-in inserted where
    an `Include` glob would pick it up (`sshd -T` shows the result but not
    which file set it). Run as root, it reads every included file, including
    cloud-init's `50-cloud-init.conf`, which is often mode 0600. Without
    root it says the result is partial and lists the files it couldn't
    read.
  - A sysctl fix is checked against `/etc/sysctl.conf` and every
    `/etc/sysctl.d` file that sorts after the warden file. `sysctl --system`
    applies `/etc/sysctl.conf` last, so a value set there is reported as an
    override, not written.
  - The two files are fixed in code: `/etc/ssh/sshd_config.d/10-warden.conf`
    and `/etc/sysctl.d/99-warden.conf`, each with a header saying warden
    wrote it and how to undo it. They are not configurable (a "Keep
    hardcoded" item in the extensibility map).
- `warden harden plan [--json] [-o FILE]` loads the config and runs the two
  auditors in process, with no daemon needed. It prints one unified diff per
  file (what a plain apply writes, so risky fixes are not in it), then every
  entry with its status. `-o` saves the plan
  with a SHA-256 of every file it read, for F2's `apply FILE`. It writes
  nothing else.
- No config keys.

Failure modes: none new in the daemon. A plan that can't read a file prints
what it skipped and marks itself partial. An unreadable `sshd_config` exits 1.

Tests: table-driven planner tests on fake trees:
- sshd: a drop-in that sorts first, `Include` missing, `Include` after the
  setting, an earlier `00-*.conf` that overrides, a `Match` block that sets
  the key, a value already right, a partial (unreadable) include;
- sysctl: fake `/proc/sys`, and an override in `/etc/sysctl.conf`;
- the diff output, the plan file and its hashes, both auditors' `Fix`
  values, and the generated types.

Proof: `warden harden plan` runs on a fixture tree with `PasswordAuthentication
yes`, `X11Forwarding yes`, an earlier drop-in setting `MaxAuthTries 6`, and
`kernel.randomize_va_space = 0`. It prints a diff adding `X11Forwarding no`
to `10-warden.conf` and `kernel.randomize_va_space = 2` to `99-warden.conf`,
lists `PasswordAuthentication no` as risky and `MaxAuthTries` as overridden,
and changes nothing on disk.

Files: `pkg/model`, `modules/auditor/sshd`, `modules/auditor/sysctl`,
`internal/harden` (new), `cmd/warden/harden.go` (new), `web/src/api/gen`,
docs/install.md, docs/extensibility-map.md, CHANGELOG.

## F2: `warden harden apply`, `rollback` and `confirm`

- `sudo warden harden apply [FILE] [--only ID,…] [--yes] [--confirm 120s]`:
  - It applies a plan saved with `-o`, or works one out fresh and shows it.
    It refuses a saved plan when any file it hashed has changed since.
  - It asks before writing unless `--yes`, and refuses unless euid is 0.
  - It never runs from the daemon, the enforcer, a job or an API (ADR 0012).
    There is no ctl or web endpoint that starts it.
  - Risky fixes need `--only`. For `password-auth`, apply first checks that
    `SUDO_USER` (and root, when `PermitRootLogin yes` lets root log in with a
    password today) has a non-empty
    `authorized_keys` under the configured `AuthorizedKeysFile`, and refuses
    otherwise.
- **Backup first:** the current content of both files (or "absent"), plus
  the live value of every sysctl key it will change, go to
  `/var/lib/warden/harden/<time>/` with a manifest. Only after that are the
  files written atomically with mode 0644, reusing `internal/setup`'s write
  and backup helpers.
- **sshd:**
  - `sshd -t` checks the result before anything reloads. If it fails, the
    backup goes back and sshd is never reloaded with a bad file.
  - apply finds the unit with `systemctl show` (`ssh` on Debian and Ubuntu,
    `sshd` elsewhere) and reloads it. If the unit is inactive because only
    the socket runs (Ubuntu 24.04's `ssh.socket`), there is nothing to
    reload: new connections start `sshd`, which reads the new file.
  - It reads the effective config back with `sshd -T` and checks every value
    it applied. A mismatch restores the backup and reloads again.
  - A reload keeps the current session.
- **Confirm window**, on by default whenever an sshd fix is applied (like
  `netplan try`):
  - apply starts a transient `systemd-run --on-active=120s warden harden
    rollback --to <time>` timer and asks the operator to log in from a new
    SSH session and run `sudo warden harden confirm`.
  - Without the confirm, the timer restores the backup. The timer can only
    restore.
  - `--confirm 0` skips the window, for config-management runs.
- **sysctl:** `sysctl --load /etc/sysctl.d/99-warden.conf`, then a read back
  from `/proc/sys`. A key the kernel refuses is reported, and the rest stay.
  Where `/proc/sys` is read-only (a container), apply says so and writes
  nothing for sysctl.
- `warden harden rollback [--to <time>]` restores the latest (or a named)
  backup. It checks `sshd -t`, reloads, and sets the saved live sysctl
  values back with `sysctl -w`. A key that can't be undone until a reboot is
  named.
- `warden harden status` lists the backups, what each apply changed, and
  whether a confirm window is open.
- **The daemon hears about it:**
  - apply, rollback and an expired confirm window each send a `host.harden`
    event (`result`: `applied`, `failed` or `rolled_back`) over the ctl
    socket when the daemon runs. The daemon counts them in
    `warden_harden_total{result}` and keeps the events.
  - The sshd and sysctl auditors report a finding when a warden-written file
    was changed by hand (`warden-file-edited`: each file carries a
    `# warden-sum:` line over its settings), or when a fix no longer holds
    (`warden-fix-lost`).
- No config keys. Nothing applies on its own: no unit, no schedule, no
  `--auto`.

Failure modes: `sshd -t` fails, the reload fails, the read back disagrees,
a sysctl key is refused, or the confirm window expires.
- Each is reported on the terminal with the backup it restored, and apply
  exits non-zero.
- The daemon sees it as `warden_harden_total{result="failed"|"rolled_back"}`.
- A hand-edited warden file shows as an audit finding.
- docs/failure-modes.md gets a line for each.

Tests: with a fake `setup.System` (fake root, scripted `sshd -t`, `sshd -T`,
`systemctl` and `sysctl`):
- a clean apply, and the stale-plan refusal;
- `sshd -t` failing (files restored, no reload);
- a read-back mismatch (restored, reloaded);
- the confirm timer's command line, and rollback restoring live sysctl values;
- a non-root refusal, `--only` with a risky id, and the `authorized_keys`
  preflight;
- the ctl events and their metric.

Proof: on each lab VM (`make vm-lab`: Debian 12 and Ubuntu 22.04 / 24.04,
including Ubuntu's socket-activated sshd and a cloud-init drop-in in mode
0600):
- `warden harden plan` shows sshd and sysctl diffs from the audit findings.
- `sudo warden harden apply --yes` writes a backup, runs `sshd -t` and
  reloads. A new SSH login with the lab key works, and `confirm` closes the
  window.
- A second apply left unconfirmed rolls itself back after the window.
- `warden harden rollback` restores the backup.
- The nightly audit, run before and after, shows the findings cleared and
  then back.
- Nothing applies on its own.

Files: `internal/harden`, `cmd/warden/harden.go`, `internal/ctl` (the event
message), `internal/core` (counting it), `modules/auditor/sshd`,
`modules/auditor/sysctl` (drift findings), `deploy/vm-lab` (a scenario step),
docs/install.md, docs/failure-modes.md, CHANGELOG.

## Invariants

- **Out of the daemon and the enforcer.** apply and rollback are operator
  commands, run with sudo; the only automatic step is the confirm timer,
  which can only restore a backup. The daemon (`ProtectSystem=strict`), the enforcer
  and jobs never write `/etc/ssh` or `/etc/sysctl.d` (ADR 0012).
- **Auditors stay read-only.** A `Fix` is data on a finding; only the CLI
  writes.
- **Safe defaults.** Nothing is configured and nothing runs on a schedule.
  Risky fixes need `--only`. sshd changes roll themselves back unless
  confirmed from a new session.
- **The LLM is advisory.** No model or chat tool can call apply. The agent
  (A2/A4) may mention `warden harden plan` in text only.
- **Keep hardcoded.** The two target files and the set of fixable settings
  live in code. A new fixable setting is a code change with a test.

## Alternatives considered

- **B: approve in the dashboard, apply as an ADR 0006 job.** The dashboard
  shows the fix, the operator approves, and the daemon queues a root `warden
  harden` job. It lost because it creates a path from the web token to a root
  write of `sshd_config`: a stolen token could lock the host out. It would
  also amend ADR 0006 ("jobs never act"), and it waits for I7's job runner.
  It can come later on top of F1's typed fixes if operators ask for it.
- **C: plan only, export a script.** `warden harden plan --format sh|ansible`
  writes a script, and warden never writes. It is the smallest, but the
  safety work is exactly what matters for this task (backup, `sshd -t`,
  reload, read back, rollback), and C leaves it all to the operator.
  `plan --json` keeps that door open for config-management users.
- **Ruled out:** an enforcer action kind for fixes. It would grow the
  enforcer beyond bans (ADR 0002).

## Order and milestones

| Phase | Issue | What | Needs | Suggested milestone |
|---|---|---|---|---|
| **F1** | #199 | typed fixes, `warden harden plan` (read only) | — | v0.5 MVP |
| **F2** | #200 | `apply`, `rollback`, `confirm`, `status`, lab proof | F1; ADR 0012 | v0.5 MVP |

#60 closes with F2. F3 (#176, v0.7) adds fixes from the other auditors and
CIS profiles on the same `model.Fix`. It has no section in this plan yet: it
needs one (through `/shape`) and an amendment to ADR 0012 point 2 for each
new target file, before any code.

## Open questions

- Does every lab distro's stock `sshd_config` include `sshd_config.d/*.conf`
  first? Assumed yes (Debian 12, Ubuntu 22.04 / 24.04). F1's planner checks
  each host anyway, and F2 records it on each lab VM.
- Should `PasswordAuthentication no` ever be offered without `--only`?
  Assumed no: warden can't tell whether every user has a working key.
- Is no reload enough where sshd is socket-activated (Ubuntu 24.04's
  `ssh.socket`)? Assumed yes, since each new connection starts `sshd`, which
  reads the config. F2 checks it on the Ubuntu 24.04 VM.
- Should the confirm window be on by default for sshd fixes? Assumed yes
  (the critique's lockout case: `sshd -t` checks syntax, not whether anyone
  can still log in).
