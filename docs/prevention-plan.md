# Plan: from detection to prevention (exec blocking, memory scanning, self-protection)

Status: planned (2026-11-18). Phases are marked K1…K8 (issues #89–#96 in the
milestones named below). They build on the [integrations plan](integrations-plan.md)
(I7 YARA jobs), the eBPF work already on the [roadmap](roadmap.md) (v0.9,
`source.ebpf` #58, X4 #57), [ADR 0006](adr/0006-one-shot-jobs.md) (one-shot
jobs) and need [ADR 0009](adr/0009-in-kernel-prevention.md) (proposed). Kernel
versions, distribution defaults and rule licences below were written from
memory on 2026-11-18 and are listed as gates: recheck each one when its phase
starts. Replanned 2026-11-19: see [MVP plan](mvp-plan.md).

## Question

warden reads logs, so it sees what services report and acts on network
addresses. An EDR sees what runs on the machine and can stop it. Three
capabilities separate the two:

- **Real-time exec blocking:** refuse to start a program, synchronously,
  before its first instruction runs (a webshell spawning `sh`, a miner
  dropped in `/tmp`, a payload executed from memory).
- **Memory scanning:** find code that never touches disk (memfd payloads,
  injected shellcode, implants in an interpreter's heap), and catch the
  moment memory turns executable.
- **Kernel-level self-protection:** an attacker who gets root should not be
  able to quietly kill warden, unload its programs, or rewrite its config.

How does warden get there without breaking what it stands for: deterministic
decisions, models that never act, monitor before enforce, a small privileged
part, no cgo, every action reversible?

## Short answer

| Capability | Mechanism | Where it runs | Milestone |
|---|---|---|---|
| Know whether the host *can* do any of this | `auditor.kernel` + `warden scan kernel`: lockdown, Secure Boot, active LSMs, BPF LSM, fanotify, module signing, taint, unknown BPF programs, hidden modules | daemon (unprivileged checks) + one-shot job (privileged) | v0.7 (K1) |
| Memory scanning, polled | `warden scan memory`: fileless indicators from `/proc` and YARA over executable anonymous memory of selected processes | one-shot job, no network, `CAP_SYS_PTRACE` | v0.7 (K2) |
| Process, file and kernel telemetry | `warden sensor`: CO-RE eBPF programs (cilium/ebpf, no cgo), events to the daemon | new root process, no network | v0.9 (K3) |
| Exec rules in **monitor** | BPF LSM `bprm_check_security` in audit mode; fanotify `FAN_OPEN_EXEC_PERM` on kernels without BPF LSM; backtest over stored exec events; scans triggered by suspicious events | sensor (in-kernel decision) → daemon (record, backtest) | v0.9 (K4) |
| Exec rules **enforced** | same programs return `-EPERM`, after the operator promotes the pack; never-deny list checked by the sensor; leases | in-kernel | v0.9 (K5) |
| Memory protections | W^X for chosen units (`file_mprotect`, `mmap_file`), no ptrace or `process_vm_writev` into other processes, memfd exec denied | in-kernel | v0.9 (K6) |
| Self-protection | BPF LSM hooks guarding warden's processes, files, BPF objects and maps; signed maintenance windows; heartbeat and drift alerts | in-kernel + sensor + enforcer | v0.9 (K7) |
| Tamper evidence for a fleet | hub notices silent or drifted hosts; optional TPM / IMA measurements | hub | v1.0 (K8) |

The principle that makes this fit warden: **the kernel only enforces
decisions that were made earlier, by an operator, on deterministic rules.**
Rule packs already work this way for network bans: written as data, tested,
backtested on stored events, run in monitor, then promoted. Exec and memory
rules follow the same path. What changes is where the verdict is applied:
inside the kernel, in microseconds, because a round trip to the daemon on
every `execve` is neither fast nor safe (the daemon is the component that
reads attacker-controlled input).

```
                 ┌──────────────────── warden sensor (root, no network) ─────────────────────┐
 execve, mmap,   │  BPF LSM programs (pinned) ── policy maps ◄── validated rule set          │
 ptrace, bpf(),──►  │ verdict in-kernel (allow / audit / deny)     ▲ never-deny, caps, leases │
 kill, open      │  ring buffer ─► typed events ─────────────────┼──────────────► daemon     │
                 └───────────────────────────────────────────────┼──────────────────────────┘
                                                                 │ rule sets (proposals)
        daemon: store, backtest, correlation, dashboard ─────────┘   operator promotes
        suspicious process ─► request ─► warden scan memory (job) ─► findings ─► daemon
```

## Where the ideas come from

| Project | Licence | Take | Leave |
|---|---|---|---|
| **Tetragon** (Cilium) | Apache-2.0; BPF programs under a GPL-compatible licence | in-kernel filtering before events reach user space; enforcement as `-EPERM` or `SIGKILL`; policy as data | kprobe + `bpf_override_return` as the primary path (needs an error-injection kernel option, works only on whitelisted functions); Kubernetes-first model |
| **KubeArmor** | Apache-2.0 | BPF LSM enforcement with an audit mode; per-workload allowlists | its CRDs |
| **Tracee** (Aqua) | Apache-2.0 | signatures over event sequences; detection of hidden modules and unknown BPF programs | its signature runtime |
| **Falco** | Apache-2.0 | rule vocabulary (macros, lists, exceptions); maturity tags | detection-only scope |
| **fanotify AV scanners** (ClamAV on-access) | GPL-2.0 | exec permission events as a fallback without BPF LSM | marking whole filesystems (latency, deadlock risk) |
| **Landlock / systemd** | kernel / LGPL | unprivileged sandboxing and `NoExecPaths=`, `MemoryDenyWriteExecute=` as the cheapest prevention for units you control | — |
| **IMA / IPE / dm-verity** | kernel | integrity-based allowlisting (only signed or measured code runs) | as a default: it needs distro or image support; listed as a K1 audit and a K8 attestation source |

warden never ships a **loadable kernel module**. BPF programs pass the
verifier, cannot crash the kernel, and unload cleanly; a module does none of
that and needs signing per kernel. BPF LSM programs must carry a
GPL-compatible licence, so warden's BPF C sources are dual-licensed
(BSD-2-Clause OR GPL-2.0), while the Go code stays Apache-2.0.

## Phases

### K1: kernel posture and readiness audit (v0.7 Runtime exploits, #89)

Before blocking anything, tell the operator what this host can do and what
is already weak.

- `auditor.kernel` (unprivileged, in the daemon): lockdown mode
  (`/sys/kernel/security/lockdown`), Secure Boot state, active LSMs
  (`/sys/kernel/security/lsm`: is `bpf` in the list? `landlock`? AppArmor or
  SELinux enforcing?), BPF LSM and fanotify permission support from the
  kernel config, BTF present (`/sys/kernel/btf/vmlinux`), `kernel.modules_disabled`,
  `module.sig_enforce`, `kernel.unprivileged_bpf_disabled`,
  `kernel.yama.ptrace_scope`, `kernel.kexec_load_disabled`,
  `kernel.kptr_restrict`, taint flags (unsigned or out-of-tree modules).
- `warden scan kernel` (one-shot job, root, no network): loaded BPF programs
  and links compared with the previous run and with what warden itself
  loaded (an unknown LSM or tracepoint program is how eBPF rootkits hide);
  modules seen in `/proc/modules`, `/sys/module` and `kallsyms` compared
  (a module in one and not the others is hidden).
- A **readiness verdict** in `warden doctor` and the Posture page: "exec
  prevention: available (BPF LSM)", "available in fallback mode (fanotify)",
  or "not available: add `bpf` to `lsm=` on the kernel command line".
  Several distribution kernels build BPF LSM but leave it out of the default
  `lsm=` order.
- Findings carry remediation text; nothing is changed (`warden harden`,
  v0.5 and v0.6, may apply them).

Proof: fixtures for each check; on the VM lab, toggling `lsm=`, lockdown and
`modules_disabled` changes the findings; loading a test BPF program shows as
new in `warden scan kernel`.

### K2: memory scanning as a one-shot job (v0.7 Runtime exploits, #90)

Polled, no eBPF needed. Reuses I7's job, rules and yargo engine.

- `warden scan memory`, a job under ADR 0006: root with only
  `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`, `PrivateNetwork=yes`, CPU and IO
  quotas, its own timer (default hourly) and on-demand runs.
- **Targets:** processes of configured units, users or cgroups (web
  servers, PHP-FPM, app runtimes, containers), plus any process that shows a
  fileless indicator:
  - executable is `memfd:` or `(deleted)`;
  - executable lives in a writable place (`/tmp`, `/dev/shm`, `/var/tmp`,
    upload directories);
  - anonymous memory that is executable (`r-x` or `rwx`, not file-backed),
    outside a list of known JITs (JVM, V8, PHP's opcache JIT, LuaJIT, .NET);
  - `LD_PRELOAD` in its environment, or `/etc/ld.so.preload` present;
  - `comm` that does not match the executable's name.
- **What is scanned:** the executable image of memfd or deleted binaries, and
  executable anonymous regions, read through `/proc/<pid>/mem`, with caps per
  region, per process and per run. YARA rules for Linux implants, miners,
  reverse shells and webshell loaders; licences checked per source and
  attributed in findings, as in I7.
- **Output:** `process.suspicious` and `memory.yara` events over the ctl
  socket. They correlate with web and SSH incidents (the PHP-FPM worker that
  served the request from 198.51.100.7 now holds a miner). The job never
  kills or dumps anything; a dump for forensics is a later, explicit feature.
- `kernel.yama.ptrace_scope=3` blocks reading other processes' memory even
  for root. The job reports "not scanned" with the reason, and K1 explains it.

This replaces the "process-memory scanning" exclusion in the
[integrations plan](integrations-plan.md#out-of-scope): it stays out of the
daemon and out of the enforcer, as that plan required, by being a job.

Proof: a test process with a memfd-executed payload and an `rwx` region
holding a test string is found; a JIT runtime under load is not flagged;
the scan stays inside its CPU quota.

### K3: `warden sensor`, the kernel telemetry process (v0.9 Kernel and prevention, #91)

Makes `source.ebpf` (#58) concrete, under ADR 0009.

- A fourth process from the same binary: `warden sensor`. Root with the
  capabilities needed to load and attach BPF programs (`CAP_BPF`,
  `CAP_PERFMON`, and `CAP_SYS_ADMIN` where the kernel still requires it for
  LSM attachment), `PrivateNetwork=yes`, no actuators, no YAML parsing of
  attacker input. It talks to the daemon over its own unix socket with typed,
  bounded messages.
- BPF programs written in C, compiled to CO-RE objects with bpf2go and
  **committed**, so the Go build stays cgo-free and needs no clang; CI
  rebuilds them and fails on drift (like `make gen-types`).
- Kernel floor: BTF and the BPF ring buffer (5.8 and later, or distribution
  backports such as RHEL 9's 5.14). Older kernels: sensor off, K2 still works.
- **Events:** process exec and exit with ancestry (parent chain up to the
  unit), uid, cgroup and systemd unit, executable path, inode and its class
  (package-owned, writable directory, memfd, deleted); outbound `connect`;
  writes, renames and `chmod +x` under watched paths; module loads; `bpf()`
  program and link operations; `ptrace` and `process_vm_writev`; memory
  turning executable. Filtered in-kernel by unit and path so the ring buffer
  carries what rules can use, not every syscall.
- In the daemon: `source.sensor` turns them into ordinary events (`kind:
  process.exec`, `file.exec_bit`, …) that threshold rules, correlation,
  evidence and the dashboard already understand. Process trees on the
  incident page.
- Respects X4 (#57): off by default when another EDR is detected.

Proof: replayable fixtures of sensor output; on the VM lab, a web request
that runs `id` through a test webshell shows up as one incident with the HTTP
request and the process tree.

### K4: exec and memory rules in monitor (v0.9 Kernel and prevention, #92)

- A new pack section, `exec:`, compiled by the daemon into a rule set and
  handed to the sensor as a proposal:

  ```yaml
  exec:
    - id: webserver-spawns-shell
      subject: { unit: "nginx.service|php*-fpm.service", user: "www-data" }
      exec:    { path: "/bin/*sh|/usr/bin/*sh|/usr/bin/curl|/usr/bin/wget|/usr/bin/nc*" }
      decide:  deny
    - id: exec-from-writable
      subject: { unit: "*" }
      exec:    { class: writable }          # /tmp, /dev/shm, /var/tmp, upload dirs
      decide:  deny
    - id: fileless-exec
      subject: { unit: "*" }
      exec:    { class: "memfd|deleted" }
      decide:  deny
  ```

  Subjects: unit, cgroup or container, user, an ancestor's executable.
  Objects: path glob, path class, interpreter plus script for `sh -c`,
  `python -c` and friends. Rules are tables the BPF program looks up, not
  code.
- **Monitor mode only** in this phase: the BPF LSM program decides as it
  would, allows, and emits "would have denied" with the full context. On a
  kernel without BPF LSM, fanotify `FAN_OPEN_EXEC_PERM` on the writable
  mounts only (never the root filesystem) gives the same audit for
  path-based rules.
- **Backtest** on load against stored `process.exec` events of the last
  7 days, as for rule packs: how many execs, which units, which would have
  broken (a deny that hits a package upgrade or a cron job is a sign the rule
  is wrong).
- **Event-triggered memory scans:** a fileless exec, an `rwx` mapping or a
  ptrace attach asks the K2 job to scan that process now.
- Shipped packs `exec-webserver`, `exec-writable`, `exec-fileless` with tests
  (pack tests gain process-event samples). Atomic Red Team's Linux tests
  (MIT) as attack corpus; package upgrades, unattended upgrades,
  `docker build` and a CI runner as benign corpus.

Proof: the corpus test passes (every attack audited, no benign exec
audited); the overhead budget holds (below 5% on an exec-heavy loop and on
a package upgrade).

### K5: exec rules enforced (v0.9 Kernel and prevention, #93)

- **Promote** an exec pack (operator only, per version, exactly like rule
  packs and feeds). The sensor switches its maps from audit to deny; the LSM
  hook returns `-EPERM`, the exec fails, and the event says which rule
  refused it.
- **Never-deny** in the sensor's own config, checked by the sensor whatever
  the daemon sends (the counterpart of the enforcer's never-touch): PID 1 and
  systemd, `sshd` and the login sessions it starts, package managers and
  their maintainer scripts (dpkg, rpm, apt, dnf, unattended-upgrades),
  warden's own units, console logins. A rule set whose subject could match
  them is refused.
- **Caps** (rules, paths, subjects) in the sensor's config. A compromised
  daemon can propose at most a capped, never-deny-respecting rule set, and
  only operator-promoted packs reach deny.
- **Leases.** An enforced rule set carries an expiry (default 7 days) that
  the sensor renews while it is healthy. If the sensor is gone (crashed,
  uninstalled badly) the pinned programs fall back to audit at expiry, so a
  broken install cannot block a host forever. Self-protection (K7) is what
  stops an attacker from stopping the sensor.
- fanotify fallback in enforce mode only for path rules on marked mounts,
  with a watchdog: if the sensor does not answer in time, it is restarted and
  the mark removed (fanotify itself waits forever).
- The response actuator `kill_proc` (#58) stays a separate, after-the-fact
  action through policy and the enforcer.

Proof: on the VM lab, the webshell request returns an error instead of
output; `apt upgrade`, `unattended-upgrades` and an SSH login keep working;
removing the sensor without the uninstaller reverts to audit at lease end.

### K6: memory protections (v0.9 Kernel and prevention, #94)

- Per-unit, in-kernel, monitor first like K4/K5:
  - **W^X:** deny `mprotect` / `mmap` that makes anonymous memory
    executable, for units listed (with a JIT allowlist).
  - **No memfd exec** for listed units (`mmap_file` / `bprm_check_security`
    on memfd files).
  - **No cross-process access:** deny `ptrace` attach and
    `process_vm_writev` from web and app units to other processes.
- For units the operator controls, warden recommends the systemd equivalent
  (`MemoryDenyWriteExecute=yes`, `NoExecPaths=`, `SystemCallFilter=`) through
  `warden harden` (v0.5 and v0.6); the BPF path is for live rollout with monitor mode and
  for units that cannot be edited.

Proof: a test process in a protected unit cannot `mprotect` a page to
executable or attach to another process; the JIT allowlist keeps a Node.js
service working.

### K7: self-protection and break-glass (v0.9 Kernel and prevention, #95)

Threat: an attacker with root wants warden silent before doing anything
noisy.

- **BPF LSM hooks that guard warden**, attached by the sensor:
  - signals (`task_kill`) to warden's processes, except from PID 1 and
    warden itself;
  - `ptrace` of warden's processes;
  - writes, renames, unlinks and `chmod` on the binary, units,
    `/etc/warden`, `/var/lib/warden` and warden's bpffs pins, except by
    warden's processes;
  - `bpf()` commands that detach or replace warden's links and programs or
    write its maps, except by the sensor;
  - optional, off by default: deny module loading after boot
    (`kernel_read_file` / `kernel_load_data`), the in-kernel cousin of
    `kernel.modules_disabled=1`.
- **Pinned links.** Programs stay attached when the sensor exits, so killing
  the sensor does not remove protection; systemd restarts it, and it
  re-adopts its pins.
- **Drift checks** for what LSM hooks cannot see well: the enforcer compares
  `table inet warden` with its state every minute and restores it, alerting
  on any difference; the sensor checks its programs are still attached.
- **Signed maintenance windows.** Upgrades, config edits by hand and
  uninstalling need protection lowered. `warden maintenance start --for 30m`
  asks the sensor for a nonce and needs it signed by an **operator key**
  (Ed25519, public key in the sensor's config, private key off the host).
  A root attacker on the host has no key. Package scripts print the command
  when protection blocks them. Break-glass without the key: boot with
  `warden.disarm=1` on the kernel command line (needs console or
  provider-panel access).
- **Heartbeat.** `reporting.heartbeat` pings an external URL (an uptime
  monitor) every minute with a signed status; silence is the alert.
  Decisions and actions are hash-chained in the store so a later edit shows.
- **Honest limits**, in the docs and in the K1 readiness verdict: root with
  module loading, `/dev/mem`, kexec or a different kernel at boot can disable
  any of this. Secure Boot with `lockdown=integrity`, module signature
  enforcement and `modules_disabled` close most of those doors; K7 buys time
  and makes tampering loud, it does not make root powerless.

Proof: on the VM lab, as root: `kill -9`, `systemctl stop`, editing the
config, `bpftool link detach` and `nft flush table inet warden` all fail or
are reverted and alerted; a signed maintenance window allows an upgrade;
`warden.disarm=1` boots with protection off.

### K8: fleet tamper evidence (v1.0 Fleet, #96)

- warden-hub (#61) tracks each host's heartbeat, sensor state, loaded
  program hashes and policy versions; a host that goes silent or drifts is
  an incident on the hub.
- Optional measured boot: where TPM 2.0 and IMA are present, the hub checks
  a quote over the measurements of warden's binary and policy.
- Exec packs distributed as signed rule feeds (R10, #23).

Proof: stopping a VM's sensor without a maintenance window raises a hub
incident within two heartbeats.

## Order and milestones

| Milestone | Phases | Depends on |
|---|---|---|
| v0.7 Runtime exploits | K1 #89, K2 #90 | ADR 0006; K2 reuses I7's job and rules |
| v0.9 Kernel and prevention | K3 #91, K4 #92 | ADR 0009; K3 implements #58's source; X4 #57; K4's `exec:` section registers through G6 #134; #58's `kill_proc` and egress actuators need G8 #136 ([extensibility map](extensibility-map.md#g8-action-kind-registry-and-composite-actuators)) |
| v0.9 Kernel and prevention | K5 #93, K6 #94, K7 #95 | K3, K4; ADR 0009 accepted |
| v1.0 Fleet | K8 #96 | warden-hub #183, R10 #23 |

Replanned on 2026-11-19: the old v0.7 eBPF and v0.9 Prevention are one
milestone, v0.9 Kernel and prevention, and K1 and K2 moved to v0.7 Runtime
exploits. Doing K1 and K2 early is deliberate. They need no kernel code, make the host
safer at once, and K1's readiness verdict tells operators (and us) how many
hosts can run K4–K7 at all.

## ADRs this needs

- [ADR 0009](adr/0009-in-kernel-prevention.md) (proposed): a fourth process
  (`warden sensor`); in-kernel decisions limited to operator-promoted,
  deterministic rule sets; never-deny and caps in the sensor; leases;
  self-protection with signed maintenance windows; no kernel modules;
  dual-licensed BPF code. It amends ADR 0002 (process model) and narrows
  ADR 0008's "out of the path" to network traffic.
- ADR 0006 point 3 gains the memory-scan job (`CAP_SYS_PTRACE`, no network).

## Gates (recheck when the phase starts)

- BPF LSM in default `lsm=` per distribution (Debian 12/13, Ubuntu 22.04/24.04,
  RHEL / Rocky 9 and 10); capabilities needed to attach LSM programs on each.
- Ring buffer, BTF and `bpf_loop` availability on RHEL 9's 5.14 kernel.
- `lockdown=confidentiality` vs the helpers the sensor uses (it restricts
  reading kernel memory from BPF); target `lockdown=integrity` compatibility.
- fanotify permission events enabled in each distribution kernel.
- Licences of YARA sources for K2 (YARA Forge, signature-base DRL, Elastic
  protections-artifacts under Elastic License 2.0 cannot be bundled).
- Atomic Red Team licence and test selection for the K4 corpus.
- Interaction with AppArmor / SELinux and with another EDR's BPF programs
  (LSM programs stack; two fanotify permission listeners add latency).

## Out of scope

- **Kernel modules** of any kind.
- **Decisions by models in the kernel path.** The analyst and chat agent may
  draft exec rules for review (ADR 0004 / 0005); they cannot promote them,
  and nothing a model writes reaches deny without the operator.
- **Inline network prevention** (ADR 0008 stands for traffic).
- **Quarantine or deletion of files, memory dumps**: need their own ADR
  (typed, reversible actions).
- **Windows and macOS.**
- **Full allowlisting** (only signed code runs) as a default: available
  later through IMA / IPE where the distribution supports it, not built by
  warden.

## Sources

- BPF LSM: https://docs.kernel.org/bpf/prog_lsm.html
- fanotify: https://man7.org/linux/man-pages/man7/fanotify.7.html
- Kernel lockdown: https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html
- Landlock: https://docs.kernel.org/userspace-api/landlock.html
- IPE: https://docs.kernel.org/admin-guide/LSM/ipe.html
- cilium/ebpf and bpf2go: https://github.com/cilium/ebpf
- Tetragon enforcement: https://tetragon.io/docs/concepts/enforcement/
- KubeArmor: https://github.com/kubearmor/KubeArmor
- Tracee: https://github.com/aquasecurity/tracee
- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team
- systemd sandboxing: https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html
