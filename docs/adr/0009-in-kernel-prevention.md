# ADR 0009: In-kernel prevention through a separate sensor process

**Status:** proposed (2026-11-18). Amends ADR 0002; narrows ADR 0008.

**Context.**

- **The gap.** warden acts on network addresses after it has read evidence in
  logs. A webshell that spawns a shell, a miner dropped in `/tmp` or a payload
  run from memory finishes before any log line reaches warden, and banning
  the source address does not stop a process already running.
- **What prevention needs.** Refusing an `execve`, an `mprotect` to
  executable, or a `ptrace` has to happen synchronously, inside the syscall.
  Asking the daemon would add a user-space round trip to every exec, and the
  daemon is the component that parses attacker-controlled input.
- **What exists.** ADR 0002: an unprivileged, networked daemon and a small
  root enforcer that applies typed actions. ADR 0006 (proposed): one-shot
  jobs. ADR 0008: warden stays out of the traffic path. The roadmap already
  plans `source.ebpf` and process actuators for v0.7 (#58).
- **Mechanisms on Linux.** BPF LSM programs (kernel 5.7+, `bpf` in the
  `lsm=` list) can allow or deny at LSM hooks with verifier-checked code.
  fanotify permission events work on stock kernels but put user space in the
  path. Kernel modules can do anything and crash anything.
- **Root.** An attacker with root can stop services, unload programs and edit
  files. warden cannot prevent everything root can do, but it should not be
  silenced quietly.

**Decision.**

1. **A fourth process, `warden sensor`.** Same binary, its own unit. Root
   with only the capabilities needed to load and attach BPF programs, no
   network, no actuators. It loads CO-RE BPF objects built ahead of time
   (cilium/ebpf, no cgo; objects committed and checked in CI), streams typed,
   bounded events to the daemon, and holds the kernel policy. The enforcer
   stays as it is: small, network actions only.
2. **The kernel enforces; it does not decide new things.** In-kernel verdicts
   come from rule sets that are data (pack `exec:` sections), compiled into
   BPF map entries. No model output reaches a deny without an operator.
3. **Monitor, then promote.** Every exec or memory rule set starts in audit
   mode ("would have denied"), is backtested over stored process events, and
   denies only after the operator promotes that pack version (operator only,
   as for rule packs and feeds). Global `policy.mode: dryrun` keeps every
   kernel rule in audit.
4. **The sensor checks what the daemon sends.** Like the enforcer's
   never-touch, the sensor keeps its own **never-deny** list (PID 1, sshd and
   its sessions, package managers, warden's units, console logins) and caps
   on rule counts, and refuses any rule set that could match them.
5. **Leases.** Enforced rule sets expire unless the sensor renews them. If
   the sensor is gone, rules fall back to audit at expiry, so a broken install
   cannot lock a host forever.
6. **Self-protection.** The sensor attaches BPF LSM hooks that refuse
   signals, ptrace, file changes and `bpf()` operations aimed at warden,
   except from warden itself and PID 1. Programs are pinned, so they outlive
   the sensor process. Lowering protection takes a **maintenance window
   signed with an operator key** kept off the host; break-glass is a kernel
   command-line flag at boot. warden sends a heartbeat so silence is visible.
7. **Fallback.** On kernels without BPF LSM, fanotify exec permission events
   on writable mounts only, with a watchdog; never on the root filesystem.
8. **No kernel modules, ever.** BPF C sources are dual-licensed
   (BSD-2-Clause OR GPL-2.0) because LSM programs require a GPL-compatible
   licence; the rest stays Apache-2.0.
9. **ADR 0008 is narrowed, not reversed.** warden stays out of the network
   traffic path. It enters the exec and memory-permission path, in the
   kernel, only for rules the operator promoted.

**Consequences.**

- One more root process and a C/BPF toolchain for contributors who change
  kernel programs (not for those who build warden).
- A wrong promoted rule can stop software from starting. Mitigations:
  monitor and backtest first, never-deny in the sensor, leases, and the
  unchanged rule "every action expires".
- Hosts without BPF LSM get audit and path-based prevention only; `warden
  doctor` says which mode a host can run.
- Self-protection raises the cost of silencing warden but does not beat root
  with module loading, `/dev/mem`, kexec or another kernel. Docs say so;
  Secure Boot with `lockdown=integrity` is the recommended pairing.
- Upgrades on protected hosts need a maintenance window, which packages and
  `install.sh` must handle.
- Coexistence with another EDR (X4): sensor and prevention stay off by
  default when one is present.

**Open questions** (decide before K5):

- On sensor loss, keep enforced rules until the lease ends (default) or drop
  to audit at once? Keeping is safer against an attacker who kills the
  sensor; dropping is safer against a broken install.
- Lease length (7 days proposed) and whether the daemon or only the sensor
  may renew it.
- Where the operator's maintenance key lives for a fleet (hub-issued
  short-lived keys in v1.0?).

See the [prevention plan](../prevention-plan.md).
