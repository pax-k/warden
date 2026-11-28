# ADR 0006: Privileged or heavy work runs as one-shot jobs outside the daemon

**Status:** accepted (2026-11-19, by the operator, for the MVP run). Proposed 2026-11-18. Amends ADR 0002. The 2026-11-28 amendment to point 3 (below) is proposed.

**Context.** ADR 0002 has two long-running processes: the unprivileged,
networked daemon and the root enforcer, which has no network and only applies
typed actions. Two planned features fit neither:

- **Container posture audit** (rule packs plan, R8) needs the Docker API. That
  is root-equivalent, so the daemon must never hold it.
- **YARA file scanning** (integrations plan, I7) has several problems inside the daemon:
  - It reads files under webroots and upload dirs, which the daemon has no reason to read.
  - It burns CPU and IO in bursts.
  - Its engines need executable memory (wazero's compiler for yargo's RE2,
    wasmtime's JIT in `yr`), while the daemon runs with `MemoryDenyWriteExecute=yes`.

Putting either into the enforcer would grow the one component that is meant to be
audited by eye.

**Decision.** Add a third kind of process: the **one-shot job**.

1. **Same binary, its own subcommand and unit.** Each job is a `warden <job>`
   subcommand (`warden scan`, `warden audit-containers`) with its own systemd
   service and timer. It runs, reports and exits.
2. **No network.** Every job unit sets `PrivateNetwork=yes` and
   `IPAddressDeny=any`. Jobs fetch nothing. Rules and compiled rule sets are
   prepared by the daemon (which has network) into a directory the job reads.
3. **Least privilege per job.**
   - Each job gets only what it needs: a dedicated user with group read
     on the configured roots for `scan`, and read-only Docker API access for
     `audit-containers`.
   - The YARA scan unit may drop `MemoryDenyWriteExecute`. No other unit may.
   - CPU and IO are capped with `CPUQuota=`, `IOWeight=` and `Nice=`.
4. **Results go through the ctl socket.** A job sends findings and events to the
   daemon over the existing unix socket, as typed messages of a bounded size. The daemon stores
   them and runs them through detectors and policy like any other event.
5. **Jobs never act.**
   - A job cannot call the enforcer and has no actuator.
   - Anything it finds becomes a finding or an event. Any action follows from
     that through `policy.Decide` and the enforcer, as today.
   - Quarantine or delete is out of scope until an ADR adds typed, reversible
     file actions.
6. **Triggered runs.** The daemon may ask for a run on one path, for
   example after an inotify `file.created`. It does so through a socket-activated
   unit or a request queue; the daemon never runs the scan itself.

**Consequences.**

- More units to install (one service and timer per job), but each is small and
  can be turned on independently.
- A compromised job can lie to the daemon. It cannot reach the network, ban
  anything or read beyond its unit's paths. Its events are still treated as
  untrusted data (`Event.Raw`), and their size is capped by the ctl socket.
- **Development and replay:** jobs can run in-process with the same code path,
  as the daemon and enforcer already can.

## Amendment 2026-11-28: root-equivalent container jobs

**Status:** proposed (2026-11-28, drafted in the v0.6 sync). It takes effect
when the operator accepts it. Until then, point 3 stands as written.

**Context.** Point 3 gives each job least privilege, and names "read-only
Docker API access" for the container audit. That access does not exist. The
Docker API socket and the rootful Podman socket have no read-only mode: any
client that can open them can start a privileged container. So a job that
reads containers is root-equivalent, whether it runs as root or in the
`docker` group. Two v0.6 jobs need the socket: R8 (container posture) and
H7 (root host inventory).

**Decision.** This replaces the container part of point 3.

1. **Container jobs are root-equivalent, and say so.** A job that reads the
   Docker or rootful Podman socket is treated as root, however it is run. Its unit
   and its docs say this plainly.
2. **No network.** These jobs keep point 2: their units set
   `PrivateNetwork=yes` and `IPAddressDeny=any`.
3. **Plain HTTP, no SDK.** They read the socket with plain HTTP requests over
   the unix socket, using only read calls. They import no Docker or Podman
   SDK (ADR 0008).
4. **Results only over the ctl socket.** They send results to the daemon over
   the ctl socket (point 4) and nowhere else. Point 5 holds: they never act.
5. **The daemon never opens the container socket.** Only these jobs do. A
   test asserts that the daemon never opens it.
6. **Names.** These jobs are named `warden audit <name>`, next to the
   existing `warden audit runtime`: `warden audit containers` (R8) and
   `warden audit host` (H7). This replaces `warden audit-containers` in
   point 1 (operator decision, 2026-11-28). `warden scan` stays the YARA scan.

**Consequences.**

- These are warden's first root jobs (the scan and runtime jobs run as
  unprivileged users). A compromised container job can do what root can do
  on the host. What limits it is its unit (no network), code that makes only
  read calls, and having no path to the enforcer.
- The daemon stays unprivileged. A bug or a prompt injection in the daemon
  still cannot reach the container socket.
