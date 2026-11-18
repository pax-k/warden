# ADR 0002: Split the daemon and the privileged enforcer

**Status:** accepted

**Context.** The analysis process parses attacker-controlled input and talks to
LLM APIs over the network. Enforcement (nftables) needs `CAP_NET_ADMIN`.

**Decision.** One binary, two processes. `warden daemon` runs unprivileged.
`warden enforcer` runs as root with no network, listens on a unix socket, accepts
only typed Apply/Revert/List/Reconcile requests, and re-checks its own
never-touch list before applying anything. Bans always carry a TTL.

**Consequences.** A compromised or prompt-injected daemon can at most request
TTL-limited bans on addresses outside the never-touch list. Slightly more
deployment surface (two systemd units). For development, both can run in one
process with the dry-run actuator.
