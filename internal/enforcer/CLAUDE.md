# internal/enforcer: the root process

This code runs as root with `CAP_NET_ADMIN` and no network
([ADR 0002](../../docs/adr/0002-privilege-separation.md)). It is the last line
of defence if the daemon is compromised or prompt-injected. A reviewer should
be able to read all of it in one sitting. Keep it that way.

## Rules

- **Treat every request as hostile.** `Local.validate` and `validateSet`
  re-check every action against `policy.AlwaysNeverTouch` and the configured
  never-touch list, cap the TTL at `policy.HardMaxTTL`, and check feed set
  names against `feedNameRE` and the feed caps. Any new action kind or target
  kind gets its own checks here, even when the daemon's policy already
  checks it.
- **The RPC surface is closed:** `ping`, `apply`, `revert`, `reconcile`.
  Requests are capped at 32 MiB (`maxRequest`), and the peer must be root or
  in `AllowedUIDs` (`checkPeer`, SO_PEERCRED). Don't add a method or loosen
  either limit without an ADR.
- **Nothing here sends network traffic, reads logs, or talks to an LLM.**
  Don't import packages that do, or new third-party dependencies. The
  imports today are the standard library, `internal/policy`, `pkg/clock`,
  `pkg/model` and `pkg/module`.
- **Bans must be reversible.** `apply` returns a receipt that `revert` can
  undo. `reconcile` restores the daemon's active receipts after a restart,
  validating each one again and dropping any that fail, so a bad receipt
  can't slip past the checks.
- New privileged or heavy work does not belong here. It runs as a one-shot
  job ([ADR 0006](../../docs/adr/0006-one-shot-jobs.md), proposed).
- The safety limits here are listed under "Keep hardcoded" in
  [docs/extensibility-map.md](../../docs/extensibility-map.md). They stay
  hardcoded.

## Tests

- `enforcer_test.go` runs anywhere. Add a case for every new rejection path.
- `peer_itest_test.go` (`linux && itest`) needs root. Run it with
  `make itest`, and use `make smoke` for the full daemon-and-enforcer path
  with real nftables. Both need Docker or OrbStack.
- `peer_linux.go` and `peer_other.go`: Linux-only code keeps a `!linux` stub
  so the package builds on macOS.
