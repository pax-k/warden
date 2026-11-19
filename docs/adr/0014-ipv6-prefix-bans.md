# ADR 0014: IPv6 bans and counting by /64 prefix

**Status:** proposed (2026-11-19). Drafted by `/shape` for Q11 in the
[quality plan](../quality-plan.md#q11-ipv6-prefix-aggregation). Extends
ADR 0002.

**Context.** Every layer of warden treats an IPv6 source as one /128
address:
- the `blocked6` nftables set holds single addresses
  (`modules/actuator/nftables/nftables.go:91`);
- threshold rules count per exact `src_ip`
  (`modules/detector/threshold/threshold.go:531-541`);
- dedupe and escalation key on the exact target
  (`internal/core/actions.go:26-64`, `internal/store/store.go:606-614`).

A client with an IPv6 /64 can send each request from a new address. It
never reaches a threshold, each ban stops one address, escalation starts
from zero every time, and the rotation fills the window-key cap and sheds
legitimate keys. Today the only target kind the enforcer accepts for
`block_ip` is a single address.

**Decision.**

1. **A new target form for `block_ip`: an IPv6 prefix**, written as CIDR.
   Policy and the enforcer each check it on every request. They accept only
   widths from /48 to /64. They refuse a prefix that overlaps any
   never-touch entry, or `AlwaysNeverTouch` or the special ranges. IPv4
   prefixes are not accepted.
2. **`blocked6` becomes an interval set**, so it can hold addresses and
   prefixes. Reconcile treats a prefix like an address.
3. **Counting by network is opt-in for each rule.** `group_by: src_net`
   keys IPv6 by its /64 and IPv4 by its address. Dedupe, offenses and
   escalation for a rule like this key on the same network. Rules that
   don't set it behave as today.
4. **Defaults:** the shipped `src_net` rule variants start in **monitor**.
   No existing rule changes. The widths (/48 to /64) are hardcoded limits
   and are listed under "Keep hardcoded".

**Consequences.**
- A rotating /64 attacker is counted and blocked as one source once an
  operator promotes the `src_net` rules.
- A prefix ban can hit innocent neighbours behind shared /64s (some mobile
  carriers and hosting providers). That is why the rules ship in monitor
  and why the widest prefix allowed is /48.
- The enforcer grows by one check: the width and the never-touch overlap of
  a prefix. It stays small and needs no network.
- A later IPv4 /24 aggregation needs its own decision. This ADR doesn't
  allow it.
