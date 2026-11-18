# ADR 0007: Blocking from threat-intel feeds

**Status:** accepted (2026-11-18).

**Context.** The integrations plan (I3–I5) brings in IP indicators from
lists (Spamhaus DROP, abuse.ch Feodo, blocklist.de), TAXII 2.1, OpenCTI and
MISP. Used as evidence, they change nothing about what the enforcer does. Blocking
whole lists before any local event happens is different in four ways:

- **Many entries.** A list can hold thousands of CIDRs, so a ban per address is
  wrong; this needs one nftables set per list.
- **Prefixes, not addresses.** Today `block_ip` accepts single addresses, and
  `never_touch` is checked as "address inside prefix". A feed /16 that overlaps
  a never-touch range must not slip through.
- **The decision is someone else's.** A feed operator, or a poisoned feed, would
  decide what this host drops.
- **Licences.** Some feeds forbid redistribution or commercial use.

**Decision.**

1. **New action kind `block_set`.**
   - Its target is a list id. The action carries the list's content hash,
     prefix count and expiry.
   - The enforcer receives the prefixes in the request. It loads them into its own
     nftables set (`type ipv4_addr` / `ipv6_addr`, `flags interval`), building a new
     set and swapping it in one transaction.
   - Revert drops the set. Reconcile rebuilds sets from stored receipts after
     a reboot, as for bans.
2. **Never-touch by overlap, twice.** The daemon and the enforcer each reject or
   split any prefix that overlaps a never-touch prefix (including
   `AlwaysNeverTouch`). Both get a shared `Overlaps(prefix, list)` check. The
   enforcer refuses the whole request if what is left after splitting differs
   from what the daemon sent.
3. **Caps in the enforcer:** a maximum number of prefixes per set, of sets, and of
   total prefixes, plus a maximum TTL, all from the enforcer's own config, not the
   daemon's.
4. **Expiry follows the feed.** The TTL is a small multiple of the feed's
   refresh interval, capped by the indicator's `valid_until` where there is one. If a
   feed stops updating, its set expires instead of going stale.
5. **Monitor first, promote by hand.**
   - A feed set starts in monitor. The daemon reports what it would have dropped
     (stored events from listed addresses) and creates no `block_set`.
   - Promotion is an operator action (dashboard or `warden ctl`), recorded like
     pack promotion (R3).
   - The chat agent and the analyst cannot promote feeds.
6. **Benign lists override feeds, not local rules.** Addresses on bundled
   warninglists (CDNs, crawlers, public DNS, research scanners) are removed
   from feed sets. Local, high-confidence detections can still ban them
   through the normal path.
7. **Licences are the operator's.** warden bundles only CC0 or permissive lists.
   Keyed or restricted feeds are fetched with the operator's own key, and the
   terms are shown when the feed is enabled. warden-hub never redistributes them.

**Consequences.**

- A compromised daemon or a poisoned feed can block at most the capped number
  of prefixes, and none that overlap never-touch, with an expiry. That is the same
  posture as ADR 0002, at a larger scale.
- The enforcer grows: one more action kind, a prefix-overlap check and set
  swaps. It stays typed and small.
- Large interval sets cost kernel memory and have hit rbtree regressions
  (6.18/6.19, 2026). Pin and test supported kernels. `make itest` gets a large-set
  case.
