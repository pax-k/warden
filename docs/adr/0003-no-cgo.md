# ADR 0003: No cgo

**Status:** accepted

**Decision.** Use pure-Go dependencies: `modernc.org/sqlite`,
`github.com/google/nftables` (netlink), and `journalctl -o json` as a subprocess
instead of libsystemd bindings.

**Consequences.** Static binaries that cross-compile for linux/amd64 and
linux/arm64 from any machine. modernc SQLite is somewhat slower than the cgo
driver, which is acceptable at this event volume with batched writes.
