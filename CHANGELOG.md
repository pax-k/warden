# Changelog

## v0.1.0 — 2026-11-18

First release: a lightweight Linux security daemon that detects attacks in logs,
blocks them with expiring nftables bans, audits the host, and uses an LLM to
triage incidents. Linux amd64/arm64, single static binary, no cgo.

### Detection and response
- Sources: log files (rotation and truncation handled, position persisted), journald, replay.
- Parsers: OpenSSH (incl. `sshd-session`), nginx/Apache combined access logs.
- Detectors: YAML threshold rules (`rules/ssh.yaml`, `rules/http.yaml`) and scanner path probes.
- Correlation of signals into incidents, with severity escalation.
- Policy engine: dry-run/enforce, never-touch list, first-match rules, rate limiting,
  escalating ban lengths (1h, 24h, 7d), human approval (`ask`).
- Privilege separation: unprivileged daemon plus a root enforcer on a unix socket that
  re-checks never-touch, TTL limits and the caller's uid on every action.
- nftables actuator (`table inet warden`, prerouting/raw hook, covers Docker-published ports);
  bans expire in the kernel and are restored from the database after reboot.

### LLM analyst (optional, off by default)
- Claude (`claude-opus-5-5` by default, via the official Go SDK, server-side refusal fallback)
  or any OpenAI-compatible local model (Ollama, llama.cpp, vLLM).
- Read-only tools only; log text is passed as fenced, escaped untrusted data; output is
  schema-validated and sanitized; analyst proposals always require approval.
- Writes incident assessments and short audit summaries.

### Audits
- sshd configuration, unexpected listeners, kernel sysctls, setuid and world-writable files,
  pending (security) updates, optional Lynis report import. Read-only; reports what changed
  since the previous run.

### Operations
- CLI: `daemon`, `enforcer`, `replay`, `rules test`, `audit`, `check`, `modules`,
  `ctl status|incidents|incident|actions|approve|reject|bans|unban|audit|findings`.
- Notifiers: stdout (journal), webhook (Slack, Discord, JSON). Alerts plus a daily digest.
- Prometheus metrics on localhost, hardened systemd units, install guide.

### Verified
- Unit, end-to-end replay (golden) and race tests on macOS and Linux.
- nftables and SO_PEERCRED integration tests in a privileged Linux container (`make itest`).
- Two-process smoke test with real nftables bans (`make smoke`).
- Full install under systemd in a Debian 12 VM attacked from a second VM: dry-run, switch to
  enforce, automatic and approved bans, unban, audit, restart and reboot recovery, live Claude
  incident assessment and audit summary.

### Fixed during release testing
- Reloading the policy now clears stale dry-run holds, so switching dry-run → enforce blocks
  ongoing attackers.
- Dry-run decisions no longer escalate the first enforced ban.
- The enforcer reloads `never_touch` and `max_ttl` on SIGHUP.
- Callers refused by `allowed_uids` now reliably receive the "permission denied" error
  (previously they could see a broken pipe instead).

See [docs/roadmap.md](docs/roadmap.md) for known limitations and what comes next.
