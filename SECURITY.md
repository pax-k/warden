# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub:
<https://github.com/pax-k/warden/security/advisories/new>

Do not open a public issue, pull request or discussion for a vulnerability.
If you are not sure whether something is a vulnerability, report it
privately anyway.

A useful report has:

- the version, from `warden --version`;
- the distribution and its version, and the CPU (amd64 or arm64);
- the config (`/etc/warden/warden.yaml` and any `conf.d` fragments), with
  secrets removed;
- the steps to reproduce it, with sample log lines or requests if they
  matter;
- the impact: what an attacker can do, and from where (remote, a local
  user, a log line they control).

## What to expect

- We acknowledge the report within 7 days.
- Within 30 days we send a fix, or a plan with a date if the fix takes
  longer.
- We agree on a disclosure date with you. The fix ships first, then a
  GitHub security advisory is published.
- You are credited in the advisory and in CHANGELOG.md, unless you ask not
  to be.

## Supported versions

Only the latest minor release gets security fixes. Today that is 0.5.x.
Fixes are not backported to older releases.

## Scope

In scope:

- the daemon (`warden daemon`) and its parsing of logs, feeds and packs;
- the root enforcer and its unix-socket RPC (`internal/enforcer`), including
  the checks it repeats on every request;
- never-touch and the policy that turns proposals into actions
  (`internal/policy`);
- `pkg/llmsafe` and any path by which untrusted text (log lines, user
  agents, paths, file names) reaches a model without it;
- authentication of the dashboard and of the local control API
  (`internal/web`, `internal/ctl`);
- `scripts/install.sh`, the `.deb` and `.rpm` packages, and the systemd
  units in `deploy/systemd`;
- the hub (`warden hub serve`, `internal/hub`);
- release signing (`.github/workflows/release.yml`, `.goreleaser.yaml`) and
  the signature check in `scripts/install.sh`.

Out of scope:

- vulnerabilities in third-party feeds, services or tools that warden only
  calls or reads; report those upstream. How warden handles their data is
  in scope;
- findings that need root on the host already;
- missing hardening on a host the operator chose to configure that way;
- rules that fail to detect an attack. Open a normal issue for those.

## Known limitations

These are tracked in public issues and planned in
[docs/quality-plan.md](docs/quality-plan.md):

- [#262](https://github.com/pax-k/warden/issues/262) (Q2, LLM trust
  boundary): `pkg/llmsafe` does not yet strip C1 or bidi control
  characters, callers cut untrusted text on byte boundaries before it
  reaches llmsafe, and the incident key is still part of the evidence sent
  to models.
- [#263](https://github.com/pax-k/warden/issues/263) (Q3, policy fails
  closed): policy forces `ask` for a list of named proposers rather than
  allowing `auto` only for `rule:`, `feed:` and `soar:`, and a ban queued
  while the enforcer was unreachable is retried without checking the policy
  and dry-run mode again.
- [#266](https://github.com/pax-k/warden/issues/266) (Q6, web and API
  auth): the failed-login throttle is checked before the token, so a flood
  of bad tokens can lock out a valid one; `web.hosts` is not checked when
  `allow_remote` is on; and dashboard sessions have a sliding 12h expiry
  but no absolute lifetime.

How the processes are split and what each one trusts is in
[docs/architecture.md](docs/architecture.md) (Design principles, Processes,
Prompt-injection posture, Trusting log sources). What warden does when a part
fails is in [docs/failure-modes.md](docs/failure-modes.md).

## Verifying releases

Releases v0.1.0 to v0.5.0 were built locally. They are not signed and have
no SBOM. Check a download against the release's `checksums.txt`:

```bash
sha256sum --ignore-missing -c checksums.txt
```

On releases v0.3.0 to v0.5.0, `scripts/install.sh` stops when cosign is
installed, because they have no `checksums.txt.sigstore.json`. To install
0.5.x, run install.sh without cosign on the path, or install the .deb or
.rpm directly ([docs/install.md](docs/install.md)).

Releases built by `.github/workflows/release.yml` sign `checksums.txt` with
keyless cosign. From the first such release, verify the signature, then the
checksums, as in [docs/install.md](docs/install.md):

```bash
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/pax-k/warden/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
```
