# warden

A lightweight Linux security daemon in Go. It watches logs, blocks attacks with
fast deterministic rules (nftables bans with TTLs), audits the host, and uses an
LLM to triage incidents and explain what happened. The LLM proposes; a
deterministic policy engine decides; a tiny privileged enforcer executes.

> **Status: pre-alpha (v0.1 in progress).** Start in `dryrun` mode.

## Quickstart (replay, works on macOS too)

```bash
make build
./bin/warden replay testdata/auth.log --config deploy/warden.example.yaml
```

Replay feeds a log file through the full pipeline with a simulated clock and the
dry-run actuator, then prints incidents and policy decisions.

## Running on a server

```bash
sudo ./bin/warden enforcer --config /etc/warden/warden.yaml   # root, no network
./bin/warden daemon --config /etc/warden/warden.yaml          # unprivileged
./bin/warden ctl status
```

See `deploy/systemd/` for hardened units and `docs/install.md`.

## Safety notes

- Every ban has a TTL. `never_touch` CIDRs are checked by the daemon **and**
  independently by the enforcer; put your own IPs there.
- The LLM analyst is off by default, read-only, and every action it proposes
  requires your approval (`warden ctl approve <id>`).
- Log content is attacker-controlled and treated as data, never as instructions.

## Docs

- [Research: how AI defenders work](docs/research.md)
- [Architecture](docs/architecture.md)
- [Roadmap](docs/roadmap.md)
- [ADRs](docs/adr/)

## License

Apache-2.0
