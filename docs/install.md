# Installing warden (v0.1.0)

Tested target: Debian 12 / Ubuntu 22.04+ with nftables. Other systemd distros work with `source.journald`.

## 1. Binary and files

```bash
make cross                                   # or download a release
sudo install -m 0755 dist/warden-linux-amd64 /usr/local/bin/warden
sudo useradd --system --no-create-home --shell /usr/sbin/nologin warden
sudo install -d -m 0755 /etc/warden /etc/warden/rules
sudo install -m 0640 -g warden deploy/warden.example.yaml /etc/warden/warden.yaml
sudo install -m 0644 rules/*.yaml /etc/warden/rules/
sudo install -m 0644 deploy/systemd/*.service /etc/systemd/system/
```

Edit `/etc/warden/warden.yaml`:

- **Add your own IPs to `policy.never_touch`** (home, VPN, monitoring, load balancers).
- Pick sources that exist on the host (`/var/log/auth.log` vs `source.journald`).
- Leave `policy.mode: dryrun` for the first days.

```bash
sudo warden check -c /etc/warden/warden.yaml
```

Secrets (webhook URL, API key) go in `/etc/warden/warden.env` (mode 0600), referenced with `url_env` / `api_key_env`:

```
WARDEN_WEBHOOK_URL=https://hooks.slack.com/services/...
ANTHROPIC_API_KEY=sk-ant-...
```

## 2. Start

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now warden-enforcer warden
journalctl -u warden -u warden-enforcer -f
```

The enforcer runs as root with only `CAP_NET_ADMIN` and no IP networking. The daemon runs as `warden` with no capabilities.

## 3. Operate

Add yourself to the `warden` group to use `warden ctl`:

```bash
warden ctl status
warden ctl incidents
warden ctl actions --status pending
warden ctl approve <action-id>
warden ctl bans
warden ctl unban 198.51.100.23
warden ctl audit
sudo nft list table inet warden          # the actual kernel state
```

## Dashboard (optional)

Release binaries include the dashboard (build your own with `make build-ui`).
It listens on loopback only and needs a login token:

```bash
echo "WARDEN_WEB_TOKEN=$(openssl rand -hex 24)" | sudo tee -a /etc/warden/warden.env
```

```yaml
# /etc/warden/warden.yaml
web:
  listen: 127.0.0.1:9478
```

Restart the daemon, then reach it through an SSH tunnel and open
<http://localhost:9478>:

```bash
ssh -L 9478:127.0.0.1:9478 you@server
```

Anyone with the token can approve bans, unban addresses and approve rule
drafts, so treat it like an SSH key. To publish the dashboard behind a
TLS-terminating reverse proxy instead, set `web.allow_remote: true` and list
the proxy's host name under `web.hosts`.

The dashboard shows country and network owner for addresses from the same
GeoIP files the `enricher.geoip` module uses (see "GeoIP and network owner"
below). For the map, point `web.geoip_db` at a City-level MaxMind-format
database (GeoLite2 City or DB-IP City Lite).

To enable the chat agent, add `ANTHROPIC_API_KEY=…` to `warden.env` and:

```yaml
chat:
  enabled: true
  module: chat.anthropic
```

The agent can read what warden has stored and put proposals in front of you
(blocks, rule drafts, watches). It cannot act without your approval. Log
excerpts it looks at are sent to the model provider.

## GeoIP and network owner

`enricher.geoip` (on in the example config) adds `geo.country`, `geo.asn`,
`geo.org`, and `geo.hosting` / `geo.provider` for known cloud and hosting
networks to events with a public source address. Rules can match them, e.g.
`match: { kind: auth.fail, geo.hosting: "true" }` or `geo.country: "CN|RU"`,
and the analyst and dashboard show them. Policy never blocks by geography on
its own.

It uses the free DB-IP Lite country and ASN databases (no account; about 17 MB
in memory). Download them once and then monthly:

```bash
sudo -u warden warden geoip update
sudo install -m 0644 deploy/systemd/warden-geoip.{service,timer} /etc/systemd/system/
sudo systemctl enable --now warden-geoip.timer
warden geoip lookup 8.8.8.8
```

The daemon starts without the files and reloads them within five minutes of a
change. Downloads are checked before they replace the old files.

IP geolocation by DB-IP (<https://db-ip.com>), licensed CC BY 4.0. If you show
this data to others, keep that credit (the dashboard does).

## Threat intel and warninglists

Two enrichers add reputation facts. Both are evidence for rules and the
analyst, never a verdict on their own.

**`enricher.warninglist`** (on in the example config) marks addresses of CDNs
and proxies (Cloudflare, Fastly, Akamai, …), search crawlers (Googlebot) and
research scanners (Shodan, Censys, Shadowserver, …) with `intel.benign`. The
data is a subset of the MISP warninglists (CC0), bundled in the binary. Policy
then asks before automatically blocking such an address, unless the rule is
confident (`labels.confidence: 3`). Blocking a CDN address blocks every real
user behind it. These decisions are logged and counted
(`warden_policy_benign_ask_total`). `never_touch` is unchanged.

**`enricher.iplist`** (off by default) marks addresses on IP reputation lists
with `intel.lists` and `intel.confidence`. Built-in lists need no account:

| List | What | Confidence |
|---|---|---|
| `spamhaus-drop`, `spamhaus-drop-v6` | Spamhaus DROP: netblocks run by criminals | 3 |
| `feodo` | abuse.ch Feodo Tracker botnet C2 servers (CC0) | 3 |
| `blocklist-de` | addresses fail2ban users reported in the last 48h | 2 |

Enable the lists you want in the config, then download them and keep them
current. The timer runs hourly; each list is only fetched when its refresh
interval has passed:

```bash
sudo -u warden warden intel update
sudo install -m 0644 deploy/systemd/warden-intel.{service,timer} /etc/systemd/system/
sudo systemctl enable --now warden-intel.timer
warden intel lists                 # licences, local copies
warden intel lookup 1.19.0.1       # which lists and warninglists hold an address
```

A download is used only if it parses, stays under `max_bytes`, and is not
suddenly empty; otherwise the previous copy stays. The daemon reloads changed
lists within five minutes and keeps the last good copy if one fails to load.
It stops using a list older than `max_age` (default 7 days). Your own lists
take `name`, `url` (`https://` or `file://`), `format` (`plain` or
`spamhaus-json`), `confidence`, `refresh` and `licence_note`.

`rules/intel.yaml` uses them: a single request from a DROP or Feodo address
fires `intel-drop-listed`, and two failed SSH logins from any listed address
fire `intel-listed-ssh-bruteforce` (instead of five).

## Rule packs

New detection can ship as a file instead of a release. A rule pack is one
YAML file with a `pack:` header (id, version, description, references, mode,
optional expiry) plus `threshold:` rules and `pathprobe:` patterns; see
[packs/examples/example-cms-cve.yaml](../packs/examples/example-cms-cve.yaml).

```bash
sudo install -d -m 0755 /etc/warden/rules.d
sudo install -m 0644 my-pack.yaml /etc/warden/rules.d/
warden rules list                       # packs, versions, modes, and why one failed
warden rules test --repeat 3 '<a log line>'   # what the pack's rules do with it
```

- Each pack is checked on its own: a syntax error, an unknown field or a rule
  id that is already in use fails that pack only, and the others still load.
- A pack starts in **monitor** mode: it decides as if enforcing but only
  records dry-run decisions (`warden ctl actions --status dryrun`).
- When a pack loads (or its file changes), warden **backtests** it against
  the last 7 days of stored events and shows on the dashboard's Rules page
  what it would have blocked, for how many sources, and whether it would have
  hit never-touch addresses (a sign it is too broad).
- **Promote** a pack to enforce on the Rules page (or `curl -X POST
  --unix-socket /run/wardend/ctl.sock http://w/v1/packs/<id>/promote`). The
  promotion holds for that pack version; a new version starts in its declared
  mode again. Writing `mode: enforce` in a pack you put in `rules.dirs` works
  too. The chat agent can draft rules but cannot promote packs.
- Before deploying a pack, check it against what this server has seen:
  `warden rules test --pack my-pack.yaml --since 7d`.
- Packs past their `expires` date stop loading.
- Changes are picked up **without a restart**: warden watches the rules
  directories, and `systemctl reload warden` or `warden ctl rules reload` reload
  on demand. A reload is all or nothing: if any pack is broken, the running set
  stays and the error shows in `warden ctl rules reloads` and on the dashboard's
  Rules page. Rules whose definition didn't change keep their counters.
- The built-in path-probe patterns and User-Agent classes are packs too
  (`warden rules list` shows them as data for their modules).

## 4. Going to enforce mode

After a few days in dry-run, review `warden ctl actions --status dryrun`. If nothing there would have hurt you, set `policy.mode: enforce` and `systemctl reload warden` (SIGHUP reloads policy).

Attackers seen during dry-run are banned at their next detection, starting at the first escalation step (dry-run decisions don't count as prior offenses once you enforce).

Test what a rule would do with a real line before relying on it:

```bash
warden rules test --repeat 5 'Nov 18 10:00:01 web1 sshd[1]: Failed password for root from 198.51.100.23 port 4 ssh2'
```

## 5. Changing configuration

| Change | Apply with |
|---|---|
| `policy` (mode, rules, escalation, rate limit) | `systemctl reload warden` (also reloads rule packs) |
| `policy.never_touch` / `policy.max_ttl` | `systemctl reload warden warden-enforcer` (both check the list) |
| GeoIP database files | nothing: reloaded automatically within 5 minutes |
| rule packs in `rules.dirs` | nothing: reloaded on file change (or `warden ctl rules reload`) |
| anything else (sources, enrichers, `rule_files`, analyst, notifiers) | `systemctl restart warden` |
| actuators | `systemctl restart warden-enforcer` |

**Find out which address your own machines appear as** before adding them to `never_touch`: check the web server or `journalctl -u ssh` for your own requests. Behind NAT, VPNs or VM networking it is often not the address you expect.

## Recovering from a mistake

Bans always expire on their own (kernel set timeouts). To clear everything immediately:

```bash
sudo nft delete table inet warden && sudo systemctl restart warden-enforcer
```

Note that the daemon re-pushes active bans on restart; use `warden ctl unban <ip>` to drop them from the database too.
