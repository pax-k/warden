# Installing warden (v0.1)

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

## 4. Going to enforce mode

After a few days in dry-run, review `warden ctl actions --status dryrun`. If nothing there would have hurt you, set `policy.mode: enforce` and `systemctl reload warden` (SIGHUP reloads policy).

## Recovering from a mistake

Bans always expire on their own (kernel set timeouts). To clear everything immediately:

```bash
sudo nft delete table inet warden && sudo systemctl restart warden-enforcer
```

Note that the daemon re-pushes active bans on restart; use `warden ctl unban <ip>` to drop them from the database too.
