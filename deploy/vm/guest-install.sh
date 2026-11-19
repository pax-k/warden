#!/usr/bin/env bash
# Runs as root inside the lab VM (scripts/vm-lab.sh install). Installs warden
# from the staged files the same way docs/install.md does, with the policy in
# enforce mode, then (re)starts both services. Safe to run again.
set -euo pipefail
SRC="${1:-/opt/warden-lab}"
cd "$SRC"

command -v nft >/dev/null || { echo "nftables missing: did provisioning finish?" >&2; exit 1; }

install -m 0755 warden /usr/local/bin/warden
id warden >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin warden
id warden-scan >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin warden-scan
install -d -m 0755 /etc/warden /etc/warden/rules /etc/warden/rules.d
# conf.d fragments merge into the config: one left from an earlier test
# (a never-touch range, say) would change what the smoke test sees.
rm -rf /etc/warden/conf.d
install -m 0644 rules/*.yaml /etc/warden/rules/
install -d -m 0755 /usr/share/warden/packs
install -m 0644 packs/*.yaml /usr/share/warden/packs/
install -m 0644 deploy/systemd/*.service deploy/systemd/*.timer /etc/systemd/system/

# The lab is disposable, so it enforces: the smoke test needs real bans.
# Rewritten on every install so edits to the example config reach the VM.
sed -e 's/mode: dryrun /mode: enforce/' deploy/warden.example.yaml > /etc/warden/warden.yaml.new
install -m 0640 -g warden /etc/warden/warden.yaml.new /etc/warden/warden.yaml
rm -f /etc/warden/warden.yaml.new
grep -q 'mode: enforce' /etc/warden/warden.yaml || { echo "could not switch policy.mode to enforce" >&2; exit 1; }

warden check -c /etc/warden/warden.yaml

systemctl daemon-reload
systemctl enable warden-enforcer warden
systemctl restart warden-enforcer
systemctl restart warden

for _ in $(seq 1 30); do
  [ -S /run/wardend/ctl.sock ] && break
  sleep 1
done
[ -S /run/wardend/ctl.sock ] || {
  echo "daemon did not open /run/wardend/ctl.sock" >&2
  journalctl -u warden -u warden-enforcer -n 50 --no-pager >&2
  exit 1
}
echo "installed $(warden --version); services:"
systemctl --no-pager --lines=0 status warden-enforcer warden | grep -E '^(●|\s+Active:)'
