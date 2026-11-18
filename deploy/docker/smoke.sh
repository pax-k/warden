#!/usr/bin/env bash
# End-to-end smoke test inside the privileged itest container: root enforcer +
# unprivileged daemon, a real SSH brute force in auth.log, a real nftables ban,
# then unban via the ctl API. Run with: make smoke
set -euo pipefail
cd /src
CGO_ENABLED=0 go build -o /usr/local/bin/warden ./cmd/warden
useradd --system warden
mkdir -p /etc/warden/rules /var/log/nginx /var/lib/warden && cp rules/*.yaml /etc/warden/rules/
touch /var/log/auth.log /var/log/nginx/access.log && chmod 644 /var/log/auth.log /var/log/nginx/access.log
chown warden /var/lib/warden
sed -e 's/mode: dryrun /mode: enforce/' -e 's#/run/wardend/#/tmp/wardend/#' deploy/warden.example.yaml > /etc/warden/warden.yaml
mkdir -p /tmp/wardend && chown warden /tmp/wardend
warden check -c /etc/warden/warden.yaml
warden enforcer -c /etc/warden/warden.yaml 2>/tmp/enf.log &
sleep 1
su warden -s /bin/sh -c 'warden daemon -c /etc/warden/warden.yaml 2>/tmp/daemon.log >/tmp/daemon.out &'
sleep 2
for i in 1 2 3 4 5 6; do echo "$(date '+%b %e %H:%M:%S') web1 sshd[99]: Failed password for root from 198.51.100.23 port 4000$i ssh2" >> /var/log/auth.log; done
echo "$(date '+%b %e %H:%M:%S') web1 sshd[98]: Failed password for root from 10.9.9.9 port 1 ssh2" >> /var/log/auth.log
sleep 2
echo "--- nft:"; nft list set inet warden blocked4
echo "--- ctl status/bans as warden user:"
su warden -s /bin/sh -c 'warden ctl --socket /tmp/wardend/ctl.sock bans' 
su warden -s /bin/sh -c 'warden ctl --socket /tmp/wardend/ctl.sock unban 198.51.100.23'
echo "--- nft after unban:"; nft list set inet warden blocked4
echo "--- daemon report:"; head -12 /tmp/daemon.out
echo "--- daemon errors:"; grep -i '"level":"ERROR"' /tmp/daemon.log || echo none
