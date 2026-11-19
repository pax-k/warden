#!/bin/sh
# Package post-remove (deb and rpm). A plain remove keeps the config and
# state. `apt purge` also deletes them and the inet warden nftables table;
# rpm has no purge: rm -rf /etc/warden /var/lib/warden by hand.
# The warden user is kept (Debian policy for system users).
set -e
if [ "$1" = purge ]; then
  rm -rf /var/lib/warden
  rm -f /etc/warden/warden.yaml /etc/warden/warden.yaml.bak-* /etc/warden/warden.env /etc/warden/init.env
  rmdir /etc/warden/rules.d /etc/warden/conf.d /etc/warden 2>/dev/null || true
  if command -v nft >/dev/null 2>&1; then nft delete table inet warden 2>/dev/null || true; fi
fi
[ -d /run/systemd/system ] && systemctl daemon-reload || true
exit 0
