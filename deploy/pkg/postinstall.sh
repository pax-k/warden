#!/bin/sh
# Package post-install (deb and rpm). On a first install: create the warden
# user, write a dry-run config with `warden init` if there is none, enable and
# start both services, and print `warden doctor`. On upgrade: restart them.
# WARDEN_NO_START=1 installs without starting (images, snapshots); the other
# WARDEN_* variables reach `warden init` (see: warden init --help).
set -e
bin=${WARDEN_BIN:-/usr/bin/warden}   # install.sh's tarball path uses /usr/local/bin

# deb: $1=configure, $2=previous version (empty on first install)
# rpm: $1=1 on install, 2 on upgrade
action=install
case "$1" in
  configure) [ -n "$2" ] && action=upgrade ;;
  2) action=upgrade ;;
  abort-*) exit 0 ;;
esac

nologin=/usr/sbin/nologin
[ -x "$nologin" ] || nologin=/sbin/nologin
getent group warden >/dev/null || groupadd --system warden
getent passwd warden >/dev/null ||
  useradd --system --gid warden --no-create-home --home-dir /var/lib/warden --shell "$nologin" warden
# warden-scan.service's user (I7a): its own group; the unit adds warden for
# the ctl socket, where the daemon lets it send scan results only.
getent group warden-scan >/dev/null || groupadd --system warden-scan
getent passwd warden-scan >/dev/null ||
  useradd --system --gid warden-scan --no-create-home --home-dir /var/lib/warden-scan --shell "$nologin" warden-scan
install -d -m 0755 /etc/warden /etc/warden/rules.d
# The hub's own user (warden-hub.service is not enabled by the package).
getent group warden-hub >/dev/null || groupadd --system warden-hub
getent passwd warden-hub >/dev/null ||
  useradd --system --gid warden-hub --no-create-home --home-dir /var/lib/warden-hub --shell "$nologin" warden-hub

if [ ! -e /etc/warden/warden.yaml ]; then
  "$bin" init --write ||
    echo "warden: init failed; write /etc/warden/warden.yaml (see /usr/share/doc/warden/warden.example.yaml), then: systemctl start warden-enforcer warden" >&2
fi

[ -d /run/systemd/system ] || exit 0   # containers, chroots, image builds
systemctl daemon-reload || true
if [ "$action" = upgrade ]; then
  systemctl try-restart warden-enforcer.service warden.service || true
  exit 0
fi
# warden-firstboot is enabled by "warden reset --for-image", not here: it
# would order the services after network-online on every boot.
systemctl enable warden-enforcer.service warden.service >/dev/null 2>&1 || true
if [ "${WARDEN_NO_START:-0}" = 1 ] || [ ! -e /etc/warden/warden.yaml ]; then
  echo "warden: installed, not started. Start with: systemctl start warden-enforcer warden"
  exit 0
fi
systemctl start warden-enforcer.service warden.service || true
sleep 2
echo
"$bin" doctor || true
cat <<'MSG'

warden is running in dry-run: it records what it would block and blocks nothing.
  watch:    journalctl -u warden -f
  review:   warden ctl actions --status dryrun
  enforce:  set policy.mode: enforce in /etc/warden/warden.yaml, then systemctl reload warden
  geoip:    systemctl enable --now warden-geoip.timer   (monthly DB-IP download)
  intel:    enable enricher.iplist, then systemctl enable --now warden-intel.timer
  runtime:  enable auditor.runtime, then systemctl enable --now warden-runtime.timer
  scan:     set scan.roots, then systemctl enable --now warden-scan.timer   (nightly YARA scan)
            with source.fswatch: systemctl enable --now warden-scan-queue.timer   (new files, every minute)
MSG
exit 0
