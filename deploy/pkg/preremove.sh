#!/bin/sh
# Package pre-remove (deb and rpm): stop and disable the services on removal,
# not on upgrade. Bans already in the kernel run out on their own.
# deb: $1=remove|upgrade|deconfigure   rpm: $1=0 on erase, 1 on upgrade
set -e
case "$1" in
  remove|0)
    if [ -d /run/systemd/system ]; then
      systemctl disable --now warden.service warden-enforcer.service warden-geoip.timer warden-intel.timer warden-runtime.timer warden-firstboot.service warden-hub.service >/dev/null 2>&1 || true
    fi
    ;;
esac
exit 0
