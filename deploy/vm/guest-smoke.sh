#!/usr/bin/env bash
# Runs as root inside the lab VM after guest-install.sh (scripts/vm-lab.sh smoke).
# Checks that the systemd hardening actually applies to the running processes,
# then drives a real SSH brute force through rsyslog to an nftables ban and
# back out with `warden ctl unban`. Exits non-zero if any check fails.
set -uo pipefail

failures=0
ok()   { printf '  ok    %s\n' "$1"; }
bad()  { printf '  FAIL  %s\n' "$1"; failures=$((failures + 1)); }
# check DESCRIPTION COMMAND...: passes when the command succeeds.
check()   { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
# refuses DESCRIPTION COMMAND...: passes when the command fails.
refuses() { local d=$1; shift; if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }
# ns PID COMMAND...: run COMMAND in that process's mount namespace.
ns() { local pid=$1; shift; nsenter --target "$pid" --mount -- "$@"; }
status_field() { awk -v k="$2:" '$1 == k { print $2 }' "/proc/$1/status"; }
in_set() { nft list set inet warden blocked4 2>/dev/null | grep -qw "$1"; }
ctl() { sudo -u warden warden ctl "$@"; }

started=$(date '+%Y-%m-%d %H:%M:%S')

echo "== services"
check "warden-enforcer is active" systemctl is-active --quiet warden-enforcer
check "warden is active" systemctl is-active --quiet warden
EPID=$(systemctl show -p MainPID --value warden-enforcer)
DPID=$(systemctl show -p MainPID --value warden)
if [ "${EPID:-0}" = 0 ] || [ "${DPID:-0}" = 0 ]; then
  echo "services are not running; see: journalctl -u warden -u warden-enforcer" >&2
  exit 1
fi

echo "== hardening: credentials and kernel filters"
check "daemon runs as user warden"           test "$(stat -c %U "/proc/$DPID")" = warden
check "enforcer runs as root"                test "$(stat -c %U "/proc/$EPID")" = root
check "daemon NoNewPrivileges"               test "$(status_field "$DPID" NoNewPrivs)" = 1
check "enforcer NoNewPrivileges"             test "$(status_field "$EPID" NoNewPrivs)" = 1
check "daemon has no capabilities"           test "$(status_field "$DPID" CapEff)" = 0000000000000000
# CAP_NET_ADMIN (bit 12) and CAP_CHOWN (bit 0), nothing else.
check "enforcer bounded to NET_ADMIN+CHOWN"  test "$(status_field "$EPID" CapBnd)" = 0000000000001001
check "daemon seccomp filter on"             test "$(status_field "$DPID" Seccomp)" = 2
check "enforcer seccomp filter on"           test "$(status_field "$EPID" Seccomp)" = 2
check "enforcer IPAddressDeny=any"           sh -c "systemctl show -p IPAddressDeny --value warden-enforcer | grep -q '0.0.0.0/0'"
# ADR 0006 point 2: every one-shot job unit has no network, twice over.
for job in warden-runtime warden-scan warden-scan-queue; do
  check "$job PrivateNetwork and IPAddressDeny" sh -c "systemctl show -p PrivateNetwork --value $job | grep -qx yes && systemctl show -p IPAddressDeny --value $job | grep -q '0.0.0.0/0'"
done

echo "== hardening: filesystem (seen from inside each service)"
probe=/tmp/warden-lab-probe.$$
touch "$probe"
rootdev=$(findmnt -n -o SOURCE /)
for unit in enforcer daemon; do
  pid=$EPID; [ "$unit" = daemon ] && pid=$DPID
  refuses "$unit: /usr is read-only (ProtectSystem=strict)" ns "$pid" touch /usr/local/.warden-lab-probe
  refuses "$unit: /etc is read-only (ProtectSystem=strict)" ns "$pid" touch /etc/.warden-lab-probe
  refuses "$unit: host /tmp is hidden (PrivateTmp)"        ns "$pid" test -e "$probe"
  refuses "$unit: block devices hidden (PrivateDevices)"   ns "$pid" test -e "$rootdev"
done
check   "daemon: /var/lib/warden is writable"   ns "$DPID" sh -c 'touch /var/lib/warden/.probe && rm /var/lib/warden/.probe'
refuses "daemon: /home is read-only"            ns "$DPID" sh -c 'touch /home/.warden-lab-probe'
# Checked as root in the daemon's mount namespace: even root there finds no
# container logs and no Docker daemon behind the socket (InaccessiblePaths).
refuses "daemon: no /var/lib/docker/containers" ns "$DPID" ls /var/lib/docker/containers
check   "curl is there for the socket check"   command -v curl
refuses "daemon: no Docker API on the socket"    ns "$DPID" curl -sf --max-time 3 --unix-socket /run/docker.sock http://docker/_ping
check   "enforcer: /home is empty (ProtectHome)" ns "$EPID" sh -c '[ -z "$(ls -A /home)" ]'
rm -f "$probe" /usr/local/.warden-lab-probe /etc/.warden-lab-probe /home/.warden-lab-probe

echo "== exposure (systemd-analyze security; lower is better)"
for u in warden-enforcer.service warden.service; do
  systemd-analyze security --no-pager "$u" 2>/dev/null | grep 'Overall exposure' | sed 's/^/  /'
done

echo "== detection to enforcement"
# RFC 5737 documentation range; a fresh address per run, because a rule
# stays quiet for a key for one window after it fires.
attacker=198.51.100.$((RANDOM % 200 + 20))
friend=10.9.9.9          # inside policy.never_touch
ctl unban "$attacker" >/dev/null 2>&1 || true
# Through syslog(3) -> journald -> rsyslog -> /var/log/auth.log, as sshd logs.
for i in 1 2 3 4 5 6; do
  logger -p authpriv.info -t sshd --id=$((4000 + i)) "Failed password for root from $attacker port 4000$i ssh2"
  logger -p authpriv.info -t sshd --id=$((5000 + i)) "Failed password for root from $friend port 5000$i ssh2"
done
for _ in $(seq 1 20); do in_set "$attacker" && break; sleep 1; done
check   "brute force from $attacker is in the nftables set" in_set "$attacker"
refuses "never_touch address $friend is not banned"         in_set "$friend"
check   "warden ctl bans lists $attacker"                   sh -c "sudo -u warden warden ctl bans | grep -q '$attacker'"
check   "warden ctl unban $attacker"                         ctl unban "$attacker"
sleep 1
refuses "$attacker is gone from the nftables set"           in_set "$attacker"

echo "== reload"
check "systemctl reload warden"         systemctl reload warden
sleep 1
check "warden still active after reload" systemctl is-active --quiet warden
check "ctl health answers"               ctl health

echo "== errors logged since $started"
errs=$(journalctl -u warden -u warden-enforcer --since "$started" --no-pager -o cat | grep '"level":"ERROR"')
if [ -n "$errs" ]; then echo "$errs" | sed 's/^/  /'; else echo "  none"; fi

echo
if [ "$failures" -eq 0 ]; then echo "PASS: all checks"; else echo "FAIL: $failures check(s) failed"; fi
exit $(( failures > 0 ))
