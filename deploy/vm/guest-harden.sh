#!/usr/bin/env bash
# Runs as root inside the lab VM after guest-install.sh (scripts/vm-lab.sh
# harden). Drives warden harden end to end on a real sshd: plan, apply with
# a confirm window, a new SSH login that confirms, rollback, and an
# unconfirmed apply that rolls itself back. Exits non-zero if any check fails.
set -uo pipefail

failures=0
ok()   { printf '  ok    %s\n' "$1"; }
bad()  { printf '  FAIL  %s\n' "$1"; failures=$((failures + 1)); }
check()   { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
refuses() { local d=$1; shift; if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }
has()  { grep -q -- "$2" <<<"$1"; }
DROP=/etc/ssh/sshd_config.d/10-warden.conf
CLOUD=/etc/ssh/sshd_config.d/50-cloud-init.conf
U=${SUDO_USER:?run with sudo from the lab user}
KEY=/root/harden-lab-key
eff() { sshd -T 2>/dev/null | awk -v k="$1" '$1 == k { print $2; exit }'; }
retry() { for _ in 1 2 3 4 5; do "$@" && return 0; sleep 1; done; return 1; }
login() { ssh -i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 "$U@127.0.0.1" "$@"; }
findings() { warden audit sshd sysctl --json 2>/dev/null; }
events() { sudo -u warden curl -fs --unix-socket /run/wardend/ctl.sock "http://warden/v1/events?kind=host.harden&since=1h"; }

cleanup() {
  warden harden rollback >/dev/null 2>&1 || true
  rm -f "$CLOUD" "$KEY" "$KEY.pub"
  sed -i '/harden-lab-key/d' "$(getent passwd "$U" | cut -d: -f6)/.ssh/authorized_keys"
  sysctl -qw kernel.dmesg_restrict="$DMESG"
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
}
DMESG=$(sysctl -n kernel.dmesg_restrict)
trap cleanup EXIT

echo "== setup: a cloud-init drop-in (mode 0600), X11Forwarding yes, dmesg_restrict 0, a lab key"
rm -rf /var/lib/warden/harden "$DROP"
printf 'PasswordAuthentication yes\n' > "$CLOUD"; chmod 600 "$CLOUD"
grep -qi '^X11Forwarding yes' /etc/ssh/sshd_config || echo 'X11Forwarding yes' >> /etc/ssh/sshd_config
sysctl -qw kernel.dmesg_restrict=0
ssh-keygen -q -t ed25519 -N '' -C harden-lab-key -f "$KEY"
cat "$KEY.pub" >> "$(getent passwd "$U" | cut -d: -f6)/.ssh/authorized_keys"
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
# sshd may still be re-executing after the reload: retry briefly.
check "a key login works before" retry login true

echo "== plan"
plan=$(warden harden plan 2>&1)
check "plan adds X11Forwarding no"           has "$plan" '+X11Forwarding no'
check "plan adds kernel.dmesg_restrict = 1"  has "$plan" '+kernel.dmesg_restrict = 1'
check "plan lists password-auth as risky"    has "$plan" 'risky .*password-auth'
refuses "as root the plan is complete"        has "$plan" 'Partial plan'
check "plan wrote nothing"                   test ! -e "$DROP"
partial=$(sudo -u nobody warden -c /nonexistent harden plan 2>&1)
check "without root the plan is partial and names the cloud-init file" has "$partial" "Partial plan.*50-cloud-init.conf"
before=$(findings)
check "the audit reports X11Forwarding before" has "$before" 'x11-forwarding'

echo "== apply with a confirm window; a new SSH login confirms"
out=$(warden harden apply --yes --confirm 120s 2>&1); rc=$?
echo "$out" | sed 's/^/    /'
check "apply exits 0"                        test $rc = 0
check "drop-in written, mode 0644"           test "$(stat -c %a "$DROP")" = 644
check "sshd -T: x11forwarding no"            test "$(eff x11forwarding)" = no
check "sshd -T: passwordauthentication kept" test "$(eff passwordauthentication)" = yes
check "dmesg_restrict is 1"                  test "$(sysctl -n kernel.dmesg_restrict)" = 1
check "backup written"                       test -n "$(ls /var/lib/warden/harden)"
check "the confirm timer runs"               bash -c "systemctl list-timers --all | grep -q warden-harden-"
refuses "a second apply waits for the window" warden harden apply --yes
check "a NEW key login works after the reload" login true
check "confirm from that new session"        login sudo -n warden harden confirm
check "the timer is gone"                    bash -c "! systemctl list-timers --all | grep -q warden-harden-"
after=$(findings)
refuses "the audit no longer reports X11Forwarding" has "$after" 'x11-forwarding'
refuses "the audit no longer reports dmesg_restrict" has "$after" 'kernel.dmesg_restrict'

echo "== rollback"
check "rollback exits 0"                     warden harden rollback
check "drop-in gone"                         test ! -e "$DROP"
check "sshd -T: x11forwarding yes again"     test "$(eff x11forwarding)" = yes
check "dmesg_restrict back to 0"             test "$(sysctl -n kernel.dmesg_restrict)" = 0
check "the audit reports X11Forwarding again" has "$(findings)" 'x11-forwarding'

echo "== an unconfirmed apply rolls itself back"
check "apply with a 15s window"              warden harden apply --yes --confirm 15s
check "x11forwarding no during the window"   test "$(eff x11forwarding)" = no
sleep 30
check "drop-in gone after the window"        test ! -e "$DROP"
check "sshd -T: x11forwarding yes"           test "$(eff x11forwarding)" = yes
check "status says rolled_back"              bash -c "warden harden status | sed -n 2p | grep -q rolled_back"
check "a key login still works"              login true

echo "== the daemon heard about it; nothing applies on its own"
ev=$(events)
check "applied event"                        has "$ev" '"applied"'
check "rolled_back event (expired window)"   has "$ev" 'confirm window expired'
refuses "no unit or timer runs harden apply" bash -c "grep -rqs 'harden apply' /etc/systemd /lib/systemd /usr/lib/systemd"

echo "== $failures failures"
[ "$failures" = 0 ]
