#!/usr/bin/env bash
# Runs as root inside a fresh lab VM (scripts/vm-lab.sh kit). Proves the
# RareCloud first-boot kit with packages served from a local mirror:
#
#   guest-kit.sh recipe VERSION     warden-bootstrap.sh run as a Virtualizor recipe
#   guest-kit.sh remove             apt remove leaves no binary, unit or process
#   guest-kit.sh cloudinit VERSION  cloud-init.yaml run through cloud-init itself
#   guest-kit.sh image              the snapshot recipe (stop, reset --for-image, cloud-init clean)
#   guest-kit.sh clone OLD_HOST_ID  on the clone: init runs again, a new host id
#   guest-kit.sh vpsapps-wait       the vps-apps recipe tail waits, then the path unit installs (Z1)
#   guest-kit.sh vpsapps-nogap      failed:* and the vps-apps timer disabled in one go installs
#   guest-kit.sh vpsapps-offline    an unreachable mirror leaves the recipe green and counts failures
set -uo pipefail
SRC=/opt/warden-lab
MIRROR=http://127.0.0.1:8099
LIMIT=120   # seconds from start to doctor green
KEY=sk-ant-lab-test-not-a-key
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "  ok    $*"; }

serve() {
  pgrep -f "http.server 8099" >/dev/null && return
  nohup python3 -m http.server 8099 --bind 127.0.0.1 --directory "$SRC/mirror" >/tmp/mirror.log 2>&1 &
  for _ in $(seq 1 20); do curl -fs "$MIRROR/install.sh" >/dev/null && return; sleep 0.5; done
  fail "mirror did not start"
}

# hold_dpkg_lock SECONDS: hold both dpkg locks in the background, the way a
# first-boot unattended-upgrades run does. apt locks with fcntl, so this uses
# python's lockf; flock(1) takes a different lock that apt never sees. A
# fresh VM's own apt-daily run may hold them first: wait up to 10 minutes.
HELD=/tmp/dpkg-lock-held
hold_dpkg_lock() {
  rm -f "$HELD"
  python3 - "$1" "$HELD" <<'PY' &
import fcntl, sys, time
locks = [open(p, "a") for p in ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock")]
for f in locks:
    fcntl.lockf(f, fcntl.LOCK_EX)
open(sys.argv[2], "w").close()
time.sleep(int(sys.argv[1]))
PY
  for _ in $(seq 1 600); do [ -e "$HELD" ] && return 0; sleep 1; done
  fail "could not take the dpkg lock in 10 minutes"
}

# wait_green START: doctor exits 0 within LIMIT seconds of START.
wait_green() {
  local start=$1 out
  while :; do
    if out=$(warden doctor 2>&1); then
      ok "doctor green after $(( $(date +%s) - start ))s (limit ${LIMIT}s)"
      echo "$out" | grep -E '^(ok|info|warn|fail) +(config|policy|enforce|host id|sends analyst)' | sed 's/^/        /'
      return 0
    fi
    [ $(( $(date +%s) - start )) -ge "$LIMIT" ] && { echo "$out"; fail "doctor not green after ${LIMIT}s"; }
    sleep 2
  done
}

common_checks() {
  grep -q 'mode: dryrun' /etc/warden/warden.yaml && ok "policy dry-run" || fail "policy is not dry-run"
  grep -q '192.0.2.0/24' /etc/warden/warden.yaml && ok "WARDEN_NEVER_TOUCH seeded" || fail "never-touch from the kit missing"
  [ "$(stat -c %a /etc/warden/warden.env)" = 600 ] && grep -q "^ANTHROPIC_API_KEY=$KEY$" /etc/warden/warden.env &&
    ok "warden.env is 0600 and holds the key" || fail "warden.env mode or key"
  grep -q 'WARDEN_NEVER_TOUCH=192.0.2.0/24' /etc/warden/init.env && ok "init.env saved for clones" || fail "init.env"
}

HOOK='https://hooks.example.test/T1?a=1&b=2'
STATUS_DIR=/var/lib/vps-apps/public/.well-known
KITLOG=/var/log/warden-install.log

# vpsapps_recipe TAIL: a stand-in for the vps-apps recipe (Ubuntu 24.04, POSIX
# sh under dash, set -eu, umask 077): the env file, fail2ban with its sshd
# jail, an inet vps_apps table with an input chain, an sshd drop-in that sorts
# before warden's, and an enabled install timer. No status file yet: vps-apps
# writes it only from its first timer run. RareCloud's tail goes last.
vpsapps_recipe() {
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q fail2ban >/dev/null || fail "apt install fail2ban"
  {
    cat <<'EOF'
#!/bin/sh
set -eu
umask 077
mkdir -p /etc/vps-apps
printf 'VA_APP=docker\n' > /etc/vps-apps/env
systemctl enable --now fail2ban
nft -f - <<'NFT'
table inet vps_apps {
  chain input { type filter hook input priority 0; policy accept; }
}
NFT
printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/10-vps-apps.conf
cat > /etc/systemd/system/vps-apps-install.service <<'UNIT'
[Service]
Type=oneshot
ExecStart=/bin/true
UNIT
cat > /etc/systemd/system/vps-apps-install.timer <<'UNIT'
[Timer]
OnUnitInactiveSec=1h
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now vps-apps-install.timer
EOF
    cat "$1"
  } > /root/vpsapps-recipe.sh
  dash /root/vpsapps-recipe.sh || { tail -30 "$KITLOG"; fail "the stand-in recipe exited $?"; }
  ok "stand-in recipe with the tail exited 0 under dash, set -eu, umask 077"
}

# set_status VALUE: the way vps-apps writes it, by rename.
set_status() {
  mkdir -p "$STATUS_DIR"
  printf '%s' "$1" > "$STATUS_DIR/.st" && mv -f "$STATUS_DIR/.st" "$STATUS_DIR/rarecloud-app-status"
}

waiting_checks() {
  command -v warden >/dev/null && { tail -30 "$KITLOG"; fail "warden installed while vps-apps is not done"; }
  systemctl is-active --quiet warden-kit.timer && systemctl is-active --quiet warden-kit.path &&
    ok "not installed; warden-kit.timer and warden-kit.path active" || fail "kit units not active"
}

kit_gone() {
  local left
  left=$(ls -d /usr/local/lib/warden-kit /var/lib/warden-kit /etc/systemd/system/warden-kit.* /etc/needrestart/conf.d/warden-kit.conf 2>/dev/null)
  [ -z "$left" ] && ok "kit files gone" || fail "kit files left: $left"
  systemctl list-units --all --no-legend 'warden-kit*' | grep -v not-found | grep -q . && fail "kit units still loaded"
  return 0
}

case "${1:?}" in
vpsapps-wait)
  serve
  vpsapps_recipe "$SRC/vpsapps-tail.sh"
  waiting_checks
  [ "$(stat -c %a /usr/local/lib/warden-kit/bootstrap.sh)" = 700 ] && [ "$(stat -c %a /usr/local/lib/warden-kit)" = 700 ] &&
    ok "kit bootstrap is 0700" || fail "kit bootstrap mode"
  [ -f /etc/needrestart/conf.d/warden-kit.conf ] && ok "needrestart file in place" || fail "no needrestart file"
  set_status installing
  set_status failed:download
  sleep 70
  waiting_checks
  ok "installing, then failed:download with the vps-apps timer enabled: still waiting after 70s"
  # Only the path unit can start the kit from here.
  systemctl stop warden-kit.timer
  start=$(date +%s)
  set_status ready
  started=""
  for _ in $(seq 1 10); do
    journalctl -q -u warden-kit.service --since "@$start" | grep -q . && { started=$(( $(date +%s) - start )); break; }
    sleep 1
  done
  [ -n "$started" ] && ok "ready by rename started warden-kit.service through the path unit in ${started}s" ||
    { systemctl status warden-kit.path --no-pager; fail "warden-kit.service did not start within 10s of ready"; }
  wait_green "$start"
  common_checks
  grep -q 'module: notifier.webhook' /etc/warden/warden.yaml && ok "webhook notifier configured" || fail "no webhook notifier"
  grep -qxF "WARDEN_WEBHOOK_URL=$HOOK" /etc/warden/warden.env && ok "warden.env holds the webhook URL byte for byte" ||
    { grep WEBHOOK /etc/warden/warden.env; fail "webhook URL in warden.env"; }
  for _ in $(seq 1 30); do [ -e /usr/local/lib/warden-kit ] || break; sleep 1; done
  kit_gone
  out=$(warden doctor 2>&1 || true)
  echo "$out" | grep -qi fail2ban && ok "doctor names fail2ban" || { echo "$out"; fail "doctor: fail2ban"; }
  echo "$out" | grep -q 'inet vps_apps' && ok "doctor names inet vps_apps" || { echo "$out"; fail "doctor: vps_apps"; }
  echo "$out" | grep -q '10-vps-apps.conf' && ok "doctor names the 10-vps-apps.conf drop-in" || { echo "$out"; fail "doctor: drop-in"; }
  echo "$out" | grep -iE 'fail2ban|vps_apps|10-vps-apps' | sed 's/^/        /'
  ;;
vpsapps-nogap)
  serve
  vpsapps_recipe "$SRC/vpsapps-tail.sh"
  waiting_checks
  start=$(date +%s)
  set_status failed:download && systemctl disable --now vps-apps-install.timer 2>/dev/null
  ok "failed:download and the vps-apps timer disabled with no gap"
  wait_green "$start"
  common_checks
  for _ in $(seq 1 30); do [ -e /usr/local/lib/warden-kit ] || break; sleep 1; done
  kit_gone
  ;;
vpsapps-offline)
  vpsapps_recipe "$SRC/vpsapps-tail-offline.sh"
  waiting_checks
  set_status ready
  for _ in $(seq 1 180); do
    [ "$(cat /var/lib/warden-kit/failures 2>/dev/null || echo 0)" -ge 1 ] && break
    sleep 2
  done
  grep -q 'could not download' "$KITLOG" && ok "kit log names the failed download" || { tail -30 "$KITLOG"; fail "no download failure in the kit log"; }
  n=$(cat /var/lib/warden-kit/failures 2>/dev/null || echo 0)
  [ "$n" -ge 1 ] && ok "failure counter at $n of 30" || fail "failure counter did not rise"
  command -v warden >/dev/null && fail "warden installed from an unreachable mirror"
  systemctl is-enabled --quiet warden-kit.timer && ok "warden-kit.timer still enabled for the next try" || fail "kit timer disabled after one failure"
  [ -f /usr/local/lib/warden-kit/bootstrap.sh ] && ok "kit kept for the retry" || fail "kit removed after a failure"
  ;;
recipe)
  serve
  sed -e "s#^WARDEN_VERSION=\"\"#WARDEN_VERSION=\"$2\"#" \
      -e "s#^WARDEN_BASE_URL=\"\"#WARDEN_BASE_URL=\"$MIRROR\"#" \
      -e "s#^WARDEN_NEVER_TOUCH=\"\"#WARDEN_NEVER_TOUCH=\"192.0.2.0/24\"#" \
      -e "s#^WARDEN_ANTHROPIC_API_KEY=\"\"#WARDEN_ANTHROPIC_API_KEY=\"$KEY\"#" \
      "$SRC/deploy/rarecloud/warden-bootstrap.sh" > /root/recipe.sh
  # #301: the recipe runs while the dpkg lock is busy for HOLD seconds. The
  # install waits for it instead of failing, and the lock wait does it (no
  # retry). The doctor limit counts from the lock's release.
  HOLD=60
  hold_dpkg_lock "$HOLD"
  start=$(date +%s)
  ok "dpkg lock held for ${HOLD}s"
  sh /root/recipe.sh || { tail -30 /var/log/warden-install.log; fail "recipe exited $?"; }
  took=$(( $(date +%s) - start ))
  [ "$took" -ge "$HOLD" ] && ok "recipe waited for the lock and installed (${took}s)" ||
    fail "recipe finished in ${took}s, before the ${HOLD}s lock was released"
  grep -q 'trying once more' /var/log/warden-install.log && { tail -30 /var/log/warden-install.log; fail "the install needed its retry; the lock wait did not hold"; }
  grep -q 'Waiting for cache lock' /var/log/warden-install.log && echo "  info  apt printed 'Waiting for cache lock'"
  wait_green "$(( start + HOLD ))"
  common_checks
  ;;
remove)
  DEBIAN_FRONTEND=noninteractive apt-get remove -y -q warden >/dev/null || fail "apt remove"
  command -v warden >/dev/null && fail "the binary is still there"
  ls /usr/lib/systemd/system/warden* /etc/systemd/system/warden* 2>/dev/null && fail "units left"
  pgrep -x warden >/dev/null && fail "a warden process still runs"
  systemctl list-units --all --no-legend 'warden*' | grep -v 'not-found' | grep . && fail "units still loaded"
  systemctl is-enabled --quiet warden-firstboot 2>/dev/null && fail "postinstall enabled warden-firstboot"
  ok "apt remove: no binary, unit or process left; kept as documented: $(ls -d /etc/warden /var/lib/warden 2>/dev/null | tr '\n' ' ')"
  if nft list table inet warden >/dev/null 2>&1; then echo "  info  inet warden table kept (its bans expire; apt purge deletes it)"; fi
  DEBIAN_FRONTEND=noninteractive apt-get purge -y -q warden >/dev/null || fail "apt purge"
  [ -e /etc/warden ] && { ls -la /etc/warden; fail "apt purge left /etc/warden"; }
  [ -e /var/lib/warden ] && fail "apt purge left /var/lib/warden"
  nft list table inet warden >/dev/null 2>&1 && fail "apt purge left the nftables table"
  ok "apt purge: /etc/warden, /var/lib/warden and the nftables table are gone"
  rm -f /var/log/warden-install.log
  ;;
cloudinit)
  serve
  sed -e "s#export WARDEN_VERSION=\"\"#export WARDEN_VERSION=\"$2\"#" \
      -e "s#export WARDEN_BASE_URL=\"\"#export WARDEN_BASE_URL=\"$MIRROR\"#" \
      -e "s#export WARDEN_NEVER_TOUCH=\"\"#export WARDEN_NEVER_TOUCH=\"192.0.2.0/24\"#" \
      -e "s#export WARDEN_ANTHROPIC_API_KEY=\"\"#export WARDEN_ANTHROPIC_API_KEY=\"$KEY\"#" \
      "$SRC/deploy/rarecloud/cloud-init.yaml" > /root/user-data.yaml
  cloud-init schema -c /root/user-data.yaml >/dev/null 2>&1 && ok "cloud-init schema valid" || { cloud-init schema -c /root/user-data.yaml; fail "schema"; }
  start=$(date +%s)
  # Newer cloud-init (26.1 on Ubuntu 24.04) takes the extra config as
  # `single --file` and refuses the global --file; Debian 12's 22.4 has only
  # the global one. Ask `single --help` which this one has.
  help=$(cloud-init single --help 2>&1 || true)
  case "$help" in
    *"--file"*) ci=(single --file /root/user-data.yaml) ;;
    *)          ci=(--file /root/user-data.yaml single) ;;
  esac
  out=$(cloud-init "${ci[@]}" --name runcmd --frequency always 2>&1) || { echo "$out" | tail -20; fail "cloud-init runcmd"; }
  cloud-init single --name scripts_user --frequency always >/dev/null 2>&1 || { tail -30 /var/log/warden-install.log; fail "cloud-init scripts_user"; }
  wait_green "$start"
  common_checks
  ;;
image)
  warden doctor | awk '$2 == "host" && $3 == "id" {print $4}' > /root/old-host-id
  [ -s /root/old-host-id ] || fail "no host id before the snapshot"
  systemctl stop warden warden-enforcer
  warden reset --for-image | sed 's/^/        /' || fail "reset"
  cloud-init clean --logs || fail "cloud-init clean"
  [ -e /etc/warden/warden.yaml ] && fail "reset left warden.yaml"
  systemctl is-enabled --quiet warden-firstboot && ok "reset enabled warden-firstboot" || fail "warden-firstboot not enabled"
  ok "image prepared (host id was $(cat /root/old-host-id))"
  ;;
clone)
  old=$2
  boot=$(( $(date +%s) - $(cut -d. -f1 /proc/uptime) ))
  for _ in $(seq 1 60); do [ -e /etc/warden/warden.yaml ] && break; sleep 2; done
  [ -e /etc/warden/warden.yaml ] || { journalctl -u warden-firstboot --no-pager | tail; fail "firstboot wrote no config"; }
  systemctl is-active --quiet warden-firstboot && ok "warden-firstboot ran init --write" || fail "warden-firstboot did not run"
  systemctl is-enabled --quiet warden-firstboot && fail "warden-firstboot is still enabled after its run"
  ok "warden-firstboot disabled itself"
  wait_green "$boot"
  new=$(warden doctor | awk '$2 == "host" && $3 == "id" {print $4}')
  [ -n "$new" ] && [ "$new" != "$old" ] && ok "new host id $new (was $old)" || fail "host id $new, was $old"
  grep -q '192.0.2.0/24' /etc/warden/warden.yaml && ok "never-touch from init.env" || fail "init.env not used"
  ;;
*) fail "unknown step $1" ;;
esac
echo "PASS: $1"
