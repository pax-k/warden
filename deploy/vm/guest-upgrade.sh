#!/usr/bin/env bash
# Runs as root inside a fresh lab VM (scripts/vm-lab.sh upgrade). Installs the
# old release package, switches it to enforce, gets an SSH attacker banned,
# then installs the new package over it and checks that the upgrade kept the
# config, the store and the ban, and that each migration ran once. Exits
# non-zero if any check fails.
#
#   guest-upgrade.sh OLD.deb NEW.deb
set -uo pipefail
OLD=${1:?usage: guest-upgrade.sh OLD.deb NEW.deb}
NEW=${2:?usage: guest-upgrade.sh OLD.deb NEW.deb}
export DEBIAN_FRONTEND=noninteractive
apt="apt-get -o DPkg::Lock::Timeout=600"
CONF=/etc/warden/warden.yaml
DB=/var/lib/warden/warden.db

failures=0
ok()   { printf '  ok    %s\n' "$1"; }
bad()  { printf '  FAIL  %s\n' "$1"; failures=$((failures + 1)); }
check()   { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
die()  { echo "guest-upgrade: $*" >&2; journalctl -u warden -u warden-enforcer -n 40 --no-pager >&2; exit 1; }
in_set() { nft list set inet warden blocked4 2>/dev/null | grep -qw "$1"; }
ctl() { sudo -u warden warden ctl "$@"; }
q() { sqlite3 -readonly "$DB" "$1"; }
wait_sock() {
  for _ in $(seq 1 30); do [ -S /run/wardend/ctl.sock ] && ctl health >/dev/null 2>&1 && return 0; sleep 1; done
  return 1
}

command -v warden >/dev/null && die "warden is already installed; the upgrade test needs a fresh VM"
$apt install -y -q --no-install-recommends sqlite3 >/dev/null || die "could not install sqlite3"

echo "== install $(basename "$OLD")"
$apt install -y -q "$OLD" || die "installing $OLD failed"
old_version=$(warden --version)
echo "  $old_version"
[ -f "$CONF" ] || die "the package wrote no $CONF"

# The lab is disposable, so it enforces: the test needs a real ban.
sed -i -E 's/^([[:space:]]*mode:[[:space:]]*)dryrun/\1enforce/' "$CONF"
grep -Eq '^[[:space:]]*mode:[[:space:]]*enforce' "$CONF" || die "could not switch policy.mode to enforce"
systemctl restart warden-enforcer warden
wait_sock || die "daemon did not come up after the switch to enforce"

echo "== ban an attacker on $(basename "$OLD")"
attacker=198.51.100.$((RANDOM % 200 + 20))
for i in 1 2 3 4 5 6; do
  logger -p authpriv.info -t sshd --id=$((4000 + i)) "Failed password for root from $attacker port 4000$i ssh2"
done
for _ in $(seq 1 30); do in_set "$attacker" && break; sleep 1; done
in_set "$attacker" || die "$attacker was not banned before the upgrade"
ok "$attacker is in the nftables set"

conf_sum=$(sha256sum "$CONF" | cut -d' ' -f1)
conf_mode=$(stat -c '%a %U:%G' "$CONF")
db_inode=$(stat -c %i "$DB")
old_schema=$(q 'SELECT COALESCE(MAX(v),0) FROM schema_version')
old_incidents=$(q 'SELECT COUNT(*) FROM incidents')
old_actions=$(q 'SELECT COUNT(*) FROM actions')
echo "  schema v$old_schema, $old_incidents incident(s), $old_actions action(s)"

echo "== upgrade to $(basename "$NEW")"
$apt install -y -q "$NEW" || die "upgrading to $NEW failed"
new_version=$(warden --version)
echo "  $new_version"
wait_sock || die "daemon did not come up after the upgrade"
check "the version changed ($old_version -> $new_version)" test "$old_version" != "$new_version"
check "both services are active" systemctl is-active --quiet warden-enforcer warden
check "$CONF is unchanged" test "$(sha256sum "$CONF" | cut -d' ' -f1)" = "$conf_sum"
check "$CONF keeps its mode and owner ($conf_mode)" test "$(stat -c '%a %U:%G' "$CONF")" = "$conf_mode"
check "policy is still enforce" grep -Eq '^[[:space:]]*mode:[[:space:]]*enforce' "$CONF"
check "the store is the same file" test "$(stat -c %i "$DB")" = "$db_inode"
check "incidents are kept" test "$(q 'SELECT COUNT(*) FROM incidents')" -ge "$old_incidents"
check "actions are kept" test "$(q 'SELECT COUNT(*) FROM actions')" -ge "$old_actions"
check "$attacker is still in the nftables set" in_set "$attacker"
check "warden ctl bans still lists $attacker" sh -c "sudo -u warden warden ctl bans | grep -q '$attacker'"

schema_once() { # every migration recorded once, none skipped
  [ "$(q 'SELECT COUNT(*) FROM schema_version')" = "$(q 'SELECT COUNT(DISTINCT v) FROM schema_version')" ] &&
    [ "$(q 'SELECT COUNT(*) FROM schema_version')" = "$(q 'SELECT MAX(v) FROM schema_version')" ]
}
new_schema=$(q 'SELECT MAX(v) FROM schema_version')
echo "  schema v$old_schema -> v$new_schema"
check "schema is at or past v$old_schema" test "$new_schema" -ge "$old_schema"
check "each migration ran once" schema_once

echo "== restart after the upgrade"
systemctl restart warden-enforcer warden
wait_sock || die "daemon did not come up after the restart"
check "no migration ran again" test "$(q 'SELECT COUNT(*) FROM schema_version')" = "$new_schema"
check "$attacker is still banned after a restart" in_set "$attacker"

echo "== doctor"
warden doctor 2>&1 | sed 's/^/  /'

echo
if [ "$failures" -eq 0 ]; then echo "PASS: upgrade kept config, state and bans"; else echo "FAIL: $failures check(s) failed"; fi
exit $(( failures > 0 ))
