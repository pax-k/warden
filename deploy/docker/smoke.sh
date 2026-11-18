#!/usr/bin/env bash
# End-to-end smoke test inside the privileged itest container: root enforcer +
# unprivileged daemon, a real SSH brute force in auth.log, a real nftables ban,
# then unban via the ctl API. Exits non-zero on the first failed check.
# Run with: make smoke
set -euo pipefail
cd /src

ATTACKER=198.51.100.23
PROTECTED=10.9.9.9 # inside policy.never_touch (10.0.0.0/8)
CTL=(warden ctl --socket /tmp/wardend/ctl.sock)

dump() {
	echo "--- nft ruleset:"; nft list ruleset 2>&1 || true
	echo "--- enforcer log:"; cat /tmp/enf.log 2>/dev/null || true
	echo "--- daemon log:"; cat /tmp/daemon.log 2>/dev/null || true
	echo "--- daemon stdout:"; cat /tmp/daemon.out 2>/dev/null || true
}
fail() { echo "FAIL: $*" >&2; dump >&2; exit 1; }
pass() { echo "ok: $*"; }
trap 'fail "command failed at line $LINENO: $BASH_COMMAND"' ERR

# as_warden runs a command as the unprivileged daemon user.
as_warden() { su warden -s /bin/sh -c "$*"; }

# in_set reports whether the IP is an element of inet warden blocked4. The
# output is captured first: `nft | grep -q` under pipefail can fail on SIGPIPE.
in_set() { local s; s=$(nft list set inet warden blocked4 2>/dev/null) || return 1; grep -qwF "$1" <<<"$s"; }
not_in_set() { ! in_set "$1"; }

# wait_for polls a condition for up to $1 seconds.
wait_for() {
	local secs=$1; shift
	for _ in $(seq $((secs * 4))); do "$@" && return 0; sleep 0.25; done
	return 1
}

auth_fail() { echo "$(date '+%b %e %H:%M:%S') web1 sshd[$2]: Failed password for root from $1 port 4000$3 ssh2" >> /var/log/auth.log; }

CGO_ENABLED=0 go build -o /usr/local/bin/warden ./cmd/warden
useradd --system warden
mkdir -p /etc/warden/rules /var/log/nginx /var/lib/warden && cp rules/*.yaml /etc/warden/rules/
touch /var/log/auth.log /var/log/nginx/access.log && chmod 644 /var/log/auth.log /var/log/nginx/access.log
chown warden /var/lib/warden
# start_at: beginning so lines written before the tailer opens the (empty)
# file are still read; the default "end" would make this test racy.
sed -e 's/mode: dryrun /mode: enforce/' -e 's#/run/wardend/#/tmp/wardend/#' \
	-e 's#config: { path: /var/log/auth.log }#config: { path: /var/log/auth.log, start_at: beginning }#' \
	deploy/warden.example.yaml > /etc/warden/warden.yaml
grep -q 'mode: enforce' /etc/warden/warden.yaml || fail "config not switched to enforce mode"
grep -q 'auth.log, start_at: beginning' /etc/warden/warden.yaml || fail "auth source not switched to start_at: beginning"
mkdir -p /tmp/wardend && chown warden /tmp/wardend
warden check -c /etc/warden/warden.yaml >/dev/null
pass "config check"

warden enforcer -c /etc/warden/warden.yaml 2>/tmp/enf.log &
ENF_PID=$!
wait_for 10 test -S /run/warden/enforcer.sock || fail "enforcer socket did not appear"
pass "enforcer listening"

as_warden 'warden daemon -c /etc/warden/warden.yaml 2>/tmp/daemon.log >/tmp/daemon.out & echo $! >/tmp/daemon.pid'
DAEMON_PID=$(cat /tmp/daemon.pid)
wait_for 10 as_warden "${CTL[*]} status >/dev/null 2>&1" || fail "daemon ctl socket not answering"
pass "daemon up (pid $DAEMON_PID)"

in_set "$ATTACKER" && fail "$ATTACKER blocked before any traffic"

# Six failures each (rule ssh-bruteforce fires at 5): the attacker must be
# banned, the never_touch address must not be.
for i in 1 2 3 4 5 6; do
	auth_fail "$ATTACKER" 99 "$i"
	auth_fail "$PROTECTED" 98 "$i"
done

wait_for 15 in_set "$ATTACKER" || fail "$ATTACKER not in nftables set blocked4 after brute force"
pass "$ATTACKER banned in nftables"

as_warden "${CTL[*]} bans" > /tmp/bans.json
grep -qF "$ATTACKER" /tmp/bans.json || fail "ctl bans does not list $ATTACKER: $(cat /tmp/bans.json)"
pass "ctl bans lists $ATTACKER"

in_set "$PROTECTED" && fail "never_touch address $PROTECTED was blocked"
grep -qF "$PROTECTED" /tmp/bans.json && fail "never_touch address $PROTECTED has a ban record"
pass "never_touch $PROTECTED left alone"

as_warden "${CTL[*]} unban $ATTACKER" >/dev/null
wait_for 10 not_in_set "$ATTACKER" || fail "$ATTACKER still in nftables set after unban"
pass "$ATTACKER removed from nftables after unban"

as_warden "${CTL[*]} bans" > /tmp/bans.json
grep -qF "$ATTACKER" /tmp/bans.json && fail "ctl bans still lists $ATTACKER after unban: $(cat /tmp/bans.json)"
pass "ctl bans empty after unban"

kill -0 "$ENF_PID" 2>/dev/null || fail "enforcer exited"
kill -0 "$DAEMON_PID" 2>/dev/null || fail "daemon exited"
if grep -hi '"level":"ERROR"' /tmp/enf.log /tmp/daemon.log; then fail "ERROR lines in logs"; fi
pass "both processes alive, no ERROR logs"

echo "smoke: PASS"
