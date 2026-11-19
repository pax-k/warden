#!/usr/bin/env bash
# Soak test on the lab VM (scripts/vm-lab.sh): replays the traffic corpus into
# the VM's nginx access log and drives SSH attacks through syslog, for a
# while, with the SSH rules on enforce, and samples warden every few minutes
# into a CSV on this machine. At the end it prints a summary and fails if a
# ban landed inside never_touch, nothing was banned, or the store kept events
# past its window.
#
#   scripts/lab-soak.sh [DURATION] [CSV]     DURATION in seconds or with h/m/s (default 2h)
#
# WARDEN_VM names the VM (default warden-lab); SOAK_EVERY is the sample interval
# in seconds (default 300); SOAK_RETENTION is the event window set for the run
# (default 30m; prunes run hourly, so the oldest event may be up to an hour
# older than that).
#
# The SSH load: brute forces from RFC 5737 addresses (198.51.100.0/24,
# 203.0.113.0/24, a new one every 5 seconds) that should be banned, the same
# from 10.0.0.0/8 addresses that are in never_touch and must not be, and real
# failed logins against the VM's own address (also never-touch).
#
# For the run the script sets in /etc/warden/warden.yaml: pipeline.retention
# (events) to SOAK_RETENTION, store.retention.incidents and .actions to 1h
# (their shortest allowed window), the policy rate limit to 1000 actions an
# hour (so the load is not capped at 60 bans), and two first policy rules:
# rule:ssh-* bans up to 24h are auto, every other block_ip is dry-run, so only
# SSH rules enforce. The lab install is already on enforce. The old file is
# put back at the end. Nothing changes in the shipped config.
#
# Columns: time, rss_kb (daemon + enforcer), daemon_rss_kb, cpu_pct (both,
# ps' lifetime average), store_kb (warden.db and its WAL), oldest_event_s (age
# of the oldest stored event), events, records_dropped, store_dropped,
# queue_dropped (enforcer queue), keys_shed, unparsed, incidents_open, bans
# (addresses in the nftables sets now, IPv4 and IPv6), bans_never_touch (of
# those, inside the configured never_touch plus the built-in loopback
# entries), denied_never_touch (proposals policy refused as never_touch, since
# the start). oldest_event_s is -1 when the store can't be read, which fails
# the run. The retention check skips the first 15 minutes, before the
# daemon's first prune.
# Run "make vm-lab" first. The VM is left running.
set -euo pipefail
cd "$(dirname "$0")/.."

VM="${WARDEN_VM:-warden-lab}"
EVERY="${SOAK_EVERY:-300}"
RET="${SOAK_RETENTION:-30m}"
secs() {
  case "$1" in
    *h) echo $(( ${1%h} * 3600 )) ;;
    *m) echo $(( ${1%m} * 60 )) ;;
    *s) echo "${1%s}" ;;
    *)  echo "$1" ;;
  esac
}
dur=$(secs "${1:-2h}")
ret_s=$(secs "$RET")
CSV="${2:-build/lab-soak-$(date -u +%Y%m%dT%H%M%SZ).csv}"
mkdir -p "$(dirname "$CSV")"
vm() { limactl shell --workdir / "$VM" "$@"; }

[ "$(limactl list --format '{{.Status}}' "$VM" 2>/dev/null)" = Running ] || { echo "$VM is not running: make vm-lab first" >&2; exit 1; }
vm sudo grep -qE '^  mode: enforce' /etc/warden/warden.yaml || { echo "$VM is not on enforce: make vm-lab installs the lab config" >&2; exit 1; }
vm sudo sh -c 'command -v sqlite3 >/dev/null && command -v python3 >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y -qq sqlite3 python3 >/dev/null'

# [/] keeps pkill from matching its own command line; the start is a
# separate call so pkill never sees it either.
stop_load() { vm sudo pkill -f '[/]opt/warden-soak/load[.]sh' || true; }
restore() {
  stop_load
  vm sudo sh -c 'c=/etc/warden/warden.yaml; if [ -f "$c.pre-soak" ]; then mv "$c.pre-soak" "$c" && systemctl restart warden; fi' || true
}
trap restore EXIT

# The run's config, with the old one kept for the end.
vm sudo RET="$RET" sh -c '
  set -e
  c=/etc/warden/warden.yaml
  [ -f "$c.pre-soak" ] || cp -p "$c" "$c.pre-soak"
  cp -p "$c.pre-soak" "$c"
  sed -i -E \
    -e "s/^(  retention: )168h/\1$RET/" \
    -e "s/^(    incidents: )0s/\11h/" \
    -e "s/^(    actions: )0s/\11h/" \
    -e "s/^(  rate_limit: \{ max_actions: )60,/\11000,/" \
    -e "s/^(  rules: +# first match wins.*)$/\1\n    - match: { kind: block_ip, by: \"rule:ssh-*\", max_ttl: 24h }\n      decide: auto\n    - match: { kind: block_ip }\n      decide: dryrun/" "$c"
  for want in "^  retention: $RET" "^    incidents: 1h" "^    actions: 1h" "max_actions: 1000," "rule:ssh-\*"; do
    grep -qE "$want" "$c" || { echo "could not set the soak config: $want" >&2; exit 1; }
  done
  systemctl restart warden
  sleep 3
  systemctl is-active --quiet warden || { journalctl -u warden -n 20 --no-pager >&2; exit 1; }
'

# The load runs inside the VM, so it keeps going between samples.
COPYFILE_DISABLE=1 tar -C testdata -czf - corpus | vm sudo sh -c 'rm -rf /opt/warden-soak && mkdir -p /opt/warden-soak && tar --no-same-owner --warning=no-unknown-keyword -xzf - -C /opt/warden-soak'
vm sudo tee /opt/warden-soak/load.sh >/dev/null <<'LOAD'
#!/bin/bash
# Web: every corpus line, re-stamped with the current time, about 20 lines a
# second. SSH: brute forces through syslog, as sshd logs them, from addresses
# that should be banned and from never-touch ones; and real failed logins
# against this VM's own address.
log=/var/log/nginx/access.log
mkdir -p /var/log/nginx; touch "$log"
ip=$(hostname -I | awk '{print $1}')
web() {
  while :; do
    for f in /opt/warden-soak/corpus/*.log.gz; do
      zcat "$f" | while IFS= read -r line; do
        printf '%s\n' "$line" | sed -E "s#\[[^]]+\]#[$(date -u '+%d/%b/%Y:%H:%M:%S +0000')]#" >> "$log"
        sleep 0.05
      done
    done
  done
}
burst() { # burst ADDR: six failed passwords, enough for ssh-bruteforce
  local i
  for i in 1 2 3 4 5 6; do
    logger -p authpriv.info -t sshd --id=$((RANDOM + 1000)) "Failed password for root from $1 port $((RANDOM + 1024)) ssh2"
  done
}
ssh_syslog() {
  while :; do
    if [ $((RANDOM % 2)) = 0 ]; then
      burst "198.51.100.$((RANDOM % 254 + 1))"
    else
      burst "203.0.113.$((RANDOM % 254 + 1))"
    fi
    burst "10.$((RANDOM % 256)).$((RANDOM % 256)).$((RANDOM % 254 + 1))"
    sleep 5
  done
}
ssh_real() {
  while :; do
    timeout 5 ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o ConnectTimeout=3 "soak$RANDOM@$ip" true >/dev/null 2>&1
    sleep 2
  done
}
web & ssh_syslog & ssh_real & wait
LOAD
stop_load
vm sudo sh -c 'setsid -f bash /opt/warden-soak/load.sh </dev/null >/dev/null 2>&1'

vm sudo tee /opt/warden-soak/sample.sh >/dev/null <<'SAMPLE'
#!/bin/bash
# One CSV row (without the time) of what the soak watches.
db=/var/lib/warden/warden.db
r=$(ps -C warden -o rss= | awk '{s+=$1} END {print s+0}')
d=$(ps -o rss= -p "$(systemctl show -p MainPID --value warden)" 2>/dev/null | awk '{s+=$1} END {print s+0}')
c=$(ps -C warden -o %cpu= | awk '{s+=$1} END {printf "%.1f", s}')
s=$(du -kc $db* 2>/dev/null | tail -n1 | awk '{print $1}')
o=-1
if t=$(sqlite3 -readonly "$db" 'select coalesce(min(time), 0) / 1000000000 from events' 2>/dev/null) && [ -n "$t" ]; then
  if [ "$t" -gt 0 ]; then o=$(( $(date +%s) - t )); else o=0; fi
fi
m=$(curl -fsS http://127.0.0.1:9477/metrics 2>/dev/null)
sum() { printf '%s\n' "$m" | awk -v n="$1" '$1 ~ "^"n"([{]|$)" {s+=$NF} END {printf "%d", s}'; }
# Bans in both sets, and how many fall inside never_touch as configured.
bans=$( { nft list set inet warden blocked4; nft list set inet warden blocked6; } 2>/dev/null |
  sed -n '/elements = {/,/}/p' | tr ',{}' '\n\n\n' | awk '{print $1}' | grep -E '^[0-9a-fA-F:.]+(/[0-9]+)?$' | grep -E '[.:]' || true)
nt=$(awk '/^  never_touch:/ {on=1; next} on && /^    - / {print $2; next} on && !/^ *#/ && !/^ *$/ {on=0}' /etc/warden/warden.yaml)
read -r b bnt < <(printf '%s\n' "$bans" | python3 -c '
import ipaddress, sys
nt = [ipaddress.ip_network(x, strict=False) for x in sys.argv[1].split() + ["127.0.0.0/8", "::1/128", "0.0.0.0/32", "::/128"]]
b = bnt = 0
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    n = ipaddress.ip_network(line, strict=False)
    b += 1
    bnt += any(n.version == p.version and n.overlaps(p) for p in nt)
print(b, bnt)' "$nt")
# never_touch refusals, counted from the journal since the last sample.
cur=/opt/warden-soak/journal.cursor cnt=/opt/warden-soak/never-touch.count
new=$(journalctl -u warden --no-pager -o cat --cursor-file="$cur" | grep -c "target is in never_touch" || true)
echo $(( $(cat "$cnt" 2>/dev/null || echo 0) + new )) > "$cnt"
printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' "$r" "$d" "$c" "$s" "$o" \
  "$(sum warden_events_total)" "$(sum warden_records_dropped_total)" "$(sum warden_store_events_dropped_total)" \
  "$(sum warden_enforcer_queue_dropped_total)" "$(sum warden_detector_keys_shed_total)" \
  "$(sum warden_records_unparsed_total)" "$(sum warden_incidents_open)" "$b" "$bnt" "$(cat "$cnt")"
SAMPLE
# The journal cursor starts at the load's start.
vm sudo sh -c 'rm -f /opt/warden-soak/never-touch.count; journalctl -u warden -n 1 --cursor-file=/opt/warden-soak/journal.cursor >/dev/null'

echo "time,rss_kb,daemon_rss_kb,cpu_pct,store_kb,oldest_event_s,events,records_dropped,store_dropped,queue_dropped,keys_shed,unparsed,incidents_open,bans,bans_never_touch,denied_never_touch" > "$CSV"
sample() { vm sudo bash /opt/warden-soak/sample.sh; }
end=$((SECONDS + dur))
while :; do
  row="$(date -u +%FT%TZ),$(sample)"
  echo "$row" | tee -a "$CSV"
  [ "$SECONDS" -ge "$end" ] && break
  sleep "$EVERY"
done
echo "wrote $CSV"

echo "== health"
vm sudo -u warden warden ctl health 2>&1 | sed 's/^/  /' || true
echo "== summary"
awk -F, -v ret="$ret_s" -v warm=$(( (900 + EVERY - 1) / EVERY )) '
  NR == 1 { next }
  { n++; if ($2 > rss) rss = $2; if ($3 > drss) drss = $3; if ($5 > store) store = $5
    if ($14 > bans) bans = $14; if ($15 > bnt) bnt = $15; last = $0
    if ($3 == 0) gaps++
    if ($6 < 0) unread++
    else if (n > warm && $6 > oldest) oldest = $6 }
  END {
    split(last, f, ",")
    printf "  samples %d; peak rss %d KiB (daemon %d KiB); peak store %d KiB\n", n, rss, drss, store
    printf "  peak bans %d; bans inside never_touch %d; never_touch refusals %d\n", bans, bnt, f[16]
    printf "  drops: records %d, store %d, enforcer queue %d; keys shed %d; unparsed %d\n", f[8], f[9], f[10], f[11], f[12]
    limit = ret + 3600 + 600
    printf "  oldest event after the first prune %ds (window %ds, pruned hourly)\n", oldest, ret
    if (gaps) printf "  %d sample(s) found no daemon process\n", gaps
    fail = 0
    if (bnt > 0) { print "  FAIL: a ban landed inside never_touch"; fail = 1 }
    if (oldest > limit) { print "  FAIL: events older than the retention window"; fail = 1 }
    if (unread) { printf "  FAIL: the store could not be read in %d sample(s)\n", unread; fail = 1 }
    if (bans == 0) { print "  FAIL: no bans: the SSH rules did not enforce"; fail = 1 }
    if (!fail) print "  PASS"
    exit fail
  }' "$CSV"
