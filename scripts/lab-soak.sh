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
# (their shortest allowed window), and a first policy
# rule that keeps the web rules (rule:http-*) in dry-run, so only SSH rules
# enforce. The lab install is already on enforce. The old file is put back at
# the end. Nothing changes in the shipped config.
#
# Columns: time, rss_kb (daemon + enforcer), daemon_rss_kb, cpu_pct (both,
# ps' lifetime average), store_kb (warden.db and its WAL), oldest_event_s (age
# of the oldest stored event), events, records_dropped, store_dropped,
# queue_dropped (enforcer queue), keys_shed, unparsed, incidents_open, bans
# (addresses in the nftables set now), bans_never_touch (of those, inside
# never_touch), denied_never_touch (proposals policy refused as never_touch,
# since the start).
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
vm sudo grep -q 'mode: enforce' /etc/warden/warden.yaml || { echo "$VM is not on enforce: make vm-lab installs the lab config" >&2; exit 1; }
vm sudo sh -c 'command -v sqlite3 >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y -qq sqlite3 >/dev/null'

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
    -e "s/^(  rules: +# first match wins.*)$/\1\n    - match: { kind: block_ip, by: \"rule:http-*\" }\n      decide: dryrun/" "$c"
  grep -q "^  retention: $RET" "$c" && grep -q "rule:http-\*" "$c" || { echo "could not set the soak config" >&2; exit 1; }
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
started=$(vm date '+%Y-%m-%d %H:%M:%S')
vm sudo sh -c 'setsid -f bash /opt/warden-soak/load.sh </dev/null >/dev/null 2>&1'

echo "time,rss_kb,daemon_rss_kb,cpu_pct,store_kb,oldest_event_s,events,records_dropped,store_dropped,queue_dropped,keys_shed,unparsed,incidents_open,bans,bans_never_touch,denied_never_touch" > "$CSV"
sample() {
  vm sudo STARTED="$started" sh -c '
    r=$(ps -C warden -o rss= | awk "{s+=\$1} END {print s+0}")
    d=$(ps -o rss= -p "$(systemctl show -p MainPID --value warden)" | awk "{print \$1+0}")
    c=$(ps -C warden -o %cpu= | awk "{s+=\$1} END {printf \"%.1f\", s}")
    s=$(du -kc /var/lib/warden/warden.db* 2>/dev/null | tail -n1 | awk "{print \$1}")
    o=$(sqlite3 -readonly /var/lib/warden/warden.db "select coalesce(strftime(\"%s\",\"now\") - min(time)/1000000000, 0) from events" 2>/dev/null || echo -1)
    m=$(curl -fsS http://127.0.0.1:9477/metrics 2>/dev/null)
    sum() { printf "%s\n" "$m" | awk -v n="$1" "\$1 ~ \"^\"n\"([{]|\$)\" {s+=\$NF} END {printf \"%d\", s}"; }
    ips=$(nft list set inet warden blocked4 2>/dev/null | grep -oE "([0-9]{1,3}\.){3}[0-9]{1,3}" || true)
    b=$(printf "%s\n" "$ips" | grep -c . || true)
    bnt=$(printf "%s\n" "$ips" | grep -cE "^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.169\.254$)" || true)
    dnt=$(journalctl -u warden --since "$STARTED" --no-pager -o cat | grep -c "target is in never_touch" || true)
    printf "%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n" "$r" "$d" "$c" "$s" "$o" \
      "$(sum warden_events_total)" "$(sum warden_records_dropped_total)" "$(sum warden_store_events_dropped_total)" \
      "$(sum warden_enforcer_queue_dropped_total)" "$(sum warden_detector_keys_shed_total)" \
      "$(sum warden_records_unparsed_total)" "$(sum warden_incidents_open)" "$b" "$bnt" "$dnt"
  '
}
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
awk -F, -v ret="$ret_s" -v dur="$dur" '
  NR == 1 { next }
  { n++; if ($2 > rss) rss = $2; if ($3 > drss) drss = $3; if ($5 > store) store = $5
    if ($14 > bans) bans = $14; if ($15 > bnt) bnt = $15; if ($6 > oldest) oldest = $6; last = $0 }
  END {
    split(last, f, ",")
    printf "  samples %d; peak rss %d KiB (daemon %d KiB); peak store %d KiB\n", n, rss, drss, store
    printf "  peak bans %d; bans inside never_touch %d; never_touch refusals %d\n", bans, bnt, f[16]
    printf "  drops: records %d, store %d, enforcer queue %d; keys shed %d; unparsed %d\n", f[8], f[9], f[10], f[11], f[12]
    limit = ret + 3600 + 600
    printf "  oldest event %ds (window %ds, pruned hourly)\n", oldest, ret
    fail = 0
    if (bnt > 0) { print "  FAIL: a ban landed inside never_touch"; fail = 1 }
    if (oldest > limit) { print "  FAIL: events older than the retention window"; fail = 1 }
    if (bans == 0) { print "  FAIL: no bans: the SSH rules did not enforce"; fail = 1 }
    if (!fail) print "  PASS"
    exit fail
  }' "$CSV"
