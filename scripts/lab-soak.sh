#!/usr/bin/env bash
# Soak test on the lab VM (scripts/vm-lab.sh): replays the traffic corpus into
# the VM's nginx access log and runs an SSH brute force against the VM, for a
# while, and samples warden every few minutes into a CSV on this machine.
#
#   scripts/lab-soak.sh [DURATION] [CSV]     DURATION in seconds or with h/m (default 2h)
#
# WARDEN_VM names the VM (default warden-lab); SOAK_EVERY is the sample interval
# in seconds (default 300). Columns: time, rss_kb (daemon + enforcer), cpu_pct
# (both, ps' lifetime average), store_kb (warden.db and its WAL), events,
# records_dropped, store_dropped, unparsed, incidents_open.
# Run "make vm-lab" first. The VM is left running.
set -euo pipefail
cd "$(dirname "$0")/.."

VM="${WARDEN_VM:-warden-lab}"
EVERY="${SOAK_EVERY:-300}"
dur="${1:-2h}"
case "$dur" in
  *h) dur=$(( ${dur%h} * 3600 )) ;;
  *m) dur=$(( ${dur%m} * 60 )) ;;
esac
CSV="${2:-build/lab-soak-$(date -u +%Y%m%dT%H%M%SZ).csv}"
mkdir -p "$(dirname "$CSV")"
vm() { limactl shell --workdir / "$VM" "$@"; }

[ "$(limactl list --format '{{.Status}}' "$VM" 2>/dev/null)" = Running ] || { echo "$VM is not running: make vm-lab first" >&2; exit 1; }

# The load runs inside the VM, so it keeps going between samples.
COPYFILE_DISABLE=1 tar -C testdata -czf - corpus | vm sudo sh -c 'rm -rf /opt/warden-soak && mkdir -p /opt/warden-soak && tar --no-same-owner --warning=no-unknown-keyword -xzf - -C /opt/warden-soak'
vm sudo tee /opt/warden-soak/load.sh >/dev/null <<'LOAD'
#!/bin/bash
# Web: every corpus line, re-stamped with the current time, about 20 lines a
# second. SSH: failed logins against this VM's own address.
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
ssh_bf() {
  while :; do
    timeout 5 ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o ConnectTimeout=3 "soak$RANDOM@$ip" true >/dev/null 2>&1
    sleep 2
  done
}
web & ssh_bf & wait
LOAD
# [/] keeps pkill from matching its own command line; the start is a
# separate call so pkill never sees it either.
stop_load() { vm sudo pkill -f '[/]opt/warden-soak/load[.]sh' || true; }
stop_load
vm sudo sh -c 'setsid -f bash /opt/warden-soak/load.sh </dev/null >/dev/null 2>&1'
trap stop_load EXIT

echo "time,rss_kb,cpu_pct,store_kb,events,records_dropped,store_dropped,unparsed,incidents_open" > "$CSV"
sample() {
  vm sudo sh -c '
    ps -C warden -o rss=,%cpu= | awk "{r+=\$1; c+=\$2} END {printf \"%d,%.1f,\", r, c}"
    du -kc /var/lib/warden/warden.db* 2>/dev/null | tail -n1 | awk "{printf \"%d,\", \$1}"
    m=$(curl -fsS http://127.0.0.1:9477/metrics 2>/dev/null)
    sum() { printf "%s\n" "$m" | awk -v n="$1" "\$1 ~ \"^\"n\"([{]|\$)\" {s+=\$NF} END {printf \"%d\", s}"; }
    printf "%s,%s,%s,%s,%s\n" "$(sum warden_events_total)" "$(sum warden_records_dropped_total)" \
      "$(sum warden_store_events_dropped_total)" "$(sum warden_records_unparsed_total)" "$(sum warden_incidents_open)"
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
