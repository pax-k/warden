#!/bin/sh
# Appends synthetic log lines to DIR/auth.log and DIR/access.log, stamped with
# the current time, so a local daemon has something to detect (make dev-live).
# Addresses are from the documentation ranges (RFC 5737); nothing here is real.
set -eu
DIR="${1:-tmp/dev}"
mkdir -p "$DIR"
AUTH="$DIR/auth.log"
ACCESS="$DIR/access.log"
touch "$AUTH" "$ACCESS"

sshd() { printf '%s web1 sshd[%d]: %s\n' "$(date '+%b %e %H:%M:%S')" "$$" "$1" >> "$AUTH"; }
http() { printf '%s - - [%s] "GET %s HTTP/1.1" %s 153 "-" "%s"\n' "$1" "$(date -u '+%d/%b/%Y:%H:%M:%S +0000')" "$2" "$3" "$4" >> "$ACCESS"; }

i=0
while :; do
  i=$((i + 1))
  n=$((i % 40))
  # Ordinary traffic.
  http 192.0.2.10 "/" 200 "Mozilla/5.0"
  if [ $((i % 7)) -eq 0 ]; then http "203.0.113.$((i % 200 + 1))" "/about" 200 "Mozilla/5.0"; fi
  # An SSH brute-forcer that rotates through a few addresses.
  if [ $((i % 3)) -eq 0 ]; then sshd "Failed password for root from 198.51.100.$((i / 60 % 5 + 20)) port 4$n ssh2"; fi
  # Somebody guessing user names.
  if [ $((i % 11)) -eq 0 ]; then sshd "Invalid user user$n from 203.0.113.50 port 5$n"; fi
  # A web scanner probing well-known paths, then flooding 404s.
  case $n in
    5) http 198.51.100.77 "/.env" 404 "scanner" ;;
    6) http 198.51.100.77 "/.git/config" 404 "scanner" ;;
    7) http 198.51.100.77 "/wp-login.php" 404 "scanner" ;;
  esac
  if [ $((i % 2)) -eq 0 ] && [ "$n" -gt 20 ]; then http 198.51.100.99 "/missing-$i" 404 "curl/8.0"; fi
  # A legitimate login now and then.
  if [ $((i % 97)) -eq 0 ]; then sshd "Accepted publickey for deploy from 192.0.2.10 port 50122 ssh2: ED25519 SHA256:abc"; fi
  sleep 0.25
done
