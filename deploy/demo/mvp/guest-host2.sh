#!/usr/bin/env bash
# Runs as root on host 2 of `make demo-mvp`, after scripts/vm-lab.sh install.
# Sets up warden-hub with TLS from a CA made here (host 1 reaches the hub
# through Lima's port forward as host.lima.internal), and points this host's
# own daemon at the hub. Prints nothing secret. Safe to run again.
#
#   guest-host2.sh hub         CA, certificate, hub.yaml, hub.env; start warden-hub
#   guest-host2.sh key HOST F  make HOST's hub key and write it to file F (mode 600)
#   guest-host2.sh daemon      this host's exporter and hub: config; restart warden
set -euo pipefail
PORT=9480

hub() {
  id warden-hub >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin warden-hub
  install -d -m 0755 /etc/warden
  # A new CA and certificate when missing or expiring within a day (they last 7 days).
  if ! openssl x509 -checkend 86400 -noout -in /etc/warden/hub-cert.pem >/dev/null 2>&1; then
    local t
    t=$(mktemp -d)
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 \
      -subj "/CN=warden demo CA" -keyout "$t/ca.key" -out "$t/ca.pem" 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -subj "/CN=warden-hub" -keyout "$t/hub.key" -out "$t/hub.csr" 2>/dev/null
    printf 'subjectAltName=DNS:host.lima.internal,DNS:localhost,IP:127.0.0.1\n' > "$t/ext"
    openssl x509 -req -in "$t/hub.csr" -CA "$t/ca.pem" -CAkey "$t/ca.key" -CAcreateserial \
      -days 7 -extfile "$t/ext" -out "$t/hub.pem" 2>/dev/null
    install -m 0644 "$t/ca.pem" /etc/warden/hub-ca.pem
    install -m 0644 "$t/hub.pem" /etc/warden/hub-cert.pem
    install -m 0640 -g warden-hub "$t/hub.key" /etc/warden/hub-key.pem
    rm -rf "$t"
  fi
  cat > /etc/warden/hub.yaml <<EOF
listen: 0.0.0.0:$PORT
data_dir: /var/lib/warden-hub
customer: demo
token_env: WARDEN_HUB_TOKEN
tls_cert: /etc/warden/hub-cert.pem
tls_key: /etc/warden/hub-key.pem
EOF
  [ -f /etc/warden/hub.env ] || { umask 077; echo "WARDEN_HUB_TOKEN=$(openssl rand -hex 24)" > /etc/warden/hub.env; }
  chmod 600 /etc/warden/hub.env
  systemctl daemon-reload
  systemctl enable warden-hub >/dev/null 2>&1
  systemctl restart warden-hub
  local up=0
  for _ in $(seq 1 20); do
    # curl fails on a TLS error; a 401 without the token means the hub answers.
    curl -s -o /dev/null --cacert /etc/warden/hub-ca.pem "https://127.0.0.1:$PORT/metrics" && { up=1; break; }
    sleep 1
  done
  [ $up = 1 ] || { echo "hub does not answer over TLS on :$PORT" >&2; journalctl -u warden-hub -n 30 --no-pager >&2; exit 1; }
  echo "hub: warden-hub on :$PORT with TLS"
}

# key HOST FILE: the key is printed once by `hub key add`; keep it in FILE
# and print nothing.
key() {
  local host=$1 out=$2 k
  sudo -u warden-hub warden hub key revoke "$host" --hub-config /etc/warden/hub.yaml >/dev/null 2>&1 || true
  # The key is the first line on stdout; the notes go to stderr.
  k=$(sudo -u warden-hub warden hub key add "$host" --hub-config /etc/warden/hub.yaml 2>/dev/null | head -n 1)
  [ -n "$k" ] || { echo "hub key add $host printed no key" >&2; exit 1; }
  (umask 077; printf '%s\n' "$k" > "$out")
  echo "hub: key made for $host"
}

daemon() {
  local keyfile=$1
  install -d -m 0755 /etc/warden/conf.d
  # warden.yaml is the last layer, so the demo's keys go there and the lab's
  # config becomes the first conf.d fragment (maps merge, later wins).
  [ -f /etc/warden/conf.d/00-lab.yaml ] || mv /etc/warden/warden.yaml /etc/warden/conf.d/00-lab.yaml
  cat > /etc/warden/warden.yaml <<EOF
# make demo-mvp, host 2: push to the hub on this host, pull shared bans.
policy:
  rules: !replace
    - match: { kind: block_ip }
      decide: ask
exporters:
  - module: exporter.http
    config: { url: "https://127.0.0.1:$PORT/hub/v1/ingest", token_env: WARDEN_HUB_KEY, ca_file: /etc/warden/hub-ca.pem }
hub:
  url: "https://127.0.0.1:$PORT"
  pull_every: 10s
  ca_file: /etc/warden/hub-ca.pem
EOF
  chown root:warden /etc/warden/warden.yaml; chmod 0640 /etc/warden/warden.yaml
  local f=/etc/warden/warden.env
  touch "$f"
  sed -i '/^WARDEN_HUB_KEY=/d' "$f"
  printf 'WARDEN_HUB_KEY=%s\n' "$(cat "$keyfile")" >> "$f"
  chown root:warden "$f"; chmod 0640 "$f"
  rm -f "$keyfile"
  warden check -c /etc/warden/warden.yaml >/dev/null
  systemctl restart warden
  for _ in $(seq 1 30); do [ -S /run/wardend/ctl.sock ] && break; sleep 1; done
  echo "host 2: daemon pushes to and pulls from the hub"
}

case "${1:-}" in
  hub) hub ;;
  key) key "$2" "$3" ;;
  daemon) daemon "$2" ;;
  *) sed -n '2,10p' "$0" >&2; exit 2 ;;
esac
