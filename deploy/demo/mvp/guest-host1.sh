#!/usr/bin/env bash
# Runs as root on host 1 of `make demo-mvp`, after scripts/vm-lab.sh install,
# with nginx, php-fpm, auditd and docker.io installed. Builds the demo site
# (PHP, an upload form that keeps any file), loads warden's exec audit rule,
# and writes the demo's conf.d fragment: every v0.5 feature on, each in its
# default monitor, shadow or ask posture. Safe to run again.
#
#   guest-host1.sh SRC MODE KEYFILE
#     SRC      the staged demo files (deploy/demo/mvp and testdata/eval)
#     MODE     fake (chat.offline, a local Jev stand-in) or live (Anthropic, Jev)
#     KEYFILE  this host's hub key, removed once it is in warden.env
set -euo pipefail
SRC=$1 MODE=$2 KEYFILE=$3
PHPV=$(ls /etc/php | sort -V | tail -n 1)
WEB=/var/www/html

echo "== host 1: site, PHP $PHPV, auditd, Docker"
# The demo's attackers send from inside the VM; nginx takes their address
# from X-Forwarded-For, but only from loopback (ngx_http_realip_module).
cat > /etc/nginx/sites-available/default <<EOF
server {
  listen 80 default_server;
  root $WEB;
  index index.php index.html;
  set_real_ip_from 127.0.0.1;
  real_ip_header X-Forwarded-For;
  location / { try_files \$uri \$uri/ =404; }
  location ~ \.php\$ {
    include snippets/fastcgi-php.conf;
    fastcgi_pass unix:/run/php/php$PHPV-fpm.sock;
  }
}
EOF
install -d -m 0755 "$WEB"
rm -f "$WEB"/index.nginx-debian.html
printf '<!doctype html><title>shop</title><p>demo shop</p>\n' > "$WEB/index.html"
# The upload exploit: it keeps any file under its own name, .php included.
cat > "$WEB/upload.php" <<'EOF'
<?php
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['f'])) {
  move_uploaded_file($_FILES['f']['tmp_name'], __DIR__ . '/uploads/' . basename($_FILES['f']['name']));
  echo "stored\n";
}
EOF
install -d -m 0755 -o www-data -g www-data "$WEB/uploads"
rm -f "$WEB"/uploads/*
# A path from the nuclei CVE pack (CVE-2020-3452, in KEV) that this site
# answers 200, for the retro-hunt.
install -d -m 0755 "$WEB/+CSCOT+"
printf 'demo\n' > "$WEB/+CSCOT+/translation-table"
nginx -t 2>/dev/null
systemctl restart nginx "php$PHPV-fpm"

# The daemon reads nginx's, PHP-FPM's and auditd's logs through group adm.
usermod -aG adm warden
touch "/var/log/php$PHPV-fpm.log"
chgrp adm "/var/log/php$PHPV-fpm.log"; chmod 0640 "/var/log/php$PHPV-fpm.log"
install -m 0644 "$SRC/deploy/audit/warden-exec.rules" /etc/audit/rules.d/warden-exec.rules
augenrules --load >/dev/null
auditctl -l | grep -q warden-exec

# Docker with the journald driver, as on the v0.5 lab host.
install -d -m 0755 /etc/docker
echo '{"log-driver": "journald"}' > /etc/docker/daemon.json
systemctl restart docker

echo "== host 1: warden config ($MODE)"
install -d -m 0755 /etc/warden/conf.d /opt/warden-mvp
if [ "$MODE" = fake ]; then
  agent_module=chat.offline
  jev_url='base_url: "http://127.0.0.1:18080"'
  # The Jev stand-in: one recorded answer for every question.
  cat > /etc/systemd/system/warden-demo-fakejev.service <<EOF
[Unit]
Description=make demo-mvp: recorded Jev answers on 127.0.0.1:18080
[Service]
DynamicUser=yes
ExecStart=/usr/bin/python3 -I $SRC/deploy/demo/mvp/fake-jev.py $SRC/testdata/jev/bruteforce-answer.json 18080
EOF
  systemctl daemon-reload
  systemctl restart warden-demo-fakejev
else
  agent_module=chat.anthropic
  jev_url=""
fi

# The yr engine (I7c), when run.sh staged a yr binary (WARDEN_DEMO_YR): pinned
# by its sha256, with the drop-in yr needs, so the curated packs run too.
yr_line=""
if [ -x /usr/local/lib/warden/yr ]; then
  yr_line="  yr: {path: /usr/local/lib/warden/yr, sha256: $(sha256sum /usr/local/lib/warden/yr | cut -d' ' -f1)}"
  mkdir -p /etc/systemd/system/warden-scan.service.d
  printf '[Service]\nMemoryDenyWriteExecute=no\n' > /etc/systemd/system/warden-scan.service.d/yr.conf
  systemctl daemon-reload
fi

# warden.yaml is the last layer, so the demo's keys go there and the lab's
# config becomes the first conf.d fragment (maps merge, later wins).
[ -f /etc/warden/conf.d/00-lab.yaml ] || mv /etc/warden/warden.yaml /etc/warden/conf.d/00-lab.yaml
cat > /etc/warden/warden.yaml <<EOF
# make demo-mvp, host 1 ($MODE). Every v0.5 feature on, in its default
# posture: monitor packs and detectors, the scorer's cascade, agent asks.
sources:
  - name: php-fpm
    module: source.file
    tag: fault
    config: { path: /var/log/php$PHPV-fpm.log }
  - name: audit
    module: source.file
    tag: auditd
    config: { path: /var/log/audit/audit.log }
  - name: uploads
    module: source.fswatch
    config: { paths: [$WEB/uploads] }
parsers:
  - module: parser.auditd
  - module: parser.fswatch
detectors:
  - module: detector.baseline
    config: { mode: monitor }
  - module: detector.filetraffic
    config: { mode: monitor }
auditors:
  - module: auditor.runtime
scan:
  roots: [$WEB]
$yr_line
policy:
  rules: !replace
    - match: { kind: block_ip }
      decide: ask
scorer:
  enabled: true
  shadow: false
  thresholds: /var/lib/warden/eval-thresholds.yaml
  config: { $jev_url }
reporting:
  digest_every: 2m             # the briefing, every 2 minutes for the demo
agent:
  level: proactive
  module: $agent_module
exporters:
  - module: exporter.http
    config: { url: "https://host.lima.internal:9480/hub/v1/ingest", token_env: WARDEN_HUB_KEY, ca_file: /etc/warden/hub-ca.pem }
hub:
  url: "https://host.lima.internal:9480"
  pull_every: 10s
  ca_file: /etc/warden/hub-ca.pem
EOF
chown root:warden /etc/warden/warden.yaml; chmod 0640 /etc/warden/warden.yaml

f=/etc/warden/warden.env
touch "$f"
sed -i '/^WARDEN_HUB_KEY=/d' "$f"
printf 'WARDEN_HUB_KEY=%s\n' "$(cat "$KEYFILE")" >> "$f"
rm -f "$KEYFILE"
if [ "$MODE" = fake ]; then
  # The stand-in takes any key; scorer.jev wants one set.
  sed -i '/^TYPESAFE_API_KEY=/d' "$f"
  echo 'TYPESAFE_API_KEY=demo-fake-not-a-key' >> "$f"
fi
chown root:warden "$f"; chmod 0640 "$f"

# The cascade's cutoffs come from `warden eval` on the labelled corpus,
# scored by the same Jev endpoint the daemon uses.
echo "== host 1: warden eval --jev (thresholds for the cascade)"
set -a; . "$f"; set +a
rm -f /var/lib/warden/eval-thresholds.yaml   # a file from an earlier setup must not pass the check below
( cd "$SRC" && warden eval -c /etc/warden/warden.yaml --jev --no-forecaster \
    --corpus testdata/eval/corpus.yaml --root . --thresholds /var/lib/warden/eval-thresholds.yaml ) > /opt/warden-mvp/eval-setup.txt
[ -f /var/lib/warden/eval-thresholds.yaml ] || {
  echo "warden eval wrote no thresholds: the scorer gave no answers (is Jev reachable, is TYPESAFE_API_KEY right?)" >&2
  cat /opt/warden-mvp/eval-setup.txt >&2; exit 1; }
chown warden:warden /var/lib/warden/eval-thresholds.yaml
tail -n 4 /opt/warden-mvp/eval-setup.txt

warden check -c /etc/warden/warden.yaml >/dev/null
systemctl enable warden-runtime.timer warden-scan.timer warden-scan-queue.timer >/dev/null 2>&1
systemctl restart warden
for _ in $(seq 1 30); do [ -S /run/wardend/ctl.sock ] && break; sleep 1; done
sleep 3
sudo -u warden warden ctl health
