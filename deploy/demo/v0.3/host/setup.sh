#!/bin/sh
# Inside the demo host: users, nginx, TLS for the integrations listener,
# intel data, then the root enforcer and the unprivileged daemon.
set -eu
useradd --system warden 2>/dev/null || true
mkdir -p /var/lib/warden /run/wardend /run/warden-enforcer /demo/packs /demo/tls
cp /demo/host/feed.txt /demo/feed.txt
cp /demo/packsrc/nuclei-cves.yaml /demo/packs/
chown warden /var/lib/warden /run/wardend
# A CA and a server certificate for 172.30.0.10 (bouncers verify TLS).
cd /demo/tls
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=warden demo CA" -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=172.30.0.10" -keyout server.key -out server.csr 2>/dev/null
printf "subjectAltName=IP:172.30.0.10" > san.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile san.ext -out server.pem 2>/dev/null
chown warden server.key server.pem
# nginx serves the demo site; its access log is what warden reads.
sed -i 's#root /var/www/html;#root /demo/host/www;#' /etc/nginx/sites-enabled/default
nginx
chmod 755 /var/log/nginx; touch /var/log/nginx/access.log; chmod 644 /var/log/nginx/access.log
warden check -c /demo/host/warden.yaml
su warden -s /bin/sh -c "TAXII_AUTH='$TAXII_AUTH' warden intel update -c /demo/host/warden.yaml"
warden enforcer -c /demo/host/warden.yaml 2>/var/log/enforcer.log &
sleep 1
su warden -s /bin/sh -c 'warden daemon -c /demo/host/warden.yaml >/var/lib/warden/daemon.out 2>/var/lib/warden/daemon.log &'
sleep 3
