#!/usr/bin/env bash
# The v0.3 "Threat intel" milestone demo (docs/milestones/v0.3-threat-intel.md),
# with real traffic and real nftables on Docker:
#
#   wd-host    172.30.0.10  privileged Debian 12: nginx, root enforcer, daemon
#   wd-taxii   172.30.0.20  OASIS medallion TAXII 2.1 server
#   wd-otel    172.30.0.30  OpenTelemetry collector (OTLP/HTTP + syslog receivers)
#   wd-bouncer 172.30.0.40  CrowdSec's cs-custom-bouncer reading the decisions stream
#   clients    .70 (on the feed), .171 (on the TAXII feed), .150 (CVE prober),
#              .100 (on the feed but inside never_touch)
#
#   deploy/demo/v0.3/run.sh            # all steps; prints PASS / FAIL per check
#   KEEP=1 deploy/demo/v0.3/run.sh     # leave the containers running afterwards
set -euo pipefail
cd "$(dirname "$0")/../../.."
D=deploy/demo/v0.3
NET=warden-demo
ARCH=$(docker version --format '{{.Server.Arch}}')
fails=0
results=()

say() { printf '\n== %s\n' "$*"; }
check() { # check "description" command...
	local desc=$1
	shift
	if "$@" >/dev/null 2>&1; then
		results+=("PASS  $desc")
		echo "PASS  $desc"
	else
		results+=("FAIL  $desc")
		echo "FAIL  $desc"
		fails=$((fails + 1))
	fi
}
host() { docker exec wd-host "$@"; }
ctl() { docker exec -u warden wd-host warden ctl --socket /run/wardend/ctl.sock "$@"; }
api() { docker exec -u warden wd-host curl -s --unix-socket /run/wardend/ctl.sock "http://w$1"; }
client() { # client IP URL-path -> HTTP status (000 when dropped)
	docker run --rm --network $NET --ip "$1" curlimages/curl:8.11.0 -s -o /dev/null -w '%{http_code}' --max-time 3 "http://172.30.0.10$2" || true
}
logline() { # append a combined-format line to nginx's access log
	host sh -c "echo '$1 - - [$(date -u '+%d/%b/%Y:%H:%M:%S +0000')] \"GET $2 HTTP/1.1\" $3 153 \"-\" \"Mozilla/5.0\"' >> /var/log/nginx/access.log"
}
teardown() {
	docker rm -f wd-host wd-taxii wd-otel wd-bouncer >/dev/null 2>&1 || true
	docker network rm $NET >/dev/null 2>&1 || true
}
cleanup() { [ "${KEEP:-}" = 1 ] || teardown; }
trap cleanup EXIT

say "build"
mkdir -p $D/.build
GOOS=linux GOARCH=$ARCH CGO_ENABLED=0 go build -trimpath -o $D/.build/warden ./cmd/warden
docker build -q -t warden-demo-host -f $D/host/Dockerfile $D >/dev/null
docker build -q -t warden-demo-bouncer --build-arg ARCH=$ARCH -f $D/bouncer/Dockerfile $D >/dev/null
teardown
docker network create --subnet 172.30.0.0/24 $NET >/dev/null

say "start TAXII server, collector, host"
docker run -d --name wd-taxii --network $NET --ip 172.30.0.20 -v "$PWD/$D/taxii:/taxii:ro" python:3.12-slim \
	sh -c "pip install -q medallion==3.0.0 2>/dev/null && medallion --host 0.0.0.0 --port 5000 /taxii/config.json" >/dev/null
docker run -d --name wd-otel --network $NET --ip 172.30.0.30 \
	-v "$PWD/$D/otel/config.yaml:/etc/otelcol-contrib/config.yaml:ro" otel/opentelemetry-collector-contrib:0.140.0 >/dev/null
for _ in $(seq 1 60); do docker run --rm --network $NET curlimages/curl:8.11.0 -s -o /dev/null -u admin:Password0 http://172.30.0.20:5000/taxii2/ && break; sleep 2; done
docker run -d --privileged --name wd-host --network $NET --ip 172.30.0.10 \
	-e TAXII_AUTH="Basic $(printf admin:Password0 | base64)" \
	-v "$PWD/$D/host:/demo/host:ro" -v "$PWD/$D/.build/warden:/usr/local/bin/warden:ro" \
	-v "$PWD/rules:/demo/rules:ro" -v "$PWD/packs:/demo/packsrc:ro" warden-demo-host sleep infinity >/dev/null
host /demo/host/setup.sh

say "1. feed set in monitor: would have dropped N"
for _ in 1 2 3; do client 172.30.0.70 / >/dev/null; done
for _ in 1 2; do client 172.30.0.100 / >/dev/null; done
sleep 2
ctl feeds demote demo-drop >/dev/null # re-sync now (it is in monitor already)
feeds=$(ctl feeds)
echo "$feeds" | grep -E '"(mode|blocked|cut|would_drop|would_drop_sources)"'
check "feed starts in monitor" grep -q '"mode": "monitor"' <<<"$feeds"
check "would have dropped the 3 requests of 172.30.0.70 (one source)" grep -q '"would_drop": 3' <<<"$feeds"
check "nothing dropped while in monitor" test "$(client 172.30.0.70 /)" = 200

say "2. never_touch inside a listed prefix; promote; real drops"
ctl feeds promote demo-drop >/dev/null
nft=$(host nft list set inet warden feeds4)
echo "$nft" | grep -A2 elements || true
check "feeds4 holds 172.30.0.64/27 (the /26 minus never_touch)" grep -q '172.30.0.64/27' <<<"$nft"
check "the never_touch /27 is not in the set" sh -c "! grep -q '172.30.0.96' <<<'$nft'"
check "172.30.0.70 (listed) is dropped by nftables" test "$(client 172.30.0.70 /)" = 000
check "172.30.0.100 (listed, but never_touch) still connects" test "$(client 172.30.0.100 /)" = 200

say "3. CDN edge: probes from Cloudflare are not banned; health warns"
logline 104.16.1.1 /.env 404
logline 104.16.1.1 /.git/config 404
for i in $(seq 1 120); do logline "104.16.$((i % 200)).$((i % 250 + 1))" "/page-$i" 200; done
sleep 3
acts=$(ctl actions)
check "block of 104.16.1.1 denied as a CDN/WAF edge" grep -q 'CDN/WAF edge' <<<"$acts"
check "health warns: behind a CDN, trusted_proxies unset" sh -c "$(declare -f ctl); ctl health | grep -q trusted_proxies"

say "4. CVE probe answered 200: critical, with KEV and EPSS"
check "the probe was answered 200" test "$(client 172.30.0.150 /api/convertcsvtoparquet.php)" = 200
sleep 3
inc=$(ctl incidents | jq -r '[.[] | select(.key == "src_ip:172.30.0.150")][0].id // empty')
ev=$(api "/v1/incidents/$inc/evidence")
echo "$ev" | grep -o '"exploits":\[[^]]*\]' | head -c 300; echo
check "incident fired nuclei-cves-cve-probe-answered" sh -c "$(declare -f ctl); ctl incident $inc | grep -q nuclei-cves-cve-probe-answered"
check "evidence lists CVE-2024-9463 as known exploited (KEV)" sh -c "grep -q 'CVE-2024-9463' <<<'$ev' && grep -q '\"kev\":true' <<<'$ev'"

say "5. TAXII indicator feed; incident from the listed client; sighting"
host warden intel lookup -c /demo/host/warden.yaml 172.30.0.171 172.30.0.172
check "172.30.0.171 is on demo-taxii (IP indicator); the domain indicator is ignored" \
	sh -c "docker exec wd-host warden intel lookup -c /demo/host/warden.yaml 172.30.0.171 | grep -q demo-taxii"
for p in /.env /.git/config /wp-config.php.bak; do client 172.30.0.171 "$p" >/dev/null; done
sleep 3
check "172.30.0.171 banned by the path-probe rule" sh -c "$(declare -f ctl); ctl bans | grep -q 172.30.0.171"
check "a STIX sighting for 172.30.0.171 was written" host grep -q "172.30.0.171" /var/lib/warden/sightings.jsonl
host sh -c "TAXII_AUTH='$(docker exec wd-host printenv TAXII_AUTH)' warden intel pull-rules demo-taxii -c /demo/host/warden.yaml --out /tmp/pulled.yaml"
check "pull-rules turned the Sigma indicator into a draft rule" host grep -q 'cmd=whoami' /tmp/pulled.yaml

say "6. CrowdSec bouncer on the decisions stream"
key=$(ctl keys create demo-bouncer --scope decisions:read | sed -n 's/.*"secret": "\(wk_[^"]*\)".*/\1/p')
docker run -d --name wd-bouncer --network $NET --ip 172.30.0.40 -v "$PWD/$D/bouncer/hook.sh:/hook.sh:ro" warden-demo-bouncer \
	sh -c "cp /demo-ca.pem /usr/local/share/ca-certificates/demo.crt 2>/dev/null; sleep infinity" >/dev/null
docker cp wd-host:/demo/tls/ca.pem /tmp/demo-ca.pem 2>/dev/null || host cat /demo/tls/ca.pem >/tmp/demo-ca.pem
docker cp /tmp/demo-ca.pem wd-bouncer:/usr/local/share/ca-certificates/warden-demo.crt
docker exec wd-bouncer update-ca-certificates >/dev/null 2>&1
docker exec wd-bouncer sh -c "cat > /bouncer.yaml <<EOF
bin_path: /hook.sh
feed_via_stdin: false
update_frequency: 2s
cache_retention_duration: 2s
daemonize: false
log_mode: stdout
log_level: info
api_url: https://172.30.0.10:8085/
api_key: $key
EOF
crowdsec-custom-bouncer -c /bouncer.yaml >/var/log/bouncer.out 2>&1 &"
sleep 6
dec=$(docker exec wd-bouncer cat /var/log/bouncer-decisions.log 2>/dev/null || true)
echo "$dec"
check "bouncer received the ban of 172.30.0.171" grep -q 'add 172.30.0.171' <<<"$dec"
check "bouncer received the promoted feed range 172.30.0.64/27" grep -q 'add 172.30.0.64/27' <<<"$dec"
check "the decisions key cannot approve or unban (no such route)" test "$(docker exec wd-bouncer curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "X-Api-Key: $key" https://172.30.0.10:8085/v1/bans/172.30.0.171)" = 404

say "5b. unban: false-positive sighting; bouncer removes it"
ctl unban 172.30.0.171 >/dev/null
sleep 6
check "negative sighting written for 172.30.0.171" sh -c "docker exec wd-host tail -1 /var/lib/warden/sightings.jsonl | grep -q x_opencti_negative"
check "bouncer received the deletion of 172.30.0.171" sh -c "docker exec wd-bouncer cat /var/log/bouncer-decisions.log | grep -q 'del 172.30.0.171'"

say "7. SIEM export: OTLP and syslog (CEF)"
sleep 8
otel=$(docker logs wd-otel 2>&1)
check "collector received OCSF Detection Findings over OTLP" grep -q '"class_uid":2004' <<<"$otel"
check "collector received CEF over syslog" grep -q 'CEF:0|warden|warden' <<<"$otel"

say "8. stop the daemon: the enforcer expires the feed set on its own"
host pkill -f 'warden daemon' || true
start=$(date +%s)
until ! host nft list set inet warden feeds4 | grep -q '172.30.0.64'; do
	if [ $(($(date +%s) - start)) -gt 600 ]; then break; fi
	sleep 15
done
check "feed set gone without the daemon (after $(( $(date +%s) - start ))s)" sh -c "! docker exec wd-host nft list set inet warden feeds4 | grep -q 172.30.0.64"
check "172.30.0.70 connects again" test "$(client 172.30.0.70 /)" = 200

say "result"
printf '%s\n' "${results[@]}"
echo "failed: $fails"
host sh -c 'grep -c "\"level\":\"ERROR\"" /var/lib/warden/daemon.log || true' | sed 's/^/daemon errors: /'
exit $fails
