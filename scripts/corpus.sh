#!/bin/sh
# Generates attack-traffic corpora for rule tests: Nuclei community templates
# (MIT) are run against a throwaway nginx, and its access log is kept with the
# client address rewritten to a documentation address (198.51.100.200), so
# rule tests see real scanner requests with stable keys.
#
#   make corpus                 # writes testdata/corpus/nuclei-nginx.log.gz
#   NUCLEI_TAGS=lfi,sqli make corpus
#
# Needs Docker and network access (images and templates are downloaded).
set -eu

out=${CORPUS_DIR:-testdata/corpus}
tags=${NUCLEI_TAGS:-exposure,config,lfi,sqli,xss,rce,traversal,wordpress,panel}
nuclei_image=${NUCLEI_IMAGE:-projectdiscovery/nuclei:v3.11.0}
nginx_image=${NGINX_IMAGE:-nginx:1.27-alpine}
templates=${NUCLEI_TEMPLATES:-v10.5.1} # projectdiscovery/nuclei-templates release (MIT)
id=warden-corpus-$$

work=$(mktemp -d)
cleanup() {
	docker rm -f "$id-nginx" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT INT TERM

mkdir -p "$out" "$work/logs"
echo "downloading nuclei-templates $templates" >&2
mkdir -p "$work/templates"
curl -fsSL "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/$templates.tar.gz" |
	tar -xz -C "$work/templates" --strip-components 1
chmod 777 "$work/logs"
# A volume over /var/log/nginx replaces the image's stdout symlinks with files.
docker run -d --name "$id-nginx" -v "$work/logs:/var/log/nginx" "$nginx_image" >/dev/null
sleep 1

echo "running nuclei ($tags) against nginx; this takes a few minutes" >&2
# Nuclei shares nginx's network namespace: no Docker network needed.
docker run --rm --network "container:$id-nginx" -v "$work/templates:/templates:ro" "$nuclei_image" \
	-t /templates -u "http://127.0.0.1" -tags "$tags" -rate-limit 300 -c 50 \
	-disable-update-check -no-interactsh -silent >/dev/null || echo "nuclei exited with an error" >&2
docker exec "$id-nginx" nginx -s reopen >/dev/null 2>&1 || true

# Every request came from the nuclei container: give it a stable address.
sed -E 's/^[0-9a-f.:]+ /198.51.100.200 /' "$work/logs/access.log" | gzip -9n >"$out/nuclei-nginx.log.gz"
n=$(gzip -dc "$out/nuclei-nginx.log.gz" | wc -l | tr -d ' ')
echo "wrote $out/nuclei-nginx.log.gz ($n requests)" >&2
