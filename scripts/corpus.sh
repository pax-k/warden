#!/bin/sh
# Generates traffic corpora for rule tests: real requests against throwaway
# servers, kept as access logs with the client address rewritten to a fixed
# documentation address, so rule tests see real requests with stable keys.
# Attack and benign traffic are kept apart, so tests measure false positives
# as well as detections.
#
#   nuclei     Nuclei community templates (MIT) against a stock nginx
#              -> nuclei-nginx.log.gz          (attack, 198.51.100.200)
#   crs        OWASP CRS regression tests (Apache-2.0) against a stock nginx
#              -> crs-attack.log.gz            (stages expecting a CRS rule, 198.51.100.210)
#              -> crs-nearmiss.log.gz          (stages a WAF must let through, 198.51.100.211)
#   wordpress  a crawl of a fresh WordPress (pages, assets, feeds, login form)
#              -> benign-wordpress.log.gz      (benign, 198.51.100.220)
#
#   make corpus                          # all sets, into testdata/corpus
#   CORPUS_SETS="crs wordpress" make corpus
#   NUCLEI_TAGS=lfi,sqli CORPUS_SETS=nuclei make corpus
#
# Needs Docker, Go and network access (images, templates and tests are
# downloaded). Every version below is pinned; change one and regenerate.
set -eu

out=${CORPUS_DIR:-testdata/corpus}
sets=${CORPUS_SETS:-nuclei crs wordpress}
tags=${NUCLEI_TAGS:-exposure,config,lfi,sqli,xss,rce,traversal,wordpress,panel}
nuclei_image=${NUCLEI_IMAGE:-projectdiscovery/nuclei:v3.11.0}
nginx_image=${NGINX_IMAGE:-nginx:1.27-alpine}
templates=${NUCLEI_TEMPLATES:-v10.5.1} # projectdiscovery/nuclei-templates release (MIT)
crs=${CRS_VERSION:-v4.30.0}            # coreruleset/coreruleset release (Apache-2.0)
wp_image=${WORDPRESS_IMAGE:-wordpress:6.9.1-php8.4-apache}
wpcli_image=${WPCLI_IMAGE:-wordpress:cli-2.12.0-php8.4}
db_image=${MARIADB_IMAGE:-mariadb:11.8}
id=warden-corpus-$$

work=$(mktemp -d)
cleanup() {
	docker rm -f "$id-nginx" "$id-crs-attack" "$id-crs-nearmiss" "$id-wp" "$id-db" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT INT TERM
mkdir -p "$out"

# keep LOG ADDR NAME: rewrite every client address in an access log to ADDR
# and write it, compressed, to $out/NAME.
keep() {
	grep -E '^[0-9a-f.:]+ ' "$1" | sed -E "s/^[0-9a-f.:]+ /$2 /" | gzip -9n >"$out/$3"
	echo "wrote $out/$3 ($(gzip -dc "$out/$3" | wc -l | tr -d ' ') requests)" >&2
}

# nginx_up NAME: a stock nginx logging to $work/NAME/access.log, published on
# a loopback port; prints the port.
nginx_up() {
	mkdir -p "$work/$1"
	chmod 777 "$work/$1"
	# A volume over /var/log/nginx replaces the image's stdout symlinks with files.
	docker run -d --name "$id-$1" -p 127.0.0.1::80 -v "$work/$1:/var/log/nginx" "$nginx_image" >/dev/null
	sleep 1
	docker port "$id-$1" 80/tcp | head -1 | sed 's/.*://'
}

nginx_flush() { docker exec "$id-$1" nginx -s reopen >/dev/null 2>&1 || true; sleep 1; }

for set in $sets; do
	case $set in
	nuclei)
		echo "downloading nuclei-templates $templates" >&2
		mkdir -p "$work/templates"
		curl -fsSL "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/$templates.tar.gz" |
			tar -xz -C "$work/templates" --strip-components 1
		nginx_up nginx >/dev/null
		echo "running nuclei ($tags) against nginx; this takes a few minutes" >&2
		# Nuclei shares nginx's network namespace: no Docker network needed.
		docker run --rm --network "container:$id-nginx" -v "$work/templates:/templates:ro" "$nuclei_image" \
			-t /templates -u "http://127.0.0.1" -tags "$tags" -rate-limit 300 -c 50 \
			-disable-update-check -no-interactsh -silent >/dev/null || echo "nuclei exited with an error" >&2
		nginx_flush nginx
		keep "$work/nginx/access.log" 198.51.100.200 nuclei-nginx.log.gz
		;;
	crs)
		echo "downloading OWASP CRS $crs regression tests" >&2
		mkdir -p "$work/crs"
		curl -fsSL "https://github.com/coreruleset/coreruleset/archive/refs/tags/$crs.tar.gz" |
			tar -xz -C "$work/crs" --strip-components 1
		for kind in attack nearmiss; do
			port=$(nginx_up "crs-$kind")
			k=$kind
			[ "$kind" = nearmiss ] && k=benign
			go run scripts/corpustool.go crs -tests "$work/crs/tests/regression/tests" -kind "$k" -target "127.0.0.1:$port"
			nginx_flush "crs-$kind"
		done
		keep "$work/crs-attack/access.log" 198.51.100.210 crs-attack.log.gz
		keep "$work/crs-nearmiss/access.log" 198.51.100.211 crs-nearmiss.log.gz
		;;
	wordpress)
		# WordPress, its database and wp-cli share one network namespace (the
		# database container's, which publishes the web port): no Docker network.
		docker run -d --name "$id-db" -p 127.0.0.1::80 -e MARIADB_RANDOM_ROOT_PASSWORD=1 \
			-e MARIADB_DATABASE=wp -e MARIADB_USER=wp -e MARIADB_PASSWORD=corpus "$db_image" >/dev/null
		docker run -d --name "$id-wp" --network "container:$id-db" \
			-e WORDPRESS_DB_HOST=127.0.0.1 -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD=corpus \
			-e WORDPRESS_DB_NAME=wp "$wp_image" >/dev/null
		port=$(docker port "$id-db" 80/tcp | head -1 | sed 's/.*://')
		wp() {
			docker run --rm --network "container:$id-db" --volumes-from "$id-wp" --user 33:33 \
				-e WORDPRESS_DB_HOST=127.0.0.1 -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD=corpus \
				-e WORDPRESS_DB_NAME=wp "$wpcli_image" wp "$@"
		}
		echo "installing WordPress" >&2
		i=0
		until wp core install --url="http://127.0.0.1:$port" --title="Corpus" --admin_user=corpus \
			--admin_password="corpus-$$" --admin_email=admin@example.com --skip-email >/dev/null 2>&1; do
			i=$((i + 1))
			[ $i -lt 60 ] || { echo "WordPress did not come up" >&2; exit 1; }
			sleep 2
		done
		wp rewrite structure '/%year%/%monthnum%/%postname%/' >/dev/null
		wp term create category News >/dev/null
		wp term create category Guides >/dev/null
		wp post generate --count=25 --post_type=post >/dev/null
		wp post generate --count=8 --post_type=page >/dev/null
		wp comment generate --count=30 >/dev/null
		# Only the crawl below belongs in the corpus.
		docker logs "$id-wp" >"$work/wp-setup.log" 2>&1
		skip=$(wc -l <"$work/wp-setup.log")
		go run scripts/corpustool.go crawl -start "http://127.0.0.1:$port/" -max 600 \
			-seeds "wp-sitemap.xml,feed/,comments/feed/,wp-login.php,wp-admin/,wp-json/,robots.txt,favicon.ico,?s=hello"
		docker logs "$id-wp" 2>/dev/null | tail -n +"$((skip + 1))" >"$work/wp.log"
		keep "$work/wp.log" 198.51.100.220 benign-wordpress.log.gz
		;;
	*)
		echo "unknown corpus set $set (nuclei, crs, wordpress)" >&2
		exit 2
		;;
	esac
done
