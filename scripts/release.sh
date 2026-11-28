#!/bin/sh
# Builds release archives for a tagged version into dist/:
#   warden_<version>_linux_<arch>.tar.gz (binary with the dashboard, docs,
#   deploy files, default rules, example packs) and checksums.txt.
#
#   sh scripts/release.sh 0.2.0
set -eu

version=${1:?usage: release.sh VERSION (e.g. 0.2.0)}
cd "$(dirname "$0")/.."
. ./release-facts.env
make web >/dev/null
make notices >/dev/null   # THIRD_PARTY_NOTICES from what this build links
rm -rf dist && mkdir -p dist
for arch in $WARDEN_ARCHES; do
	name="warden_${version}_linux_${arch}"
	dir="dist/$name"
	mkdir -p "$dir"
	GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath -tags ui \
		-ldflags "-s -w -X main.version=$version" -o "$dir/warden" ./cmd/warden
	cp LICENSE NOTICE THIRD_PARTY_NOTICES README.md CHANGELOG.md "$dir/"
	mkdir -p "$dir/packs"
	cp -R docs deploy rules catalogue "$dir/"
	cp -R packs/examples packs/*.yaml "$dir/packs/"
	COPYFILE_DISABLE=1 tar -C dist --no-xattrs -czf "dist/$name.tar.gz" "$name"
	rm -rf "$dir"
done
(cd dist && shasum -a 256 ./*.tar.gz | sed 's| \./| |' >checksums.txt)
ls -la dist
