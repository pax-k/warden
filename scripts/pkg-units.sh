#!/bin/sh
# Writes the systemd units for .deb/.rpm packages to build/pkg/systemd/:
# packages install the binary to /usr/bin, manual installs to /usr/local/bin.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build/pkg/systemd
for f in deploy/systemd/*; do
  sed 's#/usr/local/bin/warden#/usr/bin/warden#g' "$f" > "build/pkg/systemd/$(basename "$f")"
done
