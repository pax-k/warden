#!/usr/bin/env bash
# Checks that every built-in data source that needs no key still downloads,
# parses and has a plausible size. Run weekly by .github/workflows/sources.yml
# so a source that dies or changes format upstream is noticed by us, not by
# operators whose lists quietly expire.
#
#   scripts/check-sources.sh            # builds warden, checks every source
#   WARDEN=./warden scripts/check-sources.sh
#
# Exits non-zero and prints one line per problem. Keyed sources (threatfox,
# abuseipdb) are not checked: CI has no keys.
set -euo pipefail

# name minimum-count. A minimum is about a fifth of what the source had when
# it was added, low enough for normal churn and high enough to catch an
# error page parsed as one or two entries. internal/intel's TestCatalogue
# checks that every built-in list without a key is in this table.
# Counts on 2026-11-18 in the comments.
FLOORS="
spamhaus-drop     300     # 1612
spamhaus-drop-v6  15      # 84
feodo             1       # 5: small by nature; only checks it parses
blocklist-de      3000    # 16943
cins-army         2500    # 13467
et-compromised    100     # 575
greensnow         300     # 1706
tor-exits         150     # 704
cdncheck          25000   # 124894
cisa-kev          1000    # 1782; the catalogue only grows
first-epss        100000  # 408395
ubuntu-security   700     # 3478 CVEs for noble on 2026-11-19
"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
warden=${WARDEN:-}
if [[ -z $warden ]]; then
	warden=$work/warden
	go build -o "$warden" ./cmd/warden
fi

lists=$(echo "$FLOORS" | awk 'NF && $1 !~ /^(cdncheck|cisa-kev|first-epss|ubuntu-security)$/ {printf "%s%s", sep, $1; sep=", "}')
cat >"$work/warden.yaml" <<YAML
data_dir: $work
enrichers:
  - module: enricher.iplist
    config: { dir: $work/intel, lists: [$lists] }
  - module: enricher.cdncheck
    config: { dir: $work/intel }
  - module: enricher.cve
    config: { dir: $work/intel, ubuntu_release: noble, debian_release: none }
enforcer:
  actuators:
    - module: actuator.dryrun
YAML

out=$("$warden" intel update --force --config "$work/warden.yaml" 2>&1) && status=0 || status=$?
echo "$out"
problems=()
[[ $status -eq 0 ]] || problems+=("warden intel update exited $status")
while read -r name floor _; do
	[[ -n $name ]] || continue
	line=$(grep -E "^$name +" <<<"$out" || true)
	if [[ -z $line ]]; then
		problems+=("$name: not in the output (renamed or no longer configured?)")
		continue
	fi
	if [[ $line != *"updated:"* ]]; then
		problems+=("$name: ${line#"$name"}")
		continue
	fi
	n=$(sed -E 's/.*updated: ([0-9]+).*/\1/' <<<"$line")
	if ((n < floor)); then
		problems+=("$name: $n entries, below the floor of $floor (error page or format change upstream?)")
	fi
done <<<"$FLOORS"

if ((${#problems[@]})); then
	echo
	echo "Source problems:"
	printf -- '- %s\n' "${problems[@]}"
	exit 1
fi
echo
echo "all sources ok"
