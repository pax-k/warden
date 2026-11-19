#!/usr/bin/env bash
# The hub the fleet e2e test runs against (web/e2e/fleet.spec.ts): warden hub
# serve on a temp data dir, with the batches exporter.http made from two
# replayed hosts (testdata/hub, `go test ./internal/hub -run TestFleetFixture
# -update`). Serves at the fixtures' time, so their bans are still in force.
set -euo pipefail
cd "$(dirname "$0")/.."
PORT=${HUB_PORT:-9481}
: "${WARDEN_HUB_TOKEN:?set WARDEN_HUB_TOKEN}"
dir=$(mktemp -d)
trap 'kill "${pid:-0}" 2>/dev/null; rm -rf "$dir"' EXIT
conf() {
  cat >"$dir/hub.yaml" <<YAML
listen: 127.0.0.1:$1
data_dir: $dir/data
customer: acme
dashboards:
  host-1: http://127.0.0.1:9479
YAML
}
hub() { ./bin/warden hub --hub-config "$dir/hub.yaml" "$@"; }
# Ingest on a scratch port first, so the real port only answers once the
# data is in (Playwright starts when it does).
conf $((PORT + 1000))
for h in host-1 host-2; do
  hub key add "$h" 2>/dev/null | head -1 >"$dir/$h.key"
done
hub serve --now 2026-11-18T10:30:00Z &
pid=$!
for _ in $(seq 1 50); do curl -fs "http://127.0.0.1:$((PORT + 1000))/api/session" >/dev/null && break; sleep 0.2; done
for h in host-1 host-2; do
  curl -fsS -X POST -H "Authorization: Bearer $(cat "$dir/$h.key")" -H "Content-Type: application/x-ndjson" \
    --data-binary "@testdata/hub/$h.body" "http://127.0.0.1:$((PORT + 1000))/hub/v1/ingest" >/dev/null
done
kill "$pid"
wait "$pid" 2>/dev/null || true
conf "$PORT"
hub serve --now 2026-11-18T10:30:00Z &
pid=$!
wait "$pid"
