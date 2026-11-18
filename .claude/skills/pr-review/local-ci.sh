#!/usr/bin/env bash
# Local stand-in for .github/workflows/ci.yml while GitHub Actions is off.
# Run from the root of the checkout under test (the PR worktree).
#
#   local-ci.sh <base-ref> <log-dir> [--full]
#
# Picks checks from the files changed since <base-ref>, runs each one, writes
# one log per check to <log-dir>, prints a markdown table, and exits 1 if any
# check failed. --full adds the slow checks (Playwright e2e, itest/smoke even
# without enforcer changes). Skipped checks are listed with the reason.
set -uo pipefail

base=${1:?usage: local-ci.sh <base-ref> <log-dir> [--full]}
logs=${2:?usage: local-ci.sh <base-ref> <log-dir> [--full]}
full=${3:-}
mkdir -p "$logs"

changed=$(git diff --name-only "$base"...HEAD)
has() { grep -qE "$1" <<<"$changed"; }

rows=()
failed=0
run() { # name, command...
  local name=$1; shift
  local log="$logs/${name//[^a-zA-Z0-9]/_}.log"
  local start=$SECONDS
  if "$@" >|"$log" 2>&1; then
    rows+=("| \`$name\` | ✅ pass | $((SECONDS - start))s |")
  else
    rows+=("| \`$name\` | ❌ fail | $((SECONDS - start))s, log \`$log\` |")
    failed=1
  fi
}
skip() { rows+=("| \`$1\` | ⏭ skipped | $2 |"); }

docker_up() { docker info >/dev/null 2>&1; }

# Always: the ci.yml `test` job.
run "make vet" make vet
run "make test" make test
run "make cross" make cross
if command -v golangci-lint >/dev/null; then run "make lint" make lint; else skip "make lint" "golangci-lint not installed"; fi

# Dashboard types follow Go structs, so any Go change can stale them.
if has '\.go$|^web/|^tygo\.yaml$'; then run "make check-types" make check-types; fi

if has '^web/'; then
  run "make web-check" make web-check
  run "make build-ui" make build-ui
  run "go vet -tags ui" go vet -tags ui ./internal/web/
  if [[ $full == --full ]]; then
    run "pnpm e2e" bash -c 'cd web && pnpm exec playwright install chromium && pnpm e2e'
  else
    skip "pnpm e2e" "web changed; rerun with --full when a flow changed"
  fi
fi

if has '^internal/enforcer/|^modules/actuator/nftables/|^deploy/docker/|^cmd/warden/.*(enforc|daemon)' || [[ $full == --full ]]; then
  if docker_up; then
    run "make itest" make itest
    run "make smoke" make smoke
  else
    skip "make itest + smoke" "Docker/OrbStack not running"
  fi
fi

if has '^rules/|^packs/'; then
  run "make build" make build
  while read -r f; do
    [[ -f $f && $f == *.yaml ]] || continue
    run "rules test $f" ./bin/warden rules test --pack "$f" --fixtures
  done < <(grep -E '^(rules|packs)/.*\.yaml$' <<<"$changed")
  run "rules coverage" ./bin/warden rules coverage
fi

if has '^internal/intel/|^modules/enricher/|^scripts/check-sources\.sh$'; then
  run "check-sources" scripts/check-sources.sh
fi

echo "| Check | Result | Notes |"
echo "|---|---|---|"
printf '%s\n' "${rows[@]}"
exit $failed
