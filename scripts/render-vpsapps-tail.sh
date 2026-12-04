#!/bin/sh
# Render the vps-apps recipe tail from deploy/rarecloud/warden-bootstrap.sh,
# to stdout.
#
#   scripts/render-vpsapps-tail.sh [KEY=VALUE ...]
#
# With no arguments it prints deploy/rarecloud/warden-vpsapps-tail.sh, which
# is committed (make vpsapps-tail regenerates it). With settings, any key in
# the bootstrap's settings block (WARDEN_WEBHOOK_URL=..., WARDEN_VERSION=...),
# it fills them in. RareCloud's release endpoint appends the result after the
# last line of the vps-apps recipe it renders.
#
# The quoting rule, for this script and for an endpoint that fills the
# settings in the committed tail itself:
#   - each value is single-quoted, NAME='value', replacing the "" (or the
#     default) after NAME= on its settings line;
#   - a value holding ' or a newline is refused: the tail's quoted heredoc
#     keeps the recipe's shell from expanding anything, but the bootstrap's
#     own sh reads the assignment, and only ' or a newline can end it;
#   - a value holding {{ or }} is refused too: Virtualizor fills {{...}}
#     anywhere in a recipe.
# Refused values and unknown keys exit 2.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
src=$here/deploy/rarecloud/warden-bootstrap.sh
end=WARDEN_KIT_BOOTSTRAP_END
nl='
'

if grep -q "$end" "$src"; then
  echo "render-vpsapps-tail: $src holds the heredoc end marker $end" >&2
  exit 1
fi
if grep -q -e '{{' -e '}}' "$src"; then
  echo "render-vpsapps-tail: $src holds {{ or }}, which Virtualizor would fill" >&2
  exit 1
fi

keys=""
for a in "$@"; do
  case $a in
    *=*) ;;
    *) echo "render-vpsapps-tail: not KEY=VALUE: $a" >&2; exit 2 ;;
  esac
  k=${a%%=*}
  v=${a#*=}
  case $k in
    WARDEN_*) ;;
    *) echo "render-vpsapps-tail: $k is not a setting" >&2; exit 2 ;;
  esac
  case $k in
    *[!A-Z0-9_]*) echo "render-vpsapps-tail: $k is not a setting" >&2; exit 2 ;;
  esac
  case $v in
    *"'"* | *"$nl"* | *'{{'* | *'}}'*)
      echo "render-vpsapps-tail: $k: a value can't hold ', a newline, {{ or }}" >&2
      exit 2 ;;
  esac
  export "RENDER_$k=$v"
  keys="$keys $k"
done

# Fill the settings with index and substr, not sed or awk -v, so no
# character in a value means anything; awk reads values from ENVIRON.
body=$(awk -v keys="$keys" '
BEGIN { n = split(keys, k, " "); for (i = 1; i <= n; i++) want[k[i]] = 1 }
/^# --- settings/ { settings = 1; print; next }
settings && /^# -----/ { settings = 0 }
settings {
  for (key in want) {
    p = key "=\""
    if (index($0, p) != 1) continue
    rest = substr($0, length(p) + 1)
    j = index(rest, "\"")
    $0 = key "=\047" ENVIRON["RENDER_" key] "\047" substr(rest, j + 1)
    found[key] = 1
  }
}
{ print }
END {
  for (key in want) if (!(key in found)) { print "render-vpsapps-tail: " key " is not a setting" > "/dev/stderr"; bad = 2 }
  exit bad
}' "$src") || exit 2

kit='"${WARDEN_KIT_ROOT:-}/usr/local/lib/warden-kit"'
boot='"${WARDEN_KIT_ROOT:-}/usr/local/lib/warden-kit/bootstrap.sh"'
printf '%s\n' \
  '' \
  '# --- warden ------------------------------------------------------------------' \
  '# Appended to the vps-apps recipe by RareCloud. Generated from' \
  "# deploy/rarecloud/warden-bootstrap.sh by scripts/render-vpsapps-tail.sh;" \
  "# don't edit. It writes the warden bootstrap to /usr/local/lib/warden-kit" \
  '# (0700) and runs it. The bootstrap waits until vps-apps is done, then' \
  '# installs warden in dry-run. Fill the settings as that script says.' \
  '# Nothing here can fail the recipe.' \
  "{ umask 077 && mkdir -p $kit && chmod 0700 $kit &&" \
  "  cat > $boot <<'$end' &&"
printf '%s\n' "$body"
printf '%s\n' \
  "$end" \
  "  chmod 0700 $boot &&" \
  "  sh $boot" \
  '} || true'
