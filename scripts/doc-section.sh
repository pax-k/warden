#!/usr/bin/env bash
# Print one section of a markdown file, so agents and people read the part
# they need instead of the whole file.
#
#   scripts/doc-section.sh FILE                 list headings with line numbers
#   scripts/doc-section.sh FILE HEADING [...]   print each matching section
#
# HEADING matches the start of a heading's text, case-insensitive, without the
# leading #s ("v0.6", "Gates", "Q3 policy"). A section runs until the next
# heading of the same or a higher level. Lines are prefixed with their number
# when -n is given first. Exits 1 if a heading matched nothing.
set -euo pipefail

num=0
if [[ "${1:-}" == "-n" ]]; then num=1; shift; fi
file="${1:?usage: doc-section.sh [-n] FILE [HEADING ...]}"
shift || true

if [[ $# -eq 0 ]]; then
  awk '/^```/{f=!f} !f && /^#{1,6} /{printf "%5d  %s\n", NR, $0}' "$file"
  exit 0
fi

rc=0
for want in "$@"; do
  out=$(awk -v want="$want" -v num="$num" '
    BEGIN { w = tolower(want) }
    /^```/ { fence = !fence }
    !fence && /^#{1,6} / {
      match($0, /^#+/); lvl = RLENGTH
      text = tolower(substr($0, lvl + 2))
      if (on && lvl <= onlvl) { on = 0 }
      if (!on && !done && index(text, w) == 1) { on = 1; onlvl = lvl; done = 1 }
    }
    on { if (num) printf "%5d\t%s\n", NR, $0; else print }
  ' "$file")
  if [[ -z "$out" ]]; then
    echo "doc-section: no heading starting with \"$want\" in $file" >&2
    rc=1
  else
    printf '%s\n' "$out"
  fi
done
exit $rc
