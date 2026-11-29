#!/bin/sh
# Install warden on Linux.
#
#   curl -fsSL https://github.com/pax-k/warden/releases/latest/download/install.sh | sudo sh
#
# Picks the .deb, the .rpm or the tarball for this machine, checks its SHA-256
# against the release's checksums.txt (and checks that file's signature when
# cosign is installed), and installs it. The package then writes a dry-run
# config with `warden init`, starts both services and runs `warden doctor`.
# Nothing is ever blocked until you switch the policy to enforce.
#
# Settings, all optional, as environment variables (sudo VAR=value sh):
#   WARDEN_VERSION         e.g. 0.3.0 (default: the latest release)
#   WARDEN_NEVER_TOUCH     comma-separated addresses/CIDRs never to ban
#                          (your SSH session and this host are added anyway)
#   WARDEN_WEBHOOK_URL     send alerts to Slack, Discord or any JSON webhook
#   WARDEN_WEBHOOK_FORMAT  slack | discord | json (default: from the URL)
#   WARDEN_WEB=1           enable the dashboard on 127.0.0.1:9478
#   WARDEN_ANTHROPIC_API_KEY  the LLM analyst's key, stored in
#                          /etc/warden/warden.env (mode 0600); without it the
#                          analyst is on but sends nothing
#   WARDEN_ANALYST=off     write the analyst off
#   WARDEN_NO_START=1      install without starting (images, snapshots)
#   WARDEN_FORMAT          deb | rpm | tar (default: detected)
#   WARDEN_BASE_URL        download from a mirror instead of GitHub
#   WARDEN_REPO            owner/name of the GitHub repository to install from
#                          (default: pax-k/warden). The signature must come
#                          from that repository's release workflow.
#
#   sh install.sh --uninstall    remove warden (keeps /etc/warden and /var/lib/warden)
set -eu

# Release facts, repeated from release-facts.env (TestReleaseFacts checks them).
DEFAULT_REPO=pax-k/warden
ARCHES="amd64 arm64"

# On a first boot, unattended-upgrades or a provisioning script often holds
# the package lock for minutes. apt waits up to LOCK_WAIT seconds for it;
# dnf 4 and yum wait on their own. Any failure is tried once more after
# RETRY_DELAY seconds (dnf 5 never waits, so only this helps there).
LOCK_WAIT=600
RETRY_DELAY=30

say() { printf 'warden-install: %s\n' "$*"; }
die() { printf 'warden-install: error: %s\n' "$*" >&2; exit 1; }

has() { command -v "$1" >/dev/null 2>&1; }

apt_get() { DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout="$LOCK_WAIT" "$@"; }
dnf_yum() { if has dnf; then dnf "$@"; else yum "$@"; fi; }

# retry CMD...: run a package manager command, and once more if it fails.
retry() {
  "$@" && return 0
  rc=$?
  say "the package manager failed (exit $rc); trying once more in ${RETRY_DELAY}s"
  sleep "$RETRY_DELAY"
  "$@"
}

# pkg deb|rpm install|remove PACKAGE: through the system's package manager.
pkg() {
  case "$1" in
    deb) retry apt_get "$2" -y "$3" ;;
    *) retry dnf_yum "$2" -y "$3" ;;
  esac && return 0
  case "$2" in install) result=installed ;; *) result=removed ;; esac
  die "the package manager failed twice, so warden was not $result. If another package manager held the lock (first-boot upgrades, a provisioning script), run this again when it is done."
}

fetch() { # url dest
  if has curl; then curl -fsSL --retry 3 -o "$2" "$1"
  elif has wget; then wget -q -O "$2" "$1"
  else die "needs curl or wget"; fi
}

latest_version() {
  url="https://github.com/${REPO}/releases/latest"
  if has curl; then
    loc=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$url")
  else
    loc=$(wget -S --spider --max-redirect=0 "$url" 2>&1 | sed -n 's/^ *Location: *//p' | tail -n 1)
  fi
  v=${loc##*/tag/v}
  [ -n "$v" ] && [ "$v" != "$loc" ] || die "could not find the latest release; set WARDEN_VERSION"
  printf '%s' "$v" | tr -d '\r'
}

sha256() {
  if has sha256sum; then sha256sum "$1" | cut -d' ' -f1
  elif has shasum; then shasum -a 256 "$1" | cut -d' ' -f1
  else die "needs sha256sum"; fi
}

installed_by() {
  if has dpkg-query && dpkg-query -W -f='${Status}' warden 2>/dev/null | grep -q 'install ok installed'; then echo deb
  elif has rpm && rpm -q warden >/dev/null 2>&1; then echo rpm
  elif [ -x /usr/local/bin/warden ]; then echo tar
  fi
}

uninstall() {
  by=$(installed_by)
  case "$by" in
    deb | rpm) pkg "$by" remove warden ;;
    tar)
      sh /usr/local/share/warden/pkg/preremove.sh remove || true
      rm -f /usr/local/bin/warden /etc/systemd/system/warden.service /etc/systemd/system/warden-enforcer.service \
        /etc/systemd/system/warden-geoip.service /etc/systemd/system/warden-geoip.timer \
        /etc/systemd/system/warden-intel.service /etc/systemd/system/warden-intel.timer \
        /etc/systemd/system/warden-firstboot.service /etc/systemd/system/warden-hub.service
      rm -rf /usr/local/share/warden /usr/local/share/doc/warden
      [ -d /run/systemd/system ] && systemctl daemon-reload || true
      ;;
    *) die "warden is not installed" ;;
  esac
  say "removed. Config and state are kept in /etc/warden and /var/lib/warden; bans already applied expire on their own."
}

[ "$(uname -s)" = Linux ] || die "warden runs on Linux only"
[ "$(id -u)" = 0 ] || die "run as root: curl -fsSL .../install.sh | sudo sh"
[ "${1:-}" = --uninstall ] && { uninstall; exit 0; }
[ $# -eq 0 ] || die "unknown argument: $1 (only --uninstall)"

REPO=${WARDEN_REPO:-$DEFAULT_REPO}
case "$REPO" in
  */*/* | /* | */ | *[!A-Za-z0-9._/-]*) die "WARDEN_REPO must be owner/name, got: $REPO" ;;
  */*) ;;
  *) die "WARDEN_REPO must be owner/name, got: $REPO" ;;
esac
# The cosign identity is the release workflow of that repository, at a tag.
# Dots are escaped because the identity is a regular expression.
SIGNER="^https://github\\.com/$(printf '%s' "$REPO" | sed 's/\./\\./g')/\\.github/workflows/release\\.yml@refs/tags/v"
ISSUER=https://token.actions.githubusercontent.com

case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) arch=$(uname -m) ;;
esac
case " $ARCHES " in
  *" $arch "*) ;;
  *) die "unsupported CPU $(uname -m): releases exist for $ARCHES" ;;
esac

format=${WARDEN_FORMAT:-}
if [ -z "$format" ]; then
  if has dpkg && has apt-get; then format=deb
  elif has rpm && { has dnf || has yum; }; then format=rpm
  else format=tar; fi
fi
case "$format" in deb) ext=deb ;; rpm) ext=rpm ;; tar) ext=tar.gz ;; *) die "WARDEN_FORMAT must be deb, rpm or tar" ;; esac

version=${WARDEN_VERSION:-}
version=${version#v}
if [ -z "$version" ]; then
  [ -z "${WARDEN_BASE_URL:-}" ] || die "WARDEN_BASE_URL needs WARDEN_VERSION"
  version=$(latest_version)
fi
base=${WARDEN_BASE_URL:-https://github.com/${REPO}/releases/download/v${version}}
file="warden_${version}_linux_${arch}.${ext}"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
say "downloading warden ${version} (${format}, ${arch})"
fetch "$base/$file" "$tmp/$file" || die "download failed: $base/$file"
fetch "$base/checksums.txt" "$tmp/checksums.txt" || die "download failed: $base/checksums.txt"

want=$(awk -v f="$file" '$2 == f || $2 == "*"f { print $1 }' "$tmp/checksums.txt")
[ -n "$want" ] || die "$file is not listed in checksums.txt"
[ "$(sha256 "$tmp/$file")" = "$want" ] || die "checksum mismatch for $file: the download is corrupt or was tampered with"
say "checksum OK"

if has cosign; then
  if fetch "$base/checksums.txt.sigstore.json" "$tmp/checksums.txt.sigstore.json" 2>/dev/null; then
    cosign verify-blob --bundle "$tmp/checksums.txt.sigstore.json" \
      --certificate-identity-regexp "$SIGNER" --certificate-oidc-issuer "$ISSUER" \
      "$tmp/checksums.txt" >/dev/null 2>&1 || die "signature check failed for checksums.txt"
    say "signature OK (signed by the ${REPO} release workflow)"
  elif [ -n "${WARDEN_BASE_URL:-}" ]; then
    say "no signature at the mirror; checked the checksum only"
  else
    die "the release has no signature (checksums.txt.sigstore.json)"
  fi
else
  say "signature not checked (install cosign to check it); checksum only"
fi

case "$format" in
  deb | rpm) pkg "$format" install "$tmp/$file" ;;
  tar)
    action=""
    [ -x /usr/local/bin/warden ] && action=1  # upgrade: restart instead of init
    tar -xzf "$tmp/$file" -C "$tmp"
    install -m 0755 "$tmp/warden" /usr/local/bin/warden
    install -d -m 0755 /usr/local/share/warden/rules /usr/local/share/warden/catalogue /usr/local/share/warden/catalogue/profiles /usr/local/share/warden/pkg /usr/local/share/doc/warden
    install -m 0644 "$tmp"/rules/*.yaml /usr/local/share/warden/rules/
    install -m 0644 "$tmp"/catalogue/*.yaml /usr/local/share/warden/catalogue/
    install -m 0644 "$tmp"/catalogue/profiles/*.yaml /usr/local/share/warden/catalogue/profiles/
    install -m 0644 "$tmp"/deploy/pkg/*.sh /usr/local/share/warden/pkg/
    install -m 0644 "$tmp/deploy/warden.example.yaml" /usr/local/share/doc/warden/
    for f in LICENSE NOTICE THIRD_PARTY_NOTICES; do  # older releases have no NOTICE files
      [ ! -f "$tmp/$f" ] || install -m 0644 "$tmp/$f" /usr/local/share/doc/warden/
    done
    install -m 0644 "$tmp"/deploy/systemd/* /etc/systemd/system/
    WARDEN_BIN=/usr/local/bin/warden sh /usr/local/share/warden/pkg/postinstall.sh configure "$action"
    ;;
esac
