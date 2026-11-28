#!/bin/sh
# warden first-boot bootstrap: installs warden in dry-run on a fresh server.
#
# Works unchanged as:
#   - a Virtualizor recipe (RareCloud VPS): Recipes > Add Recipe, shell "sh",
#     paste this file; it runs as root inside the VPS after it boots;
#   - cloud-init user-data (RareCloud Cloud VM `userData`, or any cloud):
#     user-data may start with "#!" and runs once at first boot.
#
# Edit the settings below, nothing else. It never enables enforcement.
# Safe to run again: it exits if warden is already installed.
# Log: /var/log/warden-install.log

# --- settings ---------------------------------------------------------------
WARDEN_VERSION=""           # e.g. 0.3.0; empty = latest release
WARDEN_INSTALLER_SHA256=""  # sha256 of that version's install.sh (pin both for fleets)
WARDEN_NEVER_TOUCH=""       # your management/monitoring/bastion ranges, comma-separated
WARDEN_WEBHOOK_URL=""       # optional: Slack, Discord or JSON webhook for alerts
WARDEN_WEB=""               # 1 = dashboard on 127.0.0.1:9478 (token in /etc/warden/warden.env)
WARDEN_REPO="pax-k/warden"  # GitHub owner/name to install from (a fork, or your own builds)
WARDEN_ANTHROPIC_API_KEY="" # optional: the LLM analyst's key, written to /etc/warden/warden.env (0600).
                            # Any process on the server can read user-data from the metadata
                            # service, and Terraform keeps it in its state: prefer copying the key
                            # in later (see docs/rarecloud-pilot.md).
WARDEN_ANALYST=""           # off = no LLM analyst; empty = on, idle until a key is set
WARDEN_BASE_URL=""          # optional mirror holding install.sh and the release files (needs WARDEN_VERSION)
# ---------------------------------------------------------------------------

export WARDEN_VERSION WARDEN_NEVER_TOUCH WARDEN_WEBHOOK_URL WARDEN_WEB WARDEN_REPO
export WARDEN_ANTHROPIC_API_KEY WARDEN_ANALYST WARDEN_BASE_URL
LOG=/var/log/warden-install.log
exec >>"$LOG" 2>&1
echo "=== warden bootstrap $(date -u +%Y-%m-%dT%H:%M:%SZ)"

# not_installed WHY: say why here and in the journal (journalctl -t
# warden-bootstrap), so a failed first boot is not only in this log.
not_installed() {
  msg="warden was NOT installed: $1; see $LOG"
  echo "=== $msg"
  command -v logger >/dev/null 2>&1 && logger -t warden-bootstrap -p user.err "$msg"
}

if command -v warden >/dev/null 2>&1; then
  echo "warden is already installed: $(warden --version)"
  exit 0
fi

# Clones of an image made with "warden reset --for-image" run init again on
# their first boot (warden-firstboot.service) with these settings. No
# secrets here: the key and the webhook URL go to warden.env.
mkdir -p /etc/warden
{
  echo "# written by warden-bootstrap.sh; read by warden-firstboot.service"
  [ -n "$WARDEN_NEVER_TOUCH" ] && echo "WARDEN_NEVER_TOUCH=$WARDEN_NEVER_TOUCH"
  [ -n "$WARDEN_WEB" ] && echo "WARDEN_WEB=$WARDEN_WEB"
  [ -n "$WARDEN_ANALYST" ] && echo "WARDEN_ANALYST=$WARDEN_ANALYST"
} > /etc/warden/init.env
chmod 0644 /etc/warden/init.env

host=github.com
[ -n "$WARDEN_BASE_URL" ] && host=$(echo "$WARDEN_BASE_URL" | sed -e 's#^[a-z]*://##' -e 's#[/:].*##')

# Recipes can start before DNS works: wait up to 5 minutes for the network.
i=0
until getent hosts "$host" >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -gt 60 ] && { not_installed "no network after 5 minutes"; exit 1; }
  sleep 5
done

if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y -q curl
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q curl
  elif command -v yum >/dev/null 2>&1; then yum install -y -q curl
  fi
fi

if [ -n "$WARDEN_BASE_URL" ]; then
  url="${WARDEN_BASE_URL%/}/install.sh"
elif [ -n "$WARDEN_VERSION" ]; then
  url="https://github.com/${WARDEN_REPO}/releases/download/v${WARDEN_VERSION#v}/install.sh"
else
  url="https://github.com/${WARDEN_REPO}/releases/latest/download/install.sh"
fi
installer=$(mktemp)
trap 'rm -f "$installer"' EXIT
n=0
until { command -v curl >/dev/null 2>&1 && curl -fsSL -o "$installer" "$url"; } ||
      { command -v wget >/dev/null 2>&1 && wget -q -O "$installer" "$url"; }; do
  n=$((n + 1))
  [ "$n" -ge 5 ] && { not_installed "could not download $url"; exit 1; }
  sleep 10
done

if [ -n "$WARDEN_INSTALLER_SHA256" ]; then
  got=$(sha256sum "$installer" | cut -d' ' -f1)
  [ "$got" = "$WARDEN_INSTALLER_SHA256" ] || { not_installed "install.sh checksum mismatch: got $got"; exit 1; }
fi

sh "$installer"
status=$?
echo "=== install.sh exited $status"
[ "$status" -eq 0 ] || not_installed "install.sh exited $status"
exit "$status"
