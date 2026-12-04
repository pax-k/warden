
# --- warden ------------------------------------------------------------------
# Appended to the vps-apps recipe by RareCloud. Generated from
# deploy/rarecloud/warden-bootstrap.sh by scripts/render-vpsapps-tail.sh;
# don't edit. It writes the warden bootstrap to /usr/local/lib/warden-kit
# (0700) and runs it. The bootstrap waits until vps-apps is done, then
# installs warden in dry-run. Fill the settings as that script says.
# Nothing here can fail the recipe.
{ umask 077 && mkdir -p "${WARDEN_KIT_ROOT:-}/usr/local/lib/warden-kit" && chmod 0700 "${WARDEN_KIT_ROOT:-}/usr/local/lib/warden-kit" &&
  cat > "${WARDEN_KIT_ROOT:-}/usr/local/lib/warden-kit/bootstrap.sh" <<'WARDEN_KIT_BOOTSTRAP_END' &&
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
#
# On a RareCloud vps-apps server, warden-vpsapps-tail.sh (rendered from this
# file) writes it to /usr/local/lib/warden-kit/bootstrap.sh and runs it from
# there. Run as that file on a host with /etc/vps-apps/env, it waits for
# the app install to finish: warden-kit.timer and warden-kit.path run it
# again until vps-apps reports ready or a final failure, then it installs
# warden and removes the kit.

umask 022
R="${WARDEN_KIT_ROOT:-}"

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
LOG=$R/var/log/warden-install.log
exec >>"$LOG" 2>&1

# The vps-apps kit. Unit files name the real paths; files are read and
# written under $R.
KIT=/usr/local/lib/warden-kit
KIT_STATE=$R/var/lib/warden-kit
VPSAPPS_STATUS=/var/lib/vps-apps/public/.well-known/rarecloud-app-status
UNITS=$R/etc/systemd/system
NEEDRESTART=$R/etc/needrestart/conf.d/warden-kit.conf
# Kit mode: this file is the kit's bootstrap.sh, however $0 spells it
# (relative, ./, a linked directory). -ef compares device and inode.
atkit=""
[ "$0" -ef "$R$KIT/bootstrap.sh" ] && atkit=1
kit=""
[ -n "$atkit" ] && [ -f "$R/etc/vps-apps/env" ] && kit=1

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

[ -z "$kit" ] && echo "=== warden bootstrap $(now)"

# kit_note STATE MSG: log MSG under a header, only when the kit's state
# changes, so a timer run every minute adds nothing while nothing changes.
kit_note() {
  [ "$(cat "$KIT_STATE/state" 2>/dev/null)" = "$1" ] && return 0
  echo "=== warden bootstrap $(now)"
  echo "$2"
  echo "$1" > "$KIT_STATE/state"
}

# kit_cleanup: stop and remove the kit once warden is installed. It holds
# the settings, secrets included.
kit_cleanup() {
  systemctl disable --now warden-kit.timer warden-kit.path >/dev/null 2>&1
  rm -f "$UNITS/warden-kit.service" "$UNITS/warden-kit.timer" "$UNITS/warden-kit.path" "$NEEDRESTART"
  rm -rf "$R$KIT" "$KIT_STATE"
  systemctl daemon-reload >/dev/null 2>&1
  echo "=== removed the warden kit ($KIT, warden-kit.timer, warden-kit.path)"
}

# kit_failed: count a failed run once vps-apps is done; give up after 30.
kit_failed() {
  n=$(cat "$KIT_STATE/failures" 2>/dev/null)
  case $n in ''|*[!0-9]*) n=0 ;; esac
  n=$((n + 1))
  echo "$n" > "$KIT_STATE/failures"
  echo "=== failed run $n of 30"
  if [ "$n" -ge 30 ]; then
    systemctl disable --now warden-kit.timer warden-kit.path >/dev/null 2>&1
    echo gave-up > "$KIT_STATE/state"
    msg="giving up after $n failed runs: warden-kit.timer and warden-kit.path are disabled. $KIT (root, 0700) still holds the settings: fix the cause and run sh $KIT/bootstrap.sh; it counts failures from 0 again"
    echo "=== $msg"
    command -v logger >/dev/null 2>&1 && logger -t warden-bootstrap -p user.err "$msg"
  else
    # The first run may find vps-apps done and fail before any wait wrote
    # the units: set them up here so the next run comes.
    kit_units
  fi
}

# not_installed WHY: say why here and in the journal (journalctl -t
# warden-bootstrap), so a failed first boot is not only in this log.
not_installed() {
  msg="warden was NOT installed: $1; see $LOG"
  echo "=== $msg"
  command -v logger >/dev/null 2>&1 && logger -t warden-bootstrap -p user.err "$msg"
  if [ -n "$kit" ]; then
    kit_failed
  elif [ -n "$atkit" ]; then
    # Nothing runs the kit again without vps-apps: say where the settings are.
    msg="$KIT/bootstrap.sh (root, 0700) holds the settings, secrets included: run sh $KIT/bootstrap.sh again or remove $KIT"
    echo "=== $msg"
    command -v logger >/dev/null 2>&1 && logger -t warden-bootstrap -p user.err "$msg"
  fi
}

# put_file PATH: write stdin to PATH through a temp file, so a reader never
# sees half a file.
put_file() {
  cat > "$1.tmp.$$" && mv -f "$1.tmp.$$" "$1"
}

# kit_units: write the kit's units and the needrestart file, and enable
# warden-kit.timer and warden-kit.path, so a later run comes. Files are
# written only if missing, so an operator's edit survives.
kit_units() {
  mkdir -p "$UNITS"
  wrote=""
  if [ ! -f "$UNITS/warden-kit.service" ]; then
    wrote=1
    put_file "$UNITS/warden-kit.service" <<EOF
[Unit]
Description=warden kit: install warden once vps-apps is done
After=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/sh $KIT/bootstrap.sh
EOF
  fi
  if [ ! -f "$UNITS/warden-kit.timer" ]; then
    wrote=1
    put_file "$UNITS/warden-kit.timer" <<EOF
[Unit]
Description=warden kit: check vps-apps every minute

[Timer]
OnBootSec=1min
OnUnitInactiveSec=1min
AccuracySec=1s

[Install]
WantedBy=timers.target
EOF
  fi
  if [ ! -f "$UNITS/warden-kit.path" ]; then
    wrote=1
    put_file "$UNITS/warden-kit.path" <<EOF
[Unit]
Description=warden kit: check vps-apps when its status changes

[Path]
PathChanged=$VPSAPPS_STATUS
Unit=warden-kit.service

[Install]
WantedBy=paths.target
EOF
  fi
  # The install runs apt inside warden-kit.service: needrestart must not
  # restart it and wait on the dpkg lock its own apt run holds.
  if [ ! -f "$NEEDRESTART" ]; then
    mkdir -p "${NEEDRESTART%/*}"
    put_file "$NEEDRESTART" <<'EOF'
# written by the warden kit; removed once warden is installed
$nrconf{override_rc}{qr(^warden-kit\.service$)} = 0;
EOF
  fi
  # Reload and enable only when something changed: the timer runs this
  # every minute while vps-apps installs packages that reload systemd too.
  [ -n "$wrote" ] && systemctl daemon-reload
  [ "$(systemctl is-enabled warden-kit.timer warden-kit.path 2>/dev/null | tr '\n' ' ')" = "enabled enabled " ] ||
    systemctl enable --now warden-kit.timer warden-kit.path
}

if command -v warden >/dev/null 2>&1; then
  if [ -z "$kit" ]; then
    echo "warden is already installed: $(warden --version)"
    [ -n "$atkit" ] && kit_cleanup
    exit 0
  fi
  # A run that stopped halfway: clean up. Without a config, install.sh
  # failed after the package went in, so install again. With one, warden is
  # configured and installing again would change nothing; if the kit's own
  # install.sh did not finish, say what to check.
  if [ -f "$R/etc/warden/warden.yaml" ]; then
    mkdir -p "$KIT_STATE"
    kit_note installed "warden is already installed: $(warden --version)"
    if [ -f "$KIT_STATE/installing" ]; then
      msg="an earlier install.sh run did not finish; warden and its config are in place, so the kit stops here. Check: warden doctor; systemctl status warden-enforcer warden; on deb, dpkg --audit (then dpkg --configure -a)"
      echo "=== $msg"
      command -v logger >/dev/null 2>&1 && logger -t warden-bootstrap -p user.warning "$msg"
    fi
    kit_cleanup
    exit 0
  fi
fi

if [ -n "$kit" ]; then
  mkdir -p "$KIT_STATE"
  # Nothing runs the kit after it gave up, so this run was started by hand
  # (sh, systemctl start, or a timer enabled again): count failures from 0,
  # so a new failure sets up the retry again.
  [ "$(cat "$KIT_STATE/state" 2>/dev/null)" = gave-up ] && rm -f "$KIT_STATE/failures"
  [ -f "$KIT_STATE/first-run" ] || : > "$KIT_STATE/first-run"
  # vps-apps is done at ready, or at a failure its timer won't retry.
  vstatus=$(cat "$R$VPSAPPS_STATUS" 2>/dev/null)
  vdone=""
  case $vstatus in
    ready) vdone="vps-apps is ready" ;;
    failed:*)
      [ "$(systemctl is-enabled vps-apps-install.timer 2>/dev/null)" = enabled ] ||
        vdone="vps-apps finished with $vstatus"
      ;;
  esac
  if [ -n "$vdone" ]; then
    kit_note done "$vdone; installing warden"
  elif [ -n "$(find "$KIT_STATE/first-run" -mmin +180 2>/dev/null)" ]; then
    kit_note budget "vps-apps is not done after 3 hours (status: ${vstatus:-none}); installing anyway"
  else
    kit_note waiting "waiting for vps-apps (status: ${vstatus:-none}); warden-kit.timer and warden-kit.path run this again"
    kit_units
    exit 0
  fi
  [ -f "$KIT_STATE/failures" ] && echo "=== warden bootstrap $(now): trying again"
fi

# Clones of an image made with "warden reset --for-image" run init again on
# their first boot (warden-firstboot.service) with these settings. No
# secrets here: the key and the webhook URL go to warden.env.
mkdir -p "$R/etc/warden"
{
  echo "# written by warden-bootstrap.sh; read by warden-firstboot.service"
  [ -n "$WARDEN_NEVER_TOUCH" ] && echo "WARDEN_NEVER_TOUCH=$WARDEN_NEVER_TOUCH"
  [ -n "$WARDEN_WEB" ] && echo "WARDEN_WEB=$WARDEN_WEB"
  [ -n "$WARDEN_ANALYST" ] && echo "WARDEN_ANALYST=$WARDEN_ANALYST"
} > "$R/etc/warden/init.env"
chmod 0644 "$R/etc/warden/init.env"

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

# The kit marks an install in progress, so a later run can tell one that
# did not finish.
[ -n "$kit" ] && : > "$KIT_STATE/installing"
sh "$installer"
status=$?
echo "=== install.sh exited $status"
if [ "$status" -eq 0 ]; then
  [ -n "$atkit" ] && kit_cleanup
else
  not_installed "install.sh exited $status"
fi
exit "$status"
WARDEN_KIT_BOOTSTRAP_END
  chmod 0700 "${WARDEN_KIT_ROOT:-}/usr/local/lib/warden-kit/bootstrap.sh" &&
  sh "${WARDEN_KIT_ROOT:-}/usr/local/lib/warden-kit/bootstrap.sh"
} || true
