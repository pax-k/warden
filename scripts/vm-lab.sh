#!/usr/bin/env bash
# Disposable Debian 12 VM (Lima) for testing warden under real systemd and
# nftables. See docs/vm-lab.md.
#
#   scripts/vm-lab.sh up        create/start the VM (deploy/vm/warden-lab.yaml)
#   scripts/vm-lab.sh install   build for the VM's arch, copy in, install, start services
#   scripts/vm-lab.sh smoke     hardening checks + brute force -> ban -> unban
#   scripts/vm-lab.sh all       up + install + smoke (default)
#   scripts/vm-lab.sh logs      follow the journal of both services
#   scripts/vm-lab.sh shell     open a shell in the VM
#   scripts/vm-lab.sh stop      stop the VM (keeps its disk)
#   scripts/vm-lab.sh destroy   delete the VM
#
# WARDEN_VM sets the instance name (default: warden-lab).
set -euo pipefail
cd "$(dirname "$0")/.."

VM="${WARDEN_VM:-warden-lab}"
TEMPLATE=deploy/vm/warden-lab.yaml
STAGE_DIR=/opt/warden-lab   # staged files inside the VM

need_lima() {
  command -v limactl >/dev/null || {
    echo "limactl not found. Install Lima: brew install lima (macOS) or see https://lima-vm.io" >&2
    exit 1
  }
}

vm_status() { limactl list --format '{{.Status}}' "$VM" 2>/dev/null || true; }
vm() { limactl shell --workdir / "$VM" "$@"; }

up() {
  case "$(vm_status)" in
    Running) echo "$VM is running" ;;
    "")      limactl start --tty=false --name="$VM" "$TEMPLATE" ;;
    *)       limactl start --tty=false "$VM" ;;
  esac
}

require_running() {
  [ "$(vm_status)" = Running ] || { echo "$VM is not running: scripts/vm-lab.sh up" >&2; exit 1; }
}

install() {
  require_running
  local arch goarch
  arch=$(vm uname -m)
  case "$arch" in
    aarch64) goarch=arm64 ;;
    x86_64)  goarch=amd64 ;;
    *) echo "unsupported VM arch: $arch" >&2; exit 1 ;;
  esac
  echo "building linux/$goarch"
  stage=$(mktemp -d)
  trap 'rm -rf "$stage"' EXIT
  CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -trimpath \
    -ldflags "-s -w -X main.version=$(git describe --tags --always --dirty 2>/dev/null || echo dev)" \
    -o "$stage/warden" ./cmd/warden
  mkdir -p "$stage/deploy"
  cp -R rules "$stage/"
  cp -R deploy/systemd deploy/vm deploy/warden.example.yaml "$stage/deploy/"

  echo "copying to $VM:$STAGE_DIR"
  COPYFILE_DISABLE=1 tar -C "$stage" -czf - . |
    vm sudo sh -c "rm -rf $STAGE_DIR && mkdir -p $STAGE_DIR && tar --no-same-owner --warning=no-unknown-keyword -xzf - -C $STAGE_DIR"
  vm sudo bash "$STAGE_DIR/deploy/vm/guest-install.sh" "$STAGE_DIR"
}

smoke() {
  require_running
  vm sudo test -x /usr/local/bin/warden || { echo "warden is not installed: scripts/vm-lab.sh install" >&2; exit 1; }
  vm sudo bash "$STAGE_DIR/deploy/vm/guest-smoke.sh"
}

need_lima
case "${1:-all}" in
  up)      up ;;
  install) install ;;
  smoke)   smoke ;;
  all)     up; install; smoke ;;
  logs)    require_running; vm sudo journalctl -u warden -u warden-enforcer -f ;;
  shell)   require_running; limactl shell "$VM" ;;
  stop)    limactl stop "$VM" ;;
  destroy) limactl delete --force "$VM" ;;
  *) sed -n '2,15p' "$0" >&2; exit 2 ;;
esac
