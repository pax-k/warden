#!/usr/bin/env bash
# Disposable VM (Lima) for testing warden under real systemd and nftables, on
# each distro in release-facts.env. See docs/vm-lab.md.
#
#   scripts/vm-lab.sh up        create/start the VM (deploy/vm/images/<distro>.yaml + warden-lab.yaml)
#   scripts/vm-lab.sh install   build for the VM's arch, copy in, install, start services
#   scripts/vm-lab.sh smoke     hardening checks + brute force -> ban -> unban
#   scripts/vm-lab.sh all       up + install + smoke (default)
#   scripts/vm-lab.sh harden    warden harden plan, apply, confirm, rollback on the real sshd (after install)
#   scripts/vm-lab.sh matrix    all, on every lab distro in turn; stops each VM after
#   scripts/vm-lab.sh upgrade   fresh VM: v0.3.0 .deb, a ban, upgrade to this tree's .deb
#   scripts/vm-lab.sh kit       fresh VM: the RareCloud first-boot kit from a local mirror (recipe,
#                               apt remove, cloud-init, snapshot clone with a new host id)
#   scripts/vm-lab.sh vpsapps   fresh Ubuntu 24.04 clones: the kit's vps-apps recipe tail waits for
#                               a vps-apps stand-in, then installs (also run at the end of kit)
#   scripts/vm-lab.sh logs      follow the journal of both services
#   scripts/vm-lab.sh shell     open a shell in the VM
#   scripts/vm-lab.sh stop      stop the VM (keeps its disk)
#   scripts/vm-lab.sh destroy   delete the VM
#
# WARDEN_VM_DISTRO picks the distro (default: debian-12; see
# WARDEN_LAB_DISTROS in release-facts.env). WARDEN_VM sets the instance name
# (default: warden-lab for debian-12, else warden-lab-<distro>, e.g.
# warden-lab-ubuntu-2404). WARDEN_VM_ARCH=x86_64|aarch64 picks the VM's
# architecture (default: the host's; the other one runs emulated, slowly).
# WARDEN_UPGRADE_FROM sets the release the upgrade test starts from (0.3.0);
# WARDEN_UPGRADE_VM names its VM, deleted and recreated on every run
# (default: <lab VM name>-upgrade).
set -euo pipefail
cd "$(dirname "$0")/.."
SELF="$PWD/scripts/vm-lab.sh"   # for re-running this script after the cd
. ./release-facts.env

DISTRO="${WARDEN_VM_DISTRO:-debian-12}"
default_vm() { if [ "$1" = debian-12 ]; then echo warden-lab; else echo "warden-lab-${1//./}"; fi; }
VM="${WARDEN_VM:-$(default_vm "$DISTRO")}"
TEMPLATE=deploy/vm/warden-lab.yaml
STAGE_DIR=/opt/warden-lab   # staged files inside the VM
UPGRADE_FROM="${WARDEN_UPGRADE_FROM:-0.3.0}"
CACHE=build/vm-lab          # downloaded release packages (gitignored build/)

need_lima() {
  command -v limactl >/dev/null || {
    echo "limactl not found. Install Lima: brew install lima (macOS) or see https://lima-vm.io" >&2
    exit 1
  }
}

vm_status() { limactl list --format '{{.Status}}' "$VM" 2>/dev/null || true; }
vm() { limactl shell --workdir / "$VM" "$@"; }

check_distro() {
  case " $WARDEN_LAB_DISTROS " in
    *" $1 "*) [ -f "deploy/vm/images/$1.yaml" ] || { echo "no deploy/vm/images/$1.yaml" >&2; exit 1; } ;;
    *) echo "WARDEN_VM_DISTRO=$1 is not a lab distro: $WARDEN_LAB_DISTROS" >&2; exit 2 ;;
  esac
}

up() {
  case "$(vm_status)" in
    Running) echo "$VM is running" ;;
    "")
      check_distro "$DISTRO"
      local tmpd args=() rc=0
      tmpd=$(mktemp -d)
      cat "deploy/vm/images/$DISTRO.yaml" "$TEMPLATE" > "$tmpd/warden-lab.yaml"
      [ -n "${WARDEN_VM_ARCH:-}" ] && args+=(--arch="$WARDEN_VM_ARCH")
      echo "creating $VM ($DISTRO${WARDEN_VM_ARCH:+, $WARDEN_VM_ARCH})"
      limactl start --tty=false --name="$VM" ${args[@]+"${args[@]}"} "$tmpd/warden-lab.yaml" || rc=$?
      rm -rf "$tmpd"
      return "$rc"
      ;;
    *) limactl start --tty=false "$VM" ;;
  esac
}

# vm_goarch prints the Go architecture of the VM, refusing one that has no release.
vm_goarch() {
  local arch goarch
  arch=$(vm uname -m)
  case "$arch" in
    aarch64) goarch=arm64 ;;
    x86_64)  goarch=amd64 ;;
    *) goarch=$arch ;;
  esac
  case " $WARDEN_ARCHES " in
    *" $goarch "*) echo "$goarch" ;;
    *) echo "unsupported VM arch: $arch (releases: $WARDEN_ARCHES)" >&2; return 1 ;;
  esac
}

require_running() {
  [ "$(vm_status)" = Running ] || { echo "$VM is not running: scripts/vm-lab.sh up" >&2; exit 1; }
}

install() {
  require_running
  local goarch
  goarch=$(vm_goarch)
  echo "building linux/$goarch"
  stage=$(mktemp -d)
  trap 'rm -rf "$stage"' EXIT
  CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -trimpath \
    -ldflags "-s -w -X main.version=$(git describe --tags --always --dirty 2>/dev/null || echo dev)" \
    -o "$stage/warden" ./cmd/warden
  mkdir -p "$stage/deploy"
  cp -R rules "$stage/"
  mkdir -p "$stage/packs" && cp packs/*.yaml "$stage/packs/"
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

harden() {
  require_running
  vm sudo test -x /usr/local/bin/warden || { echo "warden is not installed: scripts/vm-lab.sh install" >&2; exit 1; }
  vm sudo bash "$STAGE_DIR/deploy/vm/guest-harden.sh"
}

# matrix runs `all` on every lab distro, one VM each, and stops each VM after
# its run. It goes on after a failure and prints a table at the end.
matrix() {
  local d failed=0 results=()
  for d in $WARDEN_LAB_DISTROS; do
    echo "===== $d"
    if WARDEN_VM_DISTRO="$d" WARDEN_VM="$(default_vm "$d")" "$SELF" all; then
      results+=("$d PASS")
    else
      results+=("$d FAIL"); failed=1
    fi
    WARDEN_VM_DISTRO="$d" WARDEN_VM="$(default_vm "$d")" "$SELF" stop || true
  done
  echo "===== matrix"
  printf '  %s\n' "${results[@]}"
  return $failed
}

# fetch_release_deb ARCH: the $UPGRADE_FROM .deb from the GitHub release,
# checked against that release's checksums.txt, cached in $CACHE.
fetch_release_deb() {
  local arch=$1 file dir base want got
  file="warden_${UPGRADE_FROM}_linux_${arch}.deb"
  dir="$CACHE/v$UPGRADE_FROM"
  base="https://github.com/$WARDEN_REPO/releases/download/v$UPGRADE_FROM"
  mkdir -p "$dir"
  local f
  for f in checksums.txt "$file"; do
    [ -f "$dir/$f" ] && continue
    # gh also works while the repository is private; curl needs it public.
    if command -v gh >/dev/null && gh auth status >/dev/null 2>&1; then
      gh release download "v$UPGRADE_FROM" -R "$WARDEN_REPO" -p "$f" -D "$dir" >&2 || return 1
    else
      curl -fsSL --retry 3 -o "$dir/$f" "$base/$f" >&2 || { rm -f "$dir/$f"; return 1; }
    fi
  done
  want=$(awk -v f="$file" '$2 == f { print $1 }' "$dir/checksums.txt")
  got=$(shasum -a 256 "$dir/$file" | cut -d' ' -f1)
  # On a mismatch drop both cached files, so the next run downloads them again.
  [ -n "$want" ] && [ "$want" = "$got" ] || { rm -f "$dir/$file" "$dir/checksums.txt"; echo "checksum mismatch for $file" >&2; return 1; }
  echo "$dir/$file"
}

# build_branch_deb ARCH: a .deb of this tree, built the way a release is
# (goreleaser, unsigned snapshot).
build_branch_deb() {
  local arch=$1 deb
  command -v goreleaser >/dev/null || { echo "goreleaser not found: brew install goreleaser" >&2; return 1; }
  goreleaser release --snapshot --clean --skip=sign,sbom,publish,validate >&2
  deb=$(ls dist/warden_*_linux_"$arch".deb 2>/dev/null | head -n 1)
  [ -n "$deb" ] || { echo "goreleaser built no linux/$arch .deb" >&2; return 1; }
  echo "$deb"
}

# kit: on a fresh VM, the RareCloud kit (deploy/rarecloud) installs this
# tree's package from a mirror inside the VM: as a Virtualizor recipe, then
# (after apt remove and purge) through cloud-init. Each must reach doctor
# green within 2 minutes. Then the snapshot recipe, a clone of the stopped
# VM, and the clone's first boot with a new host id. Both VMs are deleted
# first and kept after, for a look (WARDEN_KIT_VM names them).
kit() {
  VM="${WARDEN_KIT_VM:-$(default_vm "$DISTRO")-kit}"
  local clone="$VM-clone" goarch deb version mirror
  for v in "$clone" "$VM"; do
    [ -z "$(limactl list --format '{{.Status}}' "$v" 2>/dev/null)" ] || limactl delete --force "$v"
  done
  up
  goarch=$(vm_goarch) || return 1
  deb=$(build_branch_deb "$goarch") || return 1
  version=$(basename "$deb" | sed -E "s/^warden_(.*)_linux_${goarch}\.deb$/\1/")
  mirror=$(mktemp -d)
  cp "$deb" dist/checksums.txt scripts/install.sh "$mirror/"
  echo "kit on $VM ($DISTRO): warden $version from a mirror in the VM"
  COPYFILE_DISABLE=1 tar -czf - -C "$mirror" . | vm sudo sh -c "rm -rf $STAGE_DIR && mkdir -p $STAGE_DIR/mirror && tar --no-same-owner --warning=no-unknown-keyword -xzf - -C $STAGE_DIR/mirror"
  COPYFILE_DISABLE=1 tar -czf - deploy/rarecloud deploy/vm/guest-kit.sh | vm sudo tar --no-same-owner --warning=no-unknown-keyword -xzf - -C "$STAGE_DIR"
  rm -rf "$mirror"
  local g="$STAGE_DIR/deploy/vm/guest-kit.sh"
  vm sudo bash "$g" recipe "$version" &&
    vm sudo bash "$g" remove &&
    vm sudo bash "$g" cloudinit "$version" &&
    vm sudo bash "$g" image || return 1
  local old
  old=$(vm sudo cat /root/old-host-id)
  limactl stop "$VM"
  limactl clone --tty=false "$VM" "$clone"
  limactl start --tty=false "$clone"
  VM=$clone vm sudo bash "$g" clone "$old" || return 1
  vpsapps
}

# vpsapps: the recipe tail (Z1) on vps-apps hosts. One fresh Ubuntu 24.04 VM
# is set up with this tree's package in a mirror, stopped, and cloned once per
# case, so each case starts from a fresh VM: wait (the tail waits, the path
# unit starts the install on `ready`, doctor names what vps-apps set up),
# nogap (`failed:*` and the vps-apps timer disabled at once), offline (an
# unreachable mirror leaves the recipe green and counts failed runs). The
# clones are deleted after a pass and kept after a failure, for a look.
vpsapps() {
  local DISTRO=ubuntu-24.04
  local base="${WARDEN_KIT_VM:-$(default_vm "$DISTRO")-kit}-vpsapps"
  local VM=$base goarch deb version mirror tails c rc=0
  for c in wait nogap offline ""; do
    [ -z "$(limactl list --format '{{.Status}}' "$base${c:+-$c}" 2>/dev/null)" ] || limactl delete --force "$base${c:+-$c}"
  done
  up
  goarch=$(vm_goarch) || return 1
  deb=$(build_branch_deb "$goarch") || return 1
  version=$(basename "$deb" | sed -E "s/^warden_(.*)_linux_${goarch}\.deb$/\1/")
  mirror=$(mktemp -d); tails=$(mktemp -d)
  cp "$deb" dist/checksums.txt scripts/install.sh "$mirror/"
  # Rendered here, as RareCloud's endpoint would: single-quoted settings. The
  # webhook URL carries & and ? on purpose.
  local common=(WARDEN_VERSION="$version" WARDEN_NEVER_TOUCH=192.0.2.0/24
    WARDEN_ANTHROPIC_API_KEY=sk-ant-lab-test-not-a-key
    "WARDEN_WEBHOOK_URL=https://hooks.example.test/T1?a=1&b=2")
  scripts/render-vpsapps-tail.sh "${common[@]}" WARDEN_BASE_URL=http://127.0.0.1:8099 >"$tails/vpsapps-tail.sh" &&
    scripts/render-vpsapps-tail.sh "${common[@]}" WARDEN_BASE_URL=http://127.0.0.1:9 >"$tails/vpsapps-tail-offline.sh" || return 1
  echo "vpsapps on $VM ($DISTRO): warden $version from a mirror in the VM"
  COPYFILE_DISABLE=1 tar -czf - -C "$mirror" . | vm sudo sh -c "rm -rf $STAGE_DIR && mkdir -p $STAGE_DIR/mirror && tar --no-same-owner --warning=no-unknown-keyword -xzf - -C $STAGE_DIR/mirror"
  COPYFILE_DISABLE=1 tar -czf - -C "$tails" . | vm sudo tar --no-same-owner --warning=no-unknown-keyword -xzf - -C "$STAGE_DIR"
  COPYFILE_DISABLE=1 tar -czf - deploy/vm/guest-kit.sh | vm sudo tar --no-same-owner --warning=no-unknown-keyword -xzf - -C "$STAGE_DIR"
  rm -rf "$mirror" "$tails"
  limactl stop "$base"
  for c in wait nogap offline; do
    VM="$base-$c"
    limactl clone --tty=false "$base" "$VM" && limactl start --tty=false "$VM" || return 1
    if vm sudo bash "$STAGE_DIR/deploy/vm/guest-kit.sh" "vpsapps-$c"; then
      limactl delete --force "$VM"
    else
      rc=1; echo "vpsapps-$c failed: $VM kept (scripts/vm-lab.sh shell with WARDEN_VM=$VM)" >&2
    fi
  done
  return "$rc"
}

# upgrade: on a fresh VM, install the $UPGRADE_FROM package, enforce, get an
# attacker banned, then install this tree's package over it and check that
# config, state and the ban are kept and that migrations ran once.
upgrade() {
  # Its own VM, never the one WARDEN_VM names: this one is deleted first.
  VM="${WARDEN_UPGRADE_VM:-$(default_vm "$DISTRO")-upgrade}"
  [ -z "$(vm_status)" ] || limactl delete --force "$VM"
  up
  local goarch old new
  goarch=$(vm_goarch) || return 1
  old=$(fetch_release_deb "$goarch") || { echo "could not fetch the v$UPGRADE_FROM package" >&2; return 1; }
  new=$(build_branch_deb "$goarch") || return 1
  echo "upgrade on $VM ($DISTRO): $(basename "$old") -> $(basename "$new")"
  COPYFILE_DISABLE=1 tar -C . -czf - "$old" "$new" deploy/vm/guest-upgrade.sh |
    vm sudo sh -c "rm -rf $STAGE_DIR && mkdir -p $STAGE_DIR && tar --no-same-owner --warning=no-unknown-keyword -xzf - -C $STAGE_DIR"
  vm sudo bash "$STAGE_DIR/deploy/vm/guest-upgrade.sh" "$STAGE_DIR/$old" "$STAGE_DIR/$new"
}

need_lima
case "${1:-all}" in
  up)      up ;;
  install) install ;;
  smoke)   smoke ;;
  harden)  harden ;;   # warden harden on a real sshd (F2)
  all)     up; install; smoke ;;
  matrix)  matrix ;;
  upgrade) upgrade ;;
  kit)     kit ;;
  vpsapps) vpsapps ;;
  logs)    require_running; vm sudo journalctl -u warden -u warden-enforcer -f ;;
  shell)   require_running; limactl shell "$VM" ;;
  stop)    limactl stop "$VM" ;;
  destroy) limactl delete --force "$VM" ;;
  *) sed -n '2,26p' "$SELF" >&2; exit 2 ;;
esac
