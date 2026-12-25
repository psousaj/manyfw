#!/usr/bin/env bash
# Shared helpers for the local, disposable ManyFW KVM integration guest.
set -euo pipefail

INTEGRATION_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(git -C "$INTEGRATION_DIR" rev-parse --show-toplevel)
# Root of the KVM suites: lib/, suites/, guest/, and evidence/ live under it.
KVM_DIR=$(cd -- "$INTEGRATION_DIR/.." && pwd)
VM_ROOT=${MANYFW_VM_ROOT:-${XDG_CACHE_HOME:-"$HOME/.cache"}/manyfw-integration}
mkdir -p -- "$VM_ROOT"
VM_ROOT=$(cd -- "$VM_ROOT" && pwd)
IMAGES_DIR="$VM_ROOT/images"
CURRENT_DIR="$VM_ROOT/current"
EVIDENCE_ROOT="$VM_ROOT/evidence"
# shellcheck source=images.env
source "$INTEGRATION_DIR/images.env"
GUEST_USER=${MANYFW_GUEST_USER:-mfw}
GUEST_MEMORY_MB=${MANYFW_VM_MEMORY_MB:-2048}
GUEST_CPUS=${MANYFW_VM_CPUS:-2}
GUEST_DISK_GB=${MANYFW_VM_DISK_GB:-20}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# Observer-patience multiplier for slower hosts such as nested KVM on CI.
# Scale only waits for an expected state (polling, connect/retry budgets, guest
# boot). Never scale transaction deadlines or "nothing happens for N seconds"
# checks: those are part of each scenario's reviewed semantics.
KVM_TIME_SCALE=${MANYFW_KVM_TIME_SCALE:-1}
[[ "$KVM_TIME_SCALE" =~ ^[1-9][0-9]*$ ]] || die 'MANYFW_KVM_TIME_SCALE must be a positive integer'
scaled() { printf '%s' "$(( $1 * KVM_TIME_SCALE ))"; }
require_command() { command -v "$1" >/dev/null 2>&1 || die "required command is missing: $1"; }

ensure_cloud_localds() {
    if command -v cloud-localds >/dev/null 2>&1; then return; fi
    local tools="$VM_ROOT/tools/cloud-image-utils"
    if [[ ! -x "$tools/root/usr/bin/cloud-localds" ]]; then
        require_command apt-get
        require_command dpkg-deb
        mkdir -p -- "$tools/download" "$tools/root"
        (cd "$tools/download"
            apt-get download cloud-image-utils genisoimage
            local package
            for package in ./*.deb; do dpkg-deb -x "$package" "$tools/root"; done
        ) || die 'cannot obtain cloud-localds/genisoimage in the user cache'
    fi
    export PATH="$tools/root/usr/bin:$PATH"
    require_command cloud-localds
    require_command genisoimage
}

check_host_prerequisites() {
    [[ "$(uname -s)" == Linux ]] || die 'this harness requires Linux/WSL2'
    [[ "$(uname -m)" == x86_64 ]] || die "this harness currently supports x86_64 hosts only (got $(uname -m))"
    for tool in qemu-system-x86_64 qemu-img curl sha256sum python3 ssh scp getent ip; do
        require_command "$tool"
    done
    [[ -c /dev/kvm ]] || die '/dev/kvm is absent; KVM is required and TCG fallback is disabled'
    if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
        require_command sg
        local user
        user=$(id -un)
        getent group kvm | awk -F: -v user="$user" 'index("," $4 ",", "," user ",") { ok=1 } END { exit !ok }' \
            || die "$user is not authorized for the kvm device"
        sg kvm -c 'test -r /dev/kvm && test -w /dev/kvm' \
            || die 'cannot acquire /dev/kvm through the kvm group; refresh the login session'
    fi
    ensure_cloud_localds
}

run_with_kvm_access() {
    if [[ -r /dev/kvm && -w /dev/kvm ]]; then "$@"; return; fi
    local escaped
    printf -v escaped '%q ' "$@"
    sg kvm -c "$escaped"
}

ensure_base_image() {
    mkdir -p -- "$IMAGES_DIR"
    local base="$IMAGES_DIR/$BASE_NAME"
    if [[ -e "$base" ]]; then
        [[ "$(sha256sum "$base" | awk '{print $1}')" == "$BASE_SHA256" ]] \
            || die "cached Ubuntu base image failed its pinned SHA-256: $base"
        return
    fi
    local sums="$IMAGES_DIR/SHA256SUMS.tmp.$$" image="$IMAGES_DIR/$BASE_NAME.tmp.$$"
    curl --fail --location --retry 3 --silent --show-error "$BASE_SUMS_URL" -o "$sums"
    [[ "$(awk -v f="$BASE_NAME" '$2 == "*" f || $2 == f {print $1}' "$sums")" == "$BASE_SHA256" ]] \
        || { rm -f -- "$sums"; die 'official manifest does not match the pinned Ubuntu image digest'; }
    curl --fail --location --retry 3 --silent --show-error "$BASE_URL" -o "$image"
    [[ "$(sha256sum "$image" | awk '{print $1}')" == "$BASE_SHA256" ]] \
        || { rm -f -- "$sums" "$image"; die 'Ubuntu cloud image checksum mismatch'; }
    mv -- "$image" "$base"
    mv -- "$sums" "$IMAGES_DIR/SHA256SUMS"
    chmod 0444 "$base" "$IMAGES_DIR/SHA256SUMS"
    qemu-img info "$base" >/dev/null || die 'invalid qcow2 Ubuntu cloud image'
}

ensure_alpine_image() {
    mkdir -p -- "$IMAGES_DIR"
    local image="$IMAGES_DIR/$ALPINE_IMAGE"
    if [[ ! -f "$image" ]]; then
        curl --fail --location --retry 3 --silent --show-error \
            "$ALPINE_URL" -o "$image.tmp.$$"
        [[ "$(sha512sum "$image.tmp.$$" | awk '{print $1}')" == "$ALPINE_SHA512" ]] \
            || { rm -f -- "$image.tmp.$$"; die 'official Alpine cloud image did not match its pinned SHA-512'; }
        mv -- "$image.tmp.$$" "$image"
    fi
    [[ "$(sha512sum "$image" | awk '{print $1}')" == "$ALPINE_SHA512" ]] \
        || die 'cached Alpine cloud image did not match its pinned SHA-512'
}

ensure_debian_image() {
    mkdir -p -- "$IMAGES_DIR"
    local image="$IMAGES_DIR/$DEBIAN_IMAGE"
    if [[ ! -f "$image" ]]; then
        local sums="$image.sums.$$"
        curl --fail --location --retry 3 --silent --show-error "$DEBIAN_SUMS_URL" -o "$sums"
        [[ "$(awk -v f="$DEBIAN_IMAGE" '$2 == "*" f || $2 == f {print $1}' "$sums")" == "$DEBIAN_SHA512" ]] \
            || { rm -f -- "$sums"; die 'official manifest does not match the pinned Debian image digest'; }
        rm -f -- "$sums"
        curl --fail --location --retry 3 --silent --show-error \
            "$DEBIAN_URL" -o "$image.tmp.$$"
        [[ "$(sha512sum "$image.tmp.$$" | awk '{print $1}')" == "$DEBIAN_SHA512" ]] \
            || { rm -f -- "$image.tmp.$$"; die 'official Debian cloud image did not match its pinned SHA-512'; }
        mv -- "$image.tmp.$$" "$image"
    fi
    [[ "$(sha512sum "$image" | awk '{print $1}')" == "$DEBIAN_SHA512" ]] \
        || die 'cached Debian cloud image did not match its pinned SHA-512'
}

ensure_alma_image() {
    mkdir -p -- "$IMAGES_DIR"
    local image="$IMAGES_DIR/$ALMA_IMAGE"
    if [[ ! -f "$image" ]]; then
        local sums="$image.sums.$$"
        curl --fail --location --retry 3 --silent --show-error "$ALMA_SUMS_URL" -o "$sums"
        [[ "$(awk -v f="$ALMA_IMAGE" '$2 == "*" f || $2 == f {print $1}' "$sums")" == "$ALMA_SHA256" ]] \
            || { rm -f -- "$sums"; die 'official manifest does not match the pinned AlmaLinux image digest'; }
        rm -f -- "$sums"
        curl --fail --location --retry 3 --silent --show-error \
            "$ALMA_URL" -o "$image.tmp.$$"
        [[ "$(sha256sum "$image.tmp.$$" | awk '{print $1}')" == "$ALMA_SHA256" ]] \
            || { rm -f -- "$image.tmp.$$"; die 'official AlmaLinux cloud image did not match its pinned SHA-256'; }
        mv -- "$image.tmp.$$" "$image"
    fi
    [[ "$(sha256sum "$image" | awk '{print $1}')" == "$ALMA_SHA256" ]] \
        || die 'cached AlmaLinux cloud image did not match its pinned SHA-256'
}

pick_loopback_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}

ssh_options() {
    SSH_OPTIONS=(
        -F /dev/null -p "$(cat "$CURRENT_DIR/ssh-port")"
        -i "$CURRENT_DIR/ssh/id_ed25519"
        -o BatchMode=yes -o "ConnectTimeout=${MANYFW_VM_SSH_CONNECT_TIMEOUT:-5}" \
        -o StrictHostKeyChecking=accept-new
        -o "UserKnownHostsFile=$CURRENT_DIR/ssh/known_hosts"
        -o GlobalKnownHostsFile=/dev/null -o IdentitiesOnly=yes
        -o ForwardAgent=no -o ControlMaster=no
    )
    # Opt-in: end a session whose guest stopped answering (a reset guest leaves
    # the forwarded connection open and silent).
    if [[ -n "${MANYFW_VM_SSH_ALIVE_INTERVAL:-}" ]]; then
        SSH_OPTIONS+=(
            -o "ServerAliveInterval=$MANYFW_VM_SSH_ALIVE_INTERVAL" -o ServerAliveCountMax=12
        )
    fi
}

vm_ssh() {
    ssh_options
    if [[ -n "${MANYFW_VM_PRIVILEGE_COMMAND:-}" && "${1:-}" == sudo ]]; then
        set -- "$MANYFW_VM_PRIVILEGE_COMMAND" "${@:2}"
    fi
    local remote
    printf -v remote '%q ' "$@"
    ssh "${SSH_OPTIONS[@]}" "$GUEST_USER@127.0.0.1" "$remote"
}

# One SSH command with a HARD ceiling (`vm_ssh_bounded SECONDS COMMAND...`): a
# hang is a failure (status 124). OpenSSH's ConnectTimeout bounds the TCP
# connect and the banner, not a handshake that began just before a firewall
# change landed: such an attempt stalls until the rule goes away (KVM run
# 48438977300, OpenRC: the first probe inside the 24-second window hung to its
# end, returned success after the rollback, and the loss was "not observed").
# Probes that must DETECT a loss use this, never the unbounded `vm_ssh`.
vm_ssh_bounded() {
    local hard_timeout=$1 remote
    shift
    [[ "$hard_timeout" =~ ^[1-9][0-9]*$ ]] || return 2
    if [[ -n "${MANYFW_VM_PRIVILEGE_COMMAND:-}" && "${1:-}" == sudo ]]; then
        set -- "$MANYFW_VM_PRIVILEGE_COMMAND" "${@:2}"
    fi
    ssh_options
    printf -v remote '%q ' "$@"
    LC_ALL=C timeout --kill-after=1s "${hard_timeout}s" \
        ssh "${SSH_OPTIONS[@]}" "$GUEST_USER@127.0.0.1" "$remote"
}

# Runs `apt-get <args>` in the guest, retried: the Ubuntu mirrors sync
# underneath a run ("File has unexpected size ... Mirror sync in progress?"),
# which a later attempt does not hit. apt retries its own downloads
# (Acquire::Retries), and the whole command is attempted up to
# MANYFW_APT_ATTEMPTS times (default 3) with a 5 s then 20 s pause. The last
# attempt's failure is returned, never ignored: a guest that cannot install
# what the suite needs fails the run. Output goes to the caller's redirect
# (every attempt's, so the log shows the failed ones too).
vm_apt() {
    local attempts=${MANYFW_APT_ATTEMPTS:-3} attempt=1 status
    while :; do
        status=0
        vm_ssh sudo env DEBIAN_FRONTEND=noninteractive apt-get \
            -o Acquire::Retries=3 "$@" || status=$?
        (( status == 0 )) && return 0
        if (( attempt >= attempts )); then
            printf 'error: apt-get %s failed in the guest after %s attempts (last status %s)\n' \
                "$*" "$attempt" "$status" >&2
            return "$status"
        fi
        printf 'warning: apt-get %s failed in the guest (attempt %s of %s, status %s); retrying\n' \
            "$*" "$attempt" "$attempts" "$status" >&2
        sleep "$(( 5 * attempt * attempt ))"
        attempt=$(( attempt + 1 ))
    done
}

vm_scp_to() {
    ssh_options
    scp -F /dev/null -P "$(cat "$CURRENT_DIR/ssh-port")" \
        -i "$CURRENT_DIR/ssh/id_ed25519" -o BatchMode=yes \
        -o "ConnectTimeout=${MANYFW_VM_SSH_CONNECT_TIMEOUT:-5}" \
        -o StrictHostKeyChecking=accept-new \
        -o "UserKnownHostsFile=$CURRENT_DIR/ssh/known_hosts" \
        -o GlobalKnownHostsFile=/dev/null -o IdentitiesOnly=yes \
        -o ForwardAgent=no "$1" "$GUEST_USER@127.0.0.1:$2"
}

vm_pid_matches() {
    local pid=$1 args disk_name=${MANYFW_VM_DISK_NAME:-ubuntu-overlay.qcow2}
    [[ "$pid" =~ ^[0-9]+$ && -r "/proc/$pid/cmdline" ]] || return 1
    args=$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null || true)
    [[ "$args" == *qemu-system-x86_64* \
        && "$args" == *"$CURRENT_DIR/$disk_name"* \
        && "$args" == *accel=kvm* \
        && "$args" == *"-netdev user,"* \
        && "$args" == *"hostfwd=tcp:127.0.0.1:"* ]]
}

wait_for_guest() {
    local pid=$1 observed i
    for i in $(seq 1 "$(scaled 240)"); do
        if vm_ssh sudo test -r /etc/manyfw-disposable-vm >/dev/null 2>&1; then
            observed=$(vm_ssh sudo cat /etc/manyfw-disposable-vm)
            [[ "$observed" == "$(cat "$CURRENT_DIR/run-id")" ]] || die 'VM marker mismatch'
            local cloud=0
            vm_ssh sudo cloud-init status --wait || cloud=$?
            # Status 2 is "done with recoverable errors", accepted only where
            # the caller says so.
            [[ " ${GUEST_CLOUD_INIT_OK:-0} " == *" $cloud "* ]] \
                || die "cloud-init did not finish cleanly (status $cloud)"
            [[ "$(vm_ssh systemd-detect-virt)" == kvm ]] || die 'guest is not KVM-virtualized'
            return
        fi
        vm_pid_matches "$pid" || {
            [[ ! -f "$CURRENT_DIR/serial.log" ]] || tail -100 "$CURRENT_DIR/serial.log" >&2
            die 'QEMU exited before guest SSH became available'
        }
        sleep 2
    done
    [[ ! -f "$CURRENT_DIR/serial.log" ]] || tail -100 "$CURRENT_DIR/serial.log" >&2
    die 'timed out waiting for the guest'
}

# The guest's serial port: written to serial.log, and with
# MANYFW_VM_SERIAL_SOCKET=1 also readable and writable at serial.sock, the
# input channel of the console scenario of suites/vps-host.sh.
serial_args() {
    if [[ "${MANYFW_VM_SERIAL_SOCKET:-0}" == 1 ]]; then
        SERIAL_ARGS=(
            -chardev "socket,id=serial0,path=$CURRENT_DIR/serial.sock,server=on,wait=off,logfile=$CURRENT_DIR/serial.log"
            -serial chardev:serial0
        )
    else
        SERIAL_ARGS=( -serial "file:$CURRENT_DIR/serial.log" )
    fi
}

# A systemd cloud guest from GUEST_BASE_IMAGE (the pinned Ubuntu image unless
# the caller names another with GUEST_BASE_ENSURE, which verifies it).
# MANYFW_VM_HVC_SOCKET=1 adds a virtio console, /dev/hvc0, at hvc.sock.
start_guest() {
    local run_id=$1 disk=${MANYFW_VM_DISK_NAME:-ubuntu-overlay.qcow2}
    [[ ! -e "$CURRENT_DIR" ]] || die "VM state exists at $CURRENT_DIR; run vm-down.sh first"
    mkdir -m 0700 -- "$CURRENT_DIR"
    printf '%s\n' "$run_id" >"$CURRENT_DIR/run-id"
    printf 'ManyFW disposable VM\n' >"$CURRENT_DIR/.manyfw-owned"
    chmod 0600 "$CURRENT_DIR/run-id" "$CURRENT_DIR/.manyfw-owned"
    mkdir -m 0700 -- "$CURRENT_DIR/ssh"
    ssh-keygen -q -t ed25519 -N '' -C "manyfw-kvm-$run_id" -f "$CURRENT_DIR/ssh/id_ed25519"

    local port public_key
    port=${MANYFW_VM_SSH_PORT:-$(pick_loopback_port)}
    [[ "$port" =~ ^[0-9]+$ && "$port" -ge 1024 && "$port" -le 65535 ]] \
        || die 'MANYFW_VM_SSH_PORT must be an unprivileged TCP port'
    printf '%s\n' "$port" >"$CURRENT_DIR/ssh-port"
    public_key=$(cat "$CURRENT_DIR/ssh/id_ed25519.pub")
    cat >"$CURRENT_DIR/meta-data" <<EOF
instance-id: $run_id
local-hostname: manyfw-kvm
EOF
    cat >"$CURRENT_DIR/user-data" <<EOF
#cloud-config
users:
  - default
  - name: mfw
    gecos: ManyFW Disposable Integration Guest
    shell: /bin/bash
    groups: [sudo]
    sudo: ['ALL=(ALL) NOPASSWD:ALL']
    ssh_authorized_keys:
      - $public_key
ssh_pwauth: false
disable_root: true
write_files:
  - path: /etc/manyfw-disposable-vm
    owner: root:root
    permissions: '0444'
    content: '$run_id'
EOF

    "${GUEST_BASE_ENSURE:-ensure_base_image}"
    PATH="$VM_ROOT/tools/cloud-image-utils/root/usr/bin:$PATH" \
        cloud-localds "$CURRENT_DIR/seed.iso" "$CURRENT_DIR/user-data" "$CURRENT_DIR/meta-data"
    qemu-img create -f qcow2 -F qcow2 -b "${GUEST_BASE_IMAGE:-$IMAGES_DIR/$BASE_NAME}" \
        "$CURRENT_DIR/$disk" "${GUEST_DISK_GB}G" >"$CURRENT_DIR/qemu-img-create.log"

    local -a qemu_args=(
        qemu-system-x86_64 -machine q35,accel=kvm -cpu max,svm=off
        -m "$GUEST_MEMORY_MB" -smp "$GUEST_CPUS"
        -drive "file=$CURRENT_DIR/$disk,if=virtio,format=qcow2"
        -drive "file=$CURRENT_DIR/seed.iso,if=virtio,format=raw,readonly=on"
        -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$port-:22"
        -device virtio-net-pci,netdev=net0 -device virtio-rng-pci
        -display none
        -daemonize -pidfile "$CURRENT_DIR/qemu.pid"
    )
    serial_args
    qemu_args+=( "${SERIAL_ARGS[@]}" )
    if [[ "${MANYFW_VM_HVC_SOCKET:-0}" == 1 ]]; then
        qemu_args+=(
            -device virtio-serial-pci
            -chardev "socket,id=hvc0,path=$CURRENT_DIR/hvc.sock,server=on,wait=off,logfile=$CURRENT_DIR/hvc.log"
            -device virtconsole,chardev=hvc0
        )
    fi
    if [[ "${MANYFW_VM_QMP:-0}" == 1 ]]; then
        qemu_args+=( -qmp "unix:$CURRENT_DIR/qmp.sock,server=on,wait=off" )
    else
        qemu_args+=( -monitor none -no-reboot )
    fi
    printf '%s\n' "${qemu_args[*]}" >"$CURRENT_DIR/qemu.cmdline"
    run_with_kvm_access "${qemu_args[@]}"
    local pid
    pid=$(cat "$CURRENT_DIR/qemu.pid")
    vm_pid_matches "$pid" || die 'QEMU failed KVM/user-network isolation verification'
    wait_for_guest "$pid"
}

# The pinned Debian 13 guest: the same cloud-init seed as Ubuntu's.
# RHEL 10 needs an x86-64-v3 CPU, which -cpu max passes through from the host.
start_alma_guest() {
    GUEST_BASE_ENSURE=ensure_alma_image GUEST_BASE_IMAGE="$IMAGES_DIR/$ALMA_IMAGE" \
        GUEST_CLOUD_INIT_OK='0 2' start_guest "$1"
}

start_debian_guest() {
    GUEST_BASE_ENSURE=ensure_debian_image GUEST_BASE_IMAGE="$IMAGES_DIR/$DEBIAN_IMAGE" \
        GUEST_CLOUD_INIT_OK='0 2' start_guest "$1"
}

# An Alpine/OpenRC cloud guest (user alpine, DHCP on its one NIC, QMP), up to
# the first SSH login; suites/openrc-recovery.sh and suites/vps-host.sh install
# their packages on it. The caller sets MANYFW_VM_DISK_NAME, MANYFW_GUEST_USER
# and MANYFW_VM_PRIVILEGE_COMMAND before sourcing this file.
start_alpine_guest() {
    local run_id=$1 port public_key pid _ ready=no
    ensure_alpine_image
    [[ ! -e "$CURRENT_DIR" ]] || die "guest state exists at $CURRENT_DIR; destroy it with vm-down.sh first"
    mkdir -m 0700 -- "$CURRENT_DIR"
    printf '%s\n' "$run_id" >"$CURRENT_DIR/run-id"
    printf 'ManyFW disposable Alpine/OpenRC guest\n' >"$CURRENT_DIR/.manyfw-owned"
    chmod 0600 "$CURRENT_DIR/run-id" "$CURRENT_DIR/.manyfw-owned"
    mkdir -m 0700 -- "$CURRENT_DIR/ssh"
    ssh-keygen -q -t ed25519 -N '' -C "manyfw-openrc-$run_id" -f "$CURRENT_DIR/ssh/id_ed25519"
    port=$(pick_loopback_port)
    printf '%s\n' "$port" >"$CURRENT_DIR/ssh-port"
    public_key=$(cat "$CURRENT_DIR/ssh/id_ed25519.pub")
    cat >"$CURRENT_DIR/meta-data" <<EOF
instance-id: $run_id
local-hostname: manyfw-openrc
dsmode: local
public-keys:
  - $public_key
EOF
    cat >"$CURRENT_DIR/user-data" <<EOF
#cloud-config
users:
  - name: alpine
    lock_passwd: false
    ssh_authorized_keys:
      - $public_key
ssh_pwauth: false
EOF
    cat >"$CURRENT_DIR/network-config" <<'EOF'
version: 1
config:
  - type: physical
    name: eth0
    subnets:
      - type: dhcp
EOF
    PATH="$VM_ROOT/tools/cloud-image-utils/root/usr/bin:$PATH" \
        cloud-localds --network-config "$CURRENT_DIR/network-config" \
            "$CURRENT_DIR/seed.iso" "$CURRENT_DIR/user-data" "$CURRENT_DIR/meta-data"
    qemu-img create -f qcow2 -F qcow2 -b "$IMAGES_DIR/$ALPINE_IMAGE" \
        "$CURRENT_DIR/$MANYFW_VM_DISK_NAME" 8G >"$CURRENT_DIR/qemu-img-create.log"
    local -a qemu_args=(
        qemu-system-x86_64 -machine q35,accel=kvm -cpu max,svm=off
        -m "${MANYFW_VM_MEMORY_MB:-1024}" -smp "${MANYFW_VM_CPUS:-1}"
        -drive "file=$CURRENT_DIR/$MANYFW_VM_DISK_NAME,if=virtio,format=qcow2"
        -drive "file=$CURRENT_DIR/seed.iso,if=virtio,format=raw,readonly=on"
        -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$port-:22"
        -device virtio-net-pci,netdev=net0 -device virtio-rng-pci
        -display none
        -qmp "unix:$CURRENT_DIR/qmp.sock,server=on,wait=off"
        -daemonize -pidfile "$CURRENT_DIR/qemu.pid"
    )
    serial_args
    qemu_args+=( "${SERIAL_ARGS[@]}" )
    printf '%s\n' "${qemu_args[*]}" >"$CURRENT_DIR/qemu.cmdline"
    run_with_kvm_access "${qemu_args[@]}"
    pid=$(cat "$CURRENT_DIR/qemu.pid")
    vm_pid_matches "$pid" || die 'QEMU guest failed KVM/user-mode-network isolation validation'
    # Wait for cloud-init and SSH without opening a host-facing listener.
    for _ in $(seq 1 "$(scaled 60)"); do
        if vm_ssh true >/dev/null 2>&1; then ready=yes; break; fi
        vm_pid_matches "$pid" || { tail -100 "$CURRENT_DIR/serial.log" >&2; die 'Alpine guest exited during boot'; }
        sleep 2
    done
    [[ "$ready" == yes ]] || { tail -100 "$CURRENT_DIR/serial.log" >&2; die 'timed out waiting for Alpine/OpenRC cloud-init'; }
}
