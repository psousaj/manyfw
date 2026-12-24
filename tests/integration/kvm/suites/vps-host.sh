#!/usr/bin/env bash
# VPS-like KVM evidence for host enforcement (#69, ADR-0007 6): a cloud image
# with cloud-init, one NIC and SSH-only management, ManyFW installed as an
# operator installs it, and no guest marker.
#
# Usage: vps-host.sh [shard|all]
# Each shard (lib/vps_host_shards.py) creates its own disposable guest, runs
# its scenarios, destroys the guest and writes its evidence; `all` runs the
# shards one after another. Every scenario leaves one record. A failed scenario
# does not stop the others. Run through run-suite.sh, never against a real
# host: every change is made inside the guest, over SSH or its serial console.
set -euo pipefail

SUITE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
LIB=$(cd -- "$SUITE_DIR/../lib" && pwd)
PLAN="$LIB/vps_host_shards.py"
EVIDENCE_TOOL="$LIB/vps_evidence.py"
shard=${1:-${MANYFW_VPS_SHARD:-all}}

if [[ "$shard" == all ]]; then
    failed=0
    for one in $(python3 -B "$PLAN" names); do
        bash "${BASH_SOURCE[0]}" "$one" || failed=1
    done
    exit "$failed"
fi

platform=$(python3 -B "$PLAN" platform "$shard")
manager=$(python3 -B "$PLAN" manager "$shard")
target=$(python3 -B "$PLAN" target "$shard")
mapfile -t scenarios < <(python3 -B "$PLAN" scenarios "$shard")

# Reboots need QMP; the console scenario needs a serial input channel.
export MANYFW_VM_QMP=1 MANYFW_VM_SERIAL_SOCKET=1
PRIV=sudo
if [[ "$platform" == alpine ]]; then
    export MANYFW_VM_DISK_NAME=alpine-openrc-overlay.qcow2
    export MANYFW_GUEST_USER=alpine
    export MANYFW_VM_PRIVILEGE_COMMAND=doas
    PRIV=doas
fi
# shellcheck source=../lib/vm-lib.sh
source "$LIB/vm-lib.sh"
# shellcheck source=../lib/vps-common.sh
source "$LIB/vps-common.sh"
# shellcheck source=../lib/vps-lockout.sh
source "$LIB/vps-lockout.sh"
# shellcheck source=../lib/vps-boot.sh
source "$LIB/vps-boot.sh"
# shellcheck source=../lib/vps-docker.sh
source "$LIB/vps-docker.sh"

export MANYFW_VM_SSH_CONNECT_TIMEOUT=${MANYFW_VM_SSH_CONNECT_TIMEOUT:-$(scaled 5)}
export TMPDIR=${TMPDIR:-"$VM_ROOT/tmp"}
mkdir -p -- "$TMPDIR"
check_host_prerequisites
[[ ! -e "$CURRENT_DIR" ]] || die "guest state exists at $CURRENT_DIR; run vm-down.sh first"
for name in "${scenarios[@]}"; do
    declare -F "scenario_$name" >/dev/null || die "the plan names an unknown scenario: $name"
done

run_id="mfw-vps-$shard-$(date -u +%Y%m%dT%H%M%SZ)-$$"
evidence="$EVIDENCE_ROOT/vps-host-$shard-$run_id"
mkdir -m 0700 -p -- "$evidence/scenarios"
for name in "${scenarios[@]}"; do
    python3 -B "$EVIDENCE_TOOL" start "$evidence" "$name"
done
candidate_commit=$(git -C "$REPO_ROOT" rev-parse HEAD)
candidate_clean=false
[[ -n "$(git -C "$REPO_ROOT" status --porcelain)" ]] || candidate_clean=true
binary_sha=

finish() {
    local status=$? teardown=pending
    trap - EXIT
    set +e
    export MANYFW_VM_SSH_CONNECT_TIMEOUT=5
    if [[ -e "$CURRENT_DIR" ]]; then
        cp -- "$CURRENT_DIR/serial.log" "$evidence/serial.log" 2>/dev/null
        if [[ "$platform" == ubuntu ]]; then
            vm_ssh_bounded 60 sudo journalctl --no-pager >"$evidence/guest-journal.txt" 2>&1
        fi
        if bash "$KVM_DIR/vm-down.sh" >"$evidence/vm-down.log" 2>&1 \
            && grep -q 'Stopped and removed disposable guest state.' "$evidence/vm-down.log"; then
            teardown=destroyed
        fi
    fi
    if [[ "$(git -C "$REPO_ROOT" rev-parse HEAD)" != "$candidate_commit" \
        || -n "$(git -C "$REPO_ROOT" status --porcelain)" ]]; then
        candidate_clean=false
    fi
    python3 -B "$EVIDENCE_TOOL" gate "$evidence" "$shard" "$candidate_commit" \
        "$candidate_clean" "$binary_sha" "$teardown" || status=1
    [[ "$teardown" == destroyed ]] || status=1
    printf 'VPS host shard %s: evidence in %s (status %s)\n' "$shard" "$evidence" "$status"
    exit "$status"
}
trap finish EXIT

build_candidate() {
    if [[ "$platform" == alpine ]]; then
        cargo build --manifest-path "$REPO_ROOT/Cargo.toml" --locked --release \
            --target "$target" -p manyfw
        binary="$REPO_ROOT/target/$target/release/manyfw"
        ! readelf -l "$binary" | grep -q INTERP || die 'the Alpine binary is not static'
    else
        cargo build --manifest-path "$REPO_ROOT/Cargo.toml" --locked --release -p manyfw
        binary="$REPO_ROOT/target/release/manyfw"
    fi
    binary_sha=$(sha256sum "$binary" | awk '{print $1}')
}

provision_ubuntu() {
    if [[ "$manager" == docker ]]; then
        bash "$KVM_DIR/vm-up.sh"
    else
        start_guest "$run_id"
        vm_apt update
        vm_apt install -y iproute2 iptables nftables python3 tmux
    fi
    case "$manager" in
        docker)
            vm_ssh sudo docker pull python:3.12-alpine >"$evidence/docker-pull.log"
            ;;
        ufw)
            vm_apt install -y ufw
            vm_ssh sudo ufw allow 22/tcp
            vm_ssh sudo ufw --force enable
            ;;
        firewalld)
            vm_apt install -y firewalld
            vm_ssh sudo firewall-offline-cmd --zone=public --add-service=ssh
            vm_ssh sudo systemctl enable --now firewalld
            ;;
    esac
}

provision_alpine() {
    start_alpine_guest "$run_id"
    vm_ssh sudo apk add --no-cache bash dropbear iproute2 nftables openssh procps python3 tmux
    vm_ssh sudo sh -c 'printf "%s\n" "rc_logger=\"YES\"" >>/etc/rc.conf'
}

# The binary as an operator installs it, the harness helpers, the second SSH
# key, and the state that must be there again after every boot.
install_candidate() {
    local file
    vm_scp_to "$binary" /tmp/manyfw
    groot install -m 0755 -o root -g root /tmp/manyfw /usr/bin/manyfw
    groot sha256sum /usr/bin/manyfw >"$evidence/installed-binary.sha256"
    [[ "$(awk '{print $1}' "$evidence/installed-binary.sha256")" == "$binary_sha" ]] \
        || die 'the installed binary is not the built candidate'
    groot mkdir -p "$G" /etc/mfw-vps
    for file in "$KVM_DIR"/guest/vps-* "$LIB/rule-window.py" "$LIB/wait-transaction.py"; do
        vm_scp_to "$file" "/tmp/${file##*/}"
        groot install -m 0755 "/tmp/${file##*/}" "$G/${file##*/}"
    done
    groot sh -c "u=$GUEST_USER
install -d -m 0700 -o \$u /home/\$u/.ssh
ssh-keygen -q -t ed25519 -N '' -f /home/\$u/.ssh/mfw-vps
cat /home/\$u/.ssh/mfw-vps.pub >>/home/\$u/.ssh/authorized_keys
chown \$u /home/\$u/.ssh/mfw-vps /home/\$u/.ssh/mfw-vps.pub /home/\$u/.ssh/authorized_keys"
}

install_boot_state() {
    if [[ "$platform" == alpine ]]; then
        groot sh -c 'cat >/etc/init.d/mfw-vps-foreign' <<'GUEST'
#!/sbin/openrc-run
description="Harness: foreign firewall state for the VPS suite"
depend() {
	need localmount
	after modules
	before manyfw-restore net
}
start() {
	ebegin "Loading the harness foreign table"
	sh /usr/local/lib/mfw-vps/vps-boot-state.sh foreign
	eend $?
}
GUEST
        groot sh -c 'chmod 0755 /etc/init.d/mfw-vps-foreign
rc-update add mfw-vps-foreign boot && rc-service mfw-vps-foreign start'
        return
    fi
    groot sh -c 'for kind in foreign net; do
    case $kind in
        foreign) after=nftables.service; before="manyfw-restore.service network-pre.target" ;;
        net) after=; before="docker.service network-pre.target" ;;
    esac
    cat >/etc/systemd/system/mfw-vps-$kind.service <<UNIT
[Unit]
Description=Harness: VPS suite $kind state
DefaultDependencies=no
After=local-fs.target systemd-modules-load.service $after
Before=$before
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh /usr/local/lib/mfw-vps/vps-boot-state.sh $kind

[Install]
WantedBy=multi-user.target
UNIT
done
systemctl daemon-reload
systemctl enable --now mfw-vps-foreign.service mfw-vps-net.service'
}

# Undoes what a scenario changed outside ManyFW, so that the next one starts
# from the provisioned guest. Best effort.
cleanup_scenario() (
    set +e
    scenario_dir=
    export MANYFW_VM_SSH_CONNECT_TIMEOUT=5
    ssh_options
    [[ -S "$CURRENT_DIR/cm" ]] \
        && ssh -o "ControlPath=$CURRENT_DIR/cm" "${SSH_OPTIONS[@]}" -O exit "$GUEST_USER@127.0.0.1"
    wait_ssh || return 0
    groot sh -c 'rm -f /usr/local/sbin/nft /run/mfw-vps/fault /etc/mfw-vps/pad /etc/sudoers.d/mfw-vps-use-pty
ip link delete mfw-addr 2>/dev/null
ip link delete mfw-pad 2>/dev/null
if [ -e /etc/mfw-vps/iptables ]; then
    rm -f /etc/mfw-vps/iptables
    iptables -D INPUT -p tcp --dport 18099 -j ACCEPT
    iptables-legacy -D INPUT -p tcp --dport 18098 -j ACCEPT
fi
if [ -e /etc/nftables.conf.vps-orig ]; then
    systemctl disable nftables.service
    mv /etc/nftables.conf.vps-orig /etc/nftables.conf
    /usr/sbin/nft delete table inet vps_nftables_service 2>/dev/null
    /usr/sbin/nft list table inet manyfw 2>/dev/null | grep -q "chain vps_foreign" \
        && /usr/sbin/nft delete table inet manyfw
fi
ip netns list 2>/dev/null | grep -q "^vpsdrop" && {
    kill "$(cat /run/mfw-vps/dropbear.pid)"
    ip netns delete vpsdrop
    ip link delete mfw-drop 2>/dev/null
}
sh /usr/local/lib/mfw-vps/vps-boot-state.sh foreign'
)

run_scenario() {
    local name=$1 status result
    local directory="$evidence/scenarios/$name"
    mkdir -p -- "$directory"
    printf 'scenario %s\n' "$name"
    set +e
    (
        set -euo pipefail
        set -E
        scenario_dir=$directory
        trap 'printf "line %s: %s\n" "$LINENO" "$BASH_COMMAND" >>"$scenario_dir/failure.txt"' ERR
        "scenario_$name"
        foreign_end
    ) >"$directory/scenario.log" 2>&1
    status=$?
    set -e
    result=$(python3 -B "$EVIDENCE_TOOL" finish "$evidence" "$name" "$status")
    printf 'scenario %s: %s\n' "$name" "$result"
    [[ "$result" == Passed ]] || tail -n 40 "$directory/scenario.log"
    cleanup_scenario >"$directory/cleanup.log" 2>&1 || true
}

build_candidate
"provision_$platform"
install_candidate
install_boot_state
# The product needs no guest marker: remove the harness's own.
groot rm -f /etc/manyfw-disposable-vm
! groot test -e /etc/manyfw-disposable-vm || die 'the guest marker is still present'
ssh_source=$(vm_ssh sh -c 'printf "%s\n" "$SSH_CONNECTION"' | awk 'NR == 1 {print $1}')
[[ -n "$ssh_source" ]] || die 'cannot determine the SSH peer of the guest'
{
    printf 'shard=%s\nplatform=%s\nmanager=%s\ncandidate_commit=%s\nbinary_sha256=%s\n' \
        "$shard" "$platform" "$manager" "$candidate_commit" "$binary_sha"
    printf 'ssh_source=%s\nguest_marker=absent\n' "$ssh_source"
    vm_ssh uname -r
    vm_ssh cat /etc/os-release
    groot /usr/sbin/nft --version
} >"$evidence/metadata.txt"

for name in "${scenarios[@]}"; do
    if ! wait_ssh; then
        # One power cycle: an unconfirmed change expires at boot.
        python3 -B "$KVM_DIR/lib/qmp-reset.py" "$CURRENT_DIR/qmp.sock" >>"$evidence/qmp-reset.log" || true
        wait_ssh || die "the guest is unreachable before $name; the remaining scenarios did not run"
    fi
    run_scenario "$name"
done
