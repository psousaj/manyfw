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
    # Assigned first: a failing substitution in `for` would run nothing and pass.
    names=$(python3 -B "$PLAN" names)
    for one in $names; do
        bash "${BASH_SOURCE[0]}" "$one" || failed=1
    done
    exit "$failed"
fi

platform=$(python3 -B "$PLAN" platform "$shard")
manager=$(python3 -B "$PLAN" manager "$shard")
target=$(python3 -B "$PLAN" target "$shard")
mapfile -t scenarios < <(python3 -B "$PLAN" scenarios "$shard")
((${#scenarios[@]})) || { echo "error: shard $shard names no scenario" >&2; exit 1; }

# Reboots need QMP; the console scenario needs a serial input channel.
export MANYFW_VM_QMP=1 MANYFW_VM_SERIAL_SOCKET=1
[[ " ${scenarios[*]} " != *" lockout_console_hvc_confirm "* ]] || export MANYFW_VM_HVC_SOCKET=1
# A reset guest must not leave a session hanging for the rest of the job.
export MANYFW_VM_SSH_ALIVE_INTERVAL=${MANYFW_VM_SSH_ALIVE_INTERVAL:-15}
PRIV=sudo
if [[ "$platform" == alpine ]]; then
    export MANYFW_VM_DISK_NAME=alpine-openrc-overlay.qcow2
    export MANYFW_GUEST_USER=alpine
    export MANYFW_VM_PRIVILEGE_COMMAND=doas
    PRIV=doas
elif [[ "$platform" == debian ]]; then
    export MANYFW_VM_DISK_NAME=debian-overlay.qcow2
elif [[ "$platform" == alma ]]; then
    export MANYFW_VM_DISK_NAME=alma-overlay.qcow2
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
# shellcheck source=../lib/vps-nat.sh
source "$LIB/vps-nat.sh"
# shellcheck source=../lib/vps-manager.sh
source "$LIB/vps-manager.sh"
# shellcheck source=../lib/vps-fail2ban.sh
source "$LIB/vps-fail2ban.sh"

export MANYFW_VM_SSH_CONNECT_TIMEOUT=${MANYFW_VM_SSH_CONNECT_TIMEOUT:-$(scaled 5)}
export TMPDIR=${TMPDIR:-"$VM_ROOT/tmp"}
mkdir -p -- "$TMPDIR"
check_host_prerequisites
[[ "$platform" != alpine ]] || require_command readelf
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
worktree=$(git -C "$REPO_ROOT" status --porcelain)
[[ -n "$worktree" ]] || candidate_clean=true
binary_sha=

finish() {
    local status=$? teardown=pending
    trap - EXIT
    set +e
    export MANYFW_VM_SSH_CONNECT_TIMEOUT=5
    if [[ -e "$CURRENT_DIR" ]]; then
        cp -- "$CURRENT_DIR/serial.log" "$evidence/serial.log" 2>/dev/null
        if [[ "$platform" == alpine ]]; then
            vm_ssh_bounded 60 sudo sh -c 'cat /var/log/rc.log /var/log/messages; dmesg' \
                >"$evidence/guest-journal.txt" 2>&1
        else
            vm_ssh_bounded 60 sudo journalctl --no-pager >"$evidence/guest-journal.txt" 2>&1
            # What SELinux denied, if anything; gates nothing.
            [[ "$platform" != alma ]] \
                || vm_ssh_bounded 60 sudo ausearch -m avc -ts boot >"$evidence/selinux-denials.txt" 2>&1
        fi
        if bash "$KVM_DIR/vm-down.sh" >"$evidence/vm-down.log" 2>&1 \
            && grep -q 'Stopped and removed disposable guest state.' "$evidence/vm-down.log"; then
            teardown=destroyed
        fi
    fi
    if [[ "$(git -C "$REPO_ROOT" rev-parse HEAD)" != "$candidate_commit" ]] \
        || ! worktree=$(git -C "$REPO_ROOT" status --porcelain) || [[ -n "$worktree" ]]; then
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
        # Captured first: in a pipeline, grep -q ending early fails readelf,
        # and the negation would accept a dynamic binary.
        headers=$(readelf -l "$binary") || die 'readelf cannot read the Alpine binary'
        ! grep -q INTERP <<<"$headers" || die 'the Alpine binary is not static'
    else
        cargo build --manifest-path "$REPO_ROOT/Cargo.toml" --locked --release -p manyfw
        binary="$REPO_ROOT/target/release/manyfw"
    fi
    binary_sha=$(sha256sum "$binary" | awk '{print $1}')
}

provision_ubuntu() {
    case "$manager" in
        docker | docker-nftables) bash "$KVM_DIR/vm-up.sh" ;;
        *)
            start_guest "$run_id"
            vm_apt update
            vm_apt install -y iproute2 iptables nftables python3 screen tmux
            ;;
    esac
    case "$manager" in
        docker)
            vm_ssh sudo docker pull python:3.12-alpine >"$evidence/docker-pull.log"
            ;;
        docker-nftables) provision_docker_nftables ;;
        ufw)
            vm_apt install -y ufw
            vm_ssh sudo ufw allow 22/tcp
            # Accepted by UFW and allowed by no policy (lib/vps-manager.sh).
            vm_ssh sudo ufw allow "$MANAGER_PORT/tcp"
            vm_ssh sudo ufw --force enable
            ;;
        firewalld) provision_firewalld ;;
        iptables-persistent) provision_iptables_persistent ;;
        fail2ban) provision_fail2ban ;;
    esac
}

# The distribution's fail2ban and its sshd jail. Each scenario configures and
# starts it (lib/vps-fail2ban.sh).
provision_fail2ban() {
    vm_apt install -y fail2ban
    vm_ssh sudo systemctl disable --now fail2ban
}

# firewalld, then a boot without the stock image's ordering cycle (see
# disable_cloud_init), which fails provisioning if one is left.
provision_firewalld() {
    vm_apt install -y firewalld
    vm_ssh sudo firewall-offline-cmd --zone=public --add-service=ssh
    vm_ssh sudo firewall-offline-cmd --zone=public --add-port="$MANAGER_PORT/tcp"
    vm_ssh sudo systemctl enable --now firewalld
    disable_cloud_init
    reboot_guest
    boot_journal "$evidence/settled-boot-journal.txt"
    expect_no_ordering_cycle "$evidence/settled-boot-journal.txt"
    groot systemctl is-active --quiet firewalld.service \
        || die 'firewalld did not start on the boot with cloud-init disabled'
    record_systemd_state "$evidence/settled"
}

provision_docker_nftables() {
    vm_ssh sudo docker pull python:3.12-alpine >"$evidence/docker-pull.log"
    switch_docker_to_nftables "$evidence/docker-firewall-backend.txt"
}

# netfilter-persistent with saved rules: two ACCEPTs and a DROP of
# DROPPED_PORT under the ACCEPT policy. Its package makes iptables.service
# and ip6tables.service aliases of its own unit (symlinks in
# /etc/systemd/system), so the three names the restore is ordered after would
# be one unit. Harness units replace the two aliases, as distributions that
# ship them as units of their own would: each is timed by itself. The symlinks
# are removed first, since writing through one overwrites the packaged unit.
# All three are slow on purpose, so that a restore not ordered after them
# would finish first.
provision_iptables_persistent() {
    vm_apt install -y iptables-persistent
    vm_ssh sudo sh -c 'set -e
iptables -A INPUT -p tcp --dport 18097 -j ACCEPT
iptables -A INPUT -p tcp --dport '"$MANAGER_PORT"' -j ACCEPT
iptables -A INPUT -p tcp --dport '"$DROPPED_PORT"' -j DROP
netfilter-persistent save
mkdir -p /etc/systemd/system/netfilter-persistent.service.d
printf "%s\n" "[Service]" "ExecStartPre=/bin/sleep 3" >/etc/systemd/system/netfilter-persistent.service.d/mfw-vps.conf
for name in iptables ip6tables; do
    unit=/etc/systemd/system/$name.service
    [ ! -L "$unit" ] || rm "$unit"
    printf "%s\n" "[Unit]" "Description=Harness stand-in for $name.service" "DefaultDependencies=no" \
        "After=local-fs.target" "Wants=network-pre.target" "Before=network-pre.target" \
        "[Service]" "Type=oneshot" "RemainAfterExit=yes" "ExecStartPre=/bin/sleep 3" "ExecStart=/bin/true" \
        "[Install]" "WantedBy=multi-user.target" >"$unit"
done
systemctl daemon-reload
systemctl enable --now iptables.service ip6tables.service
# Enabled by its package, and enabling it again would recreate the aliases.
# Restarted, it loads the saved rules as a boot does.
systemctl restart netfilter-persistent.service
if grep -q "Harness stand-in" /usr/lib/systemd/system/netfilter-persistent.service; then exit 1; fi
for name in netfilter-persistent iptables ip6tables; do
    systemctl is-active --quiet $name.service
done'
}

# Debian 13 with Docker Engine from Docker's repository.
provision_debian() {
    start_debian_guest "$run_id"
    vm_apt update
    vm_apt install -y ca-certificates curl iproute2 iptables nftables procps python3
    vm_ssh sudo sh -c 'set -e
install -m 0755 -d /etc/apt/keyrings
curl -fsSL --retry 3 https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
. /etc/os-release
printf "deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian %s stable\n" \
    "$(dpkg --print-architecture)" "$VERSION_CODENAME" >/etc/apt/sources.list.d/docker.list'
    vm_apt update
    vm_apt install -y docker-ce docker-ce-cli containerd.io
    vm_ssh sudo systemctl enable --now docker
    vm_ssh sudo docker pull python:3.12-alpine >"$evidence/docker-pull.log"
}

provision_alpine() {
    start_alpine_guest "$run_id"
    vm_ssh sudo apk add --no-cache bash dropbear iproute2 nftables openssh procps python3 tmux
    vm_ssh sudo sh -c 'printf "%s\n" "rc_logger=\"YES\"" >>/etc/rc.conf'
    # Nft-only on purpose (ADR-0007 D9: a frontend that is not installed limits
    # nothing): the shard proves ManyFW works with no iptables at all.
    vm_ssh sh -c 'PATH=/usr/sbin:/usr/bin:/sbin:/bin
for tool in iptables-save ip6tables-save; do
    if command -v "$tool" >/dev/null; then echo "$tool: present"; exit 1; fi
    echo "$tool: absent"
done' >"$evidence/iptables-frontends.txt" \
        || die 'the Alpine guest has an iptables frontend, so the shard would not exercise the nft-only case'
}

# AlmaLinux 10 with SELinux enforcing and the distribution's own
# iptables.service and ip6tables.service (iptables-nft-services). Their saved
# rules are the `persistent` shard's: two ACCEPT/DROP rules under an ACCEPT
# policy and none for IPv6, in place of the package's catch-all REJECT. A
# drop-in slows both units, so that a restore not ordered after them would
# finish first.
provision_alma() {
    start_alma_guest "$run_id"
    vm_ssh sudo dnf install -y iptables-nft-services iproute nftables python3
    # iptables' kernel modules come with a newer kernel than the image runs: until
    # a boot into it both units fail to load their rules.
    reboot_guest
    vm_ssh uname -r >"$evidence/guest-kernel.txt"
    [[ "$(vm_ssh /usr/sbin/getenforce)" == Enforcing ]] \
        || die 'SELinux is not enforcing on the AlmaLinux guest'
    vm_ssh sudo sh -c 'set -e
if systemctl cat firewalld.service >/dev/null 2>&1; then systemctl disable --now firewalld; fi
systemctl enable --now iptables.service ip6tables.service
iptables -F
ip6tables -F
iptables -A INPUT -p tcp --dport '"$MANAGER_PORT"' -j ACCEPT
iptables -A INPUT -p tcp --dport '"$DROPPED_PORT"' -j DROP
iptables-save >/etc/sysconfig/iptables
ip6tables-save >/etc/sysconfig/ip6tables
for name in iptables ip6tables; do
    mkdir -p /etc/systemd/system/$name.service.d
    printf "%s\n" "[Service]" "ExecStartPre=/bin/sleep 3" >/etc/systemd/system/$name.service.d/mfw-vps.conf
done
systemctl daemon-reload
systemctl restart iptables.service ip6tables.service
for name in iptables ip6tables; do
    systemctl is-active --quiet $name.service
    [ "$(systemctl show --value -p FragmentPath $name.service)" = /usr/lib/systemd/system/$name.service ]
done'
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
	# A confirmed dnat of the harness's SSH needs its address at every boot.
	[ ! -e /etc/mfw-vps/dnat-address ] || sh /usr/local/lib/mfw-vps/vps-boot-state.sh net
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
# from the provisioned guest. Best effort, logged in the scenario's cleanup.log.
# A stray apply or confirm is killed before the nft shim goes, so that one
# blocked in it cannot resume; the guest script must not spell either command
# out, or pkill would match its own shell.
cleanup_scenario() (
    set +e
    scenario_dir=
    export MANYFW_VM_SSH_CONNECT_TIMEOUT=5
    ssh_options
    [[ -S "$CURRENT_DIR/cm" ]] \
        && ssh -o "ControlPath=$CURRENT_DIR/cm" "${SSH_OPTIONS[@]}" -O exit "$GUEST_USER@127.0.0.1"
    rm -f -- "$CURRENT_DIR/cm" "$CURRENT_DIR/console-password"
    wait_ssh || { echo 'cleanup: the guest is unreachable; nothing was cleaned'; return 0; }
    groot sh -c 'pkill -KILL -f "manyfw [a]pply"
pkill -KILL -f "manyfw [c]onfirm"
rm -f /usr/local/sbin/nft /run/mfw-vps/fault /run/mfw-vps/hung /etc/mfw-vps/pad /etc/sudoers.d/mfw-vps-use-pty
tmux -L mfw-vps kill-server >/dev/null 2>&1
[ ! -s /run/mfw-vps/sshd.pid ] || kill "$(cat /run/mfw-vps/sshd.pid)" 2>/dev/null
rm -f /run/mfw-vps/sshd.pid
pkill -f "dnsmasq[.]mfw-vps"
pkill -f "dhclient6-mfw[.]leases"
ip netns delete vpsdhcp 2>/dev/null
ip link delete mfw-dh0 2>/dev/null
rm -f /var/lib/dhcp/dhclient6*mfw* /var/lib/misc/dnsmasq*mfw-vps* /run/dnsmasq-mfw-vps.pid /run/dhclient6-mfw.pid
screen -S mfw-vps -X quit >/dev/null 2>&1
pkill -f "vps-listen(-dual)?[.]py"
ip -n vpsclient -6 address delete 2001:db8:77::3/64 dev mfw-vps0p 2>/dev/null
[ -e /etc/mfw-vps/dnat-address ] || ip link delete mfw-addr 2>/dev/null
ip netns delete vpsv1 2>/dev/null
ip link delete mfw-v1 2>/dev/null
for link in /sys/class/net/mfw-pad*; do [ ! -e "$link" ] || ip link delete "${link##*/}"; done
ip link delete mfw-encap 2>/dev/null
ip link delete br-0000feed 2>/dev/null
/usr/sbin/nft delete table ip vps_dnat 2>/dev/null
/usr/sbin/nft delete table inet vps_encap 2>/dev/null
/usr/sbin/nft delete table inet vps_timeout 2>/dev/null
/usr/sbin/nft delete table inet vps_accept 2>/dev/null
if [ -e /etc/sysctl.d/99-mfw-vps-nat.conf ]; then
    rm -f /etc/sysctl.d/99-mfw-vps-nat.conf
    sysctl -qw net.ipv4.ip_forward=0
fi
if [ -e /run/mfw-vps/console.sh ]; then
    rm -f /run/mfw-vps/console.sh
    passwd -l root >/dev/null
    systemctl restart getty@tty1.service
    systemctl stop serial-getty@hvc0.service
fi
if [ -e /etc/mfw-vps/shadow-deny ]; then
    ufw delete deny from 203.0.113.9
    rm -f /etc/mfw-vps/shadow-deny
fi
if [ -e /etc/mfw-vps/f2b.nft ]; then
    rm -f /etc/mfw-vps/f2b.nft
    /usr/sbin/nft delete table inet f2b-table 2>/dev/null
fi
rm -f /tmp/mfw-vps-f2b.nft
if [ -e /etc/fail2ban/jail.d/zz-mfw-vps.conf ]; then
    systemctl disable --now fail2ban
    rm -f /etc/fail2ban/jail.d/zz-mfw-vps.conf /var/lib/fail2ban/fail2ban.sqlite3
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
if [ -e /etc/mfw-vps/docker-daemon.json.saved ]; then
    python3 -I /usr/local/lib/mfw-vps/vps-live-restore.py off
    systemctl reset-failed docker.service docker.socket
    systemctl restart docker.service
fi
sh /usr/local/lib/mfw-vps/vps-boot-state.sh foreign'
    # Status 3: the guest is not clean, and no later scenario can be trusted.
    if groot test -e "$SSH_SOCKET_MARKER"; then
        ssh_socket_restore && wait_ssh || exit 3
    fi
    if groot test -e /etc/mfw-vps/dnat-address; then
        release_dnat_address || exit 3
    fi
    if groot test -e /etc/mfw-vps/iptables; then
        remove_harness_xtables || exit 3
    fi
    # SSH allowed before UFW is enabled again.
    if groot test -e /etc/mfw-vps/ufw-disabled; then
        groot sh -c 'ufw allow 22/tcp && ufw --force enable && rm -f /etc/mfw-vps/ufw-disabled' || exit 3
    fi
    if groot test -e /etc/mfw-vps/unread-rule; then
        groot sh "$G/vps-unread-rule.sh" remove || exit 3
    fi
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
    # Before the cleanup changes the network.
    [[ "$result" != Failed ]] \
        || capture_network "$directory/network" >"$directory/network-capture.log" 2>&1 || true
    status=0
    cleanup_scenario >"$directory/cleanup.log" 2>&1 || status=$?
    if ((status == 3)); then
        tail -n 40 "$directory/cleanup.log"
        die "the guest is not clean after $name (see its cleanup.log); the remaining scenarios did not run"
    fi
}

build_candidate
"provision_$platform"
# vm_ssh quotes a multi-line argument as $'...', which the guest's login shell
# must decode; the guest scripts would otherwise arrive garbled.
[[ "$(vm_ssh printf %s $'a\nb')" == $'a\nb' ]] \
    || die "the guest's login shell does not decode the quoting vm_ssh uses for multi-line arguments"
install_candidate
install_boot_state
capture_network "$evidence/network-provisioned" || true
# The product needs no guest marker: remove the harness's own.
groot rm -f /etc/manyfw-disposable-vm
groot sh -c '[ ! -e /etc/manyfw-disposable-vm ]' || die 'the guest marker is still present'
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
