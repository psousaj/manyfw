# shellcheck shell=bash
# Remote-management lockout scenarios of suites/vps-host.sh (#67, ADR-0007 2).
# Each function is one evidence record; see lib/vps_host_shards.py for which
# guest runs it. Apply timeouts are part of the scenarios and are not scaled.

LOCKOUT_OLD='was already open when the change was applied'

scenario_lockout_confirm_new_connection() {
    reset_manyfw
    foreign_begin
    policy_allow | stage_policy allow
    apply_policy apply allow 90
    [[ "$(json_get "$scenario_dir/apply-apply.json" management.check)" == new_connection_accepted ]] \
        || die 'Apply did not judge that a new connection is accepted'
    ok 'one-step apply -f judged a new management connection accepted'
    expect_state "$APPLY_ID" confirmation
    confirm_new confirm
    expect_confirmed confirm
    ok 'confirm from a new SSH connection was accepted'
    groot /usr/sbin/nft list table inet manyfw >"$scenario_dir/confirmed.nft"
    ok 'the confirmed table is in force and SSH still works'
}

# The report names the harness's own socket although Apply ran under sudo,
# whose environment reset drops SSH_CONNECTION.
scenario_lockout_management_detected_through_sudo() {
    local connection client local_address
    reset_manyfw
    foreign_begin
    policy_allow | stage_policy allow
    connection=$(vm_ssh sh -c 'printf "%s\n" "$SSH_CONNECTION"; "$0" env "MFW_PRIV=$0" "MFW_USER=$1" /usr/local/lib/mfw-vps/vps-session.sh apply /var/tmp/vps-allow.toml 90' \
        "$PRIV" "$GUEST_USER")
    expect_applied apply
    client=$(awk 'NR == 1 {print $1 ":" $2}' <<<"$connection")
    local_address=$(awk 'NR == 1 {print $3 ":" $4}' <<<"$connection")
    [[ "$(json_get "$scenario_dir/apply-apply.json" management.connections.0.client)" == "$client" ]] \
        || die "Apply did not find the connection it runs over ($client)"
    [[ "$(json_get "$scenario_dir/apply-apply.json" management.connections.0.local)" == "$local_address" ]] \
        || die "Apply reports another local end than $local_address"
    ok "the SSH connection $client -> $local_address was detected through $PRIV"
    note "sshd activation: $(vm_ssh sh -c 'systemctl is-active ssh.socket ssh.service 2>/dev/null | tr "\n" " "; true')"
    confirm_new confirm
    expect_confirmed confirm
    ok 'confirm from a new SSH connection was accepted'
}

scenario_lockout_confirm_same_session_refused() {
    reset_manyfw
    foreign_begin
    policy_allow | stage_policy allow
    session same allow 45
    expect_refused_then_rolled_back same "$LOCKOUT_OLD"
}

# A master opened before Apply carries the confirm: same TCP connection.
scenario_lockout_confirm_controlmaster_refused() {
    local control="$CURRENT_DIR/cm" remote
    reset_manyfw
    foreign_begin
    policy_allow | stage_policy allow
    ssh_options
    ssh -o ControlMaster=yes -o "ControlPath=$control" -o ControlPersist=300 \
        "${SSH_OPTIONS[@]}" "$GUEST_USER@127.0.0.1" 'printf "%s\n" "$SSH_CONNECTION"' \
        >"$scenario_dir/master-connection.txt"
    apply_policy apply allow 60
    printf -v remote '%q ' "$PRIV" "$G/vps-session.sh" confirm
    ssh -o "ControlPath=$control" "${SSH_OPTIONS[@]}" "$GUEST_USER@127.0.0.1" \
        "printf '%s\\n' \"\$SSH_CONNECTION\"; $remote" >"$scenario_dir/multiplexed-connection.txt"
    cmp -s "$scenario_dir/master-connection.txt" "$scenario_dir/multiplexed-connection.txt" \
        || die 'the confirm did not run over the ControlMaster connection'
    ok 'confirm ran over the ControlMaster connection opened before Apply'
    fetch_session multiplexed
    expect_refused_confirm multiplexed "$LOCKOUT_OLD"
    expect_state "$APPLY_ID" confirmation
    ok 'confirm through the ControlMaster was refused and left the transaction pending'
    confirm_new confirm
    expect_confirmed confirm
    ok 'a new connection then confirmed'
}

scenario_lockout_confirm_tmux_refused() {
    reset_manyfw
    foreign_begin
    policy_allow | stage_policy allow
    session tmux allow 45
    expect_refused_then_rolled_back tmux 'no connection this command runs over was found'
}

# screen's server detaches like tmux's: the confirm has no inbound socket
# among its ancestors.
scenario_lockout_confirm_screen_refused() {
    reset_manyfw
    foreign_begin
    policy_allow | stage_policy allow
    session screen allow 45
    expect_refused_then_rolled_back screen 'no connection this command runs over was found'
}

scenario_lockout_confirm_local_hop_refused() {
    reset_manyfw
    foreign_begin
    policy_allow | stage_policy allow
    session hop allow 45
    expect_refused_then_rolled_back hop 'a local hop'
}

scenario_lockout_plan_cut_refused() {
    confirm_baseline
    foreign_begin
    policy_cut | stage_policy cut
    ruleset_bytes "$scenario_dir/ruleset-before.nft"
    records_listing "$scenario_dir/records-before.txt"
    session apply cut 60
    fetch_session cut
    [[ "$(session_rc cut apply)" =~ ^[1-9][0-9]*$ ]] || die 'a plan that cuts SSH was applied'
    expect_diagnostic "$scenario_dir/cut-apply.err" 'management path:'
    expect_diagnostic "$scenario_dir/cut-apply.err" 'Nothing was changed'
    ok 'a plan dropping the management path was refused'
    ruleset_bytes "$scenario_dir/ruleset-after.nft"
    cmp -s "$scenario_dir/ruleset-before.nft" "$scenario_dir/ruleset-after.nft" \
        || die 'the refused Apply changed the ruleset'
    ok 'the ruleset is byte-identical'
    records_listing "$scenario_dir/records-after.txt"
    cmp -s "$scenario_dir/records-before.txt" "$scenario_dir/records-after.txt" \
        || die 'the refused Apply left a transaction or arm record'
    ok 'no transaction record or recovery arm was written'
}

# The override applies; the old session still cannot confirm, and a new
# connection from a source the plan allows can.
scenario_lockout_override_old_session_refused() {
    reset_manyfw
    foreign_begin
    {
        policy_cut
        policy_rule vps-alternative cidr:2001:db8:77::2/128 host:self 22 allow 6
    } | stage_policy override
    session override override 90 --allow-management-change
    wait_ssh || die 'SSH did not come back after the alternative source removed the table'
    expect_applied override
    [[ "$(json_get "$scenario_dir/override-apply.json" management.check)" == overridden ]] \
        || die 'Apply does not report the override'
    ok '--allow-management-change applied a plan that cuts this session'
    expect_refused_confirm override "$LOCKOUT_OLD" old
    ok 'the old session still cannot confirm'
    [[ "$(cat "$scenario_dir/override-confirm.rc" 2>/dev/null)" == 0 ]] \
        || die "the allowed alternative source could not confirm: $(cat "$scenario_dir/override-alternative.log")"
    expect_state "$APPLY_ID" confirmed
    ok 'a new connection from the allowed alternative source confirmed'
}

scenario_lockout_console_over_ssh_refused() {
    local needle='--console is only for the physical or serial console'
    reset_manyfw
    foreign_begin
    policy_allow | stage_policy allow
    session console allow 90
    expect_applied console
    expect_refused_confirm console "$needle"
    ok 'confirm --console from the applying SSH session was refused'
    confirm_new newconsole --console
    expect_refused_confirm newconsole "$needle"
    ok 'confirm --console from a new SSH connection was refused'
    expect_state "$APPLY_ID" confirmation
    confirm_new confirm
    expect_confirmed confirm
    ok 'a plain confirm from a new connection was accepted'
}

# The operator's console session, run as root on a real console device: first
# `confirm --console` under sudo's use_pty (a pseudo-terminal: refused), then
# as root directly (accepted). It leaves old.* and confirm.* in the session.
stage_console_script() {
    groot sh -c 'mkdir -p /run/mfw-vps && cat >/run/mfw-vps/console.sh' <<'GUEST'
d=/run/mfw-vps/session
id=$(cat "$d/id")
tty >"$d/console.tty"
printf 'Defaults use_pty\n' >/etc/sudoers.d/mfw-vps-use-pty
chmod 0440 /etc/sudoers.d/mfw-vps-use-pty
sudo manyfw confirm "$id" --console <"$d/token" >"$d/old.out" 2>"$d/old.err"
echo $? >"$d/old.rc"
rm -f /etc/sudoers.d/mfw-vps-use-pty
manyfw confirm "$id" --console <"$d/token" >"$d/confirm.out" 2>"$d/confirm.err"
rc=$?
echo "$rc" >"$d/confirm.rc"
exit "$rc"
GUEST
}

# Gives root a random password, kept in the guest state directory only.
set_console_password() {
    local password
    password=$(python3 -c 'import secrets; print(secrets.token_hex(12))')
    (umask 077 && printf '%s\n' "$password" >"$CURRENT_DIR/console-password")
    printf 'root:%s\n' "$password" | groot chpasswd
}

# expect_console_confirmed DEVICE, after the console script ran.
expect_console_confirmed() {
    local device=$1
    fetch_session console
    note "console terminal: $(groot cat "$SESSION/console.tty")"
    [[ "$(groot cat "$SESSION/console.tty")" == "$device" ]] || die "the login was not on $device"
    expect_refused_confirm console 'controlling terminal that is a console device' old
    ok "confirm --console under sudo use_pty on $device was refused"
    [[ "$(session_rc console confirm)" == 0 ]] \
        || die "confirm --console was refused on $device: $(tail -1 "$scenario_dir/console-confirm.err")"
    wait_state confirmed 15 "$APPLY_ID"
    ok "confirm --console as root on $device was accepted"
}

# serial_console_confirm SOCKET DEVICE: a getty behind a QEMU chardev socket.
serial_console_confirm() {
    local socket=$1 device=$2
    set_console_password
    stage_console_script
    policy_allow | stage_policy allow
    apply_policy apply allow 240
    python3 -B "$KVM_DIR/lib/serial-console.py" "$socket" \
        "$CURRENT_DIR/console-password" /run/mfw-vps/console.sh "$(scaled 30)" \
        >"$scenario_dir/console-transcript.log" || note "console script exit status $?"
    expect_console_confirmed "$device"
}

# Drives the real serial console (QEMU chardev socket): the ttyS0 getty, root
# login once it has a password, and `Defaults use_pty` giving sudo's command a
# pseudo-terminal.
scenario_lockout_console_serial_confirm() {
    [[ -S "$CURRENT_DIR/serial.sock" ]] || die 'the guest has no serial input channel'
    reset_manyfw
    foreign_begin
    serial_console_confirm "$CURRENT_DIR/serial.sock" /dev/ttyS0
    ok 'the serial console confirmed'
}

# The virtio console (/dev/hvc0), which the suite adds to this shard's guest:
# the image's virtio_console driver and a getty started on hvc0.
scenario_lockout_console_hvc_confirm() {
    [[ -S "$CURRENT_DIR/hvc.sock" ]] || die 'the guest has no virtio console socket'
    groot test -c /dev/hvc0 || die 'the guest has no /dev/hvc0: no virtio_console driver or device'
    reset_manyfw
    foreign_begin
    groot systemctl start serial-getty@hvc0.service
    serial_console_confirm "$CURRENT_DIR/hvc.sock" /dev/hvc0
    ok 'the virtio console confirmed'
}

# --- tty1: the VGA console, typed on through the VM's keyboard ---------------

tty1_runs() {
    local commands
    commands=$(groot ps -t tty1 -o comm=) || return 1
    grep -qx "$1" <<<"$commands"
}
# The text comes from stdin so that the password is in no argument list.
type_tty1() { python3 -B "$KVM_DIR/lib/qmp-type.py" "$CURRENT_DIR/qmp.sock"; }
tty1_diagnostics() {
    groot ps -t tty1 -o pid,comm,args >"$scenario_dir/tty1-processes.txt" 2>&1 || true
    python3 -B "$KVM_DIR/lib/qmp-type.py" "$CURRENT_DIR/qmp.sock" \
        --screendump "$evidence/tty1-screen.ppm" || true
}

# Logs root in on tty1, paced by the processes seen on the terminal. The
# prompts themselves cannot be read, so a lost keystroke is retried.
tty1_login() {
    local attempt
    for attempt in 1 2 3; do
        groot systemctl restart getty@tty1.service
        groot chvt 1
        if try_until 30 tty1_runs agetty; then
            sleep "$(scaled 2)"
            printf 'root\n' | type_tty1
            if try_until 30 tty1_runs login; then
                # login discards what was typed before it asks for the password.
                sleep "$(scaled 3)"
                type_tty1 <"$CURRENT_DIR/console-password"
                try_until 30 tty1_runs bash && return 0
            fi
        fi
        note "tty1 login attempt $attempt did not reach a shell"
        tty1_diagnostics
    done
    die 'no root shell on tty1 after three logins typed through QMP (see tty1-processes.txt and tty1-screen.ppm)'
}

# The VGA console: the PS/2 keyboard of q35 reaches tty1 through QMP send-key,
# and the image runs its getty there.
scenario_lockout_console_tty1_confirm() {
    reset_manyfw
    foreign_begin
    set_console_password
    stage_console_script
    policy_allow | stage_policy allow
    apply_policy apply allow 300
    tty1_login
    sleep "$(scaled 2)"
    printf 'bash /run/mfw-vps/console.sh\n' | type_tty1
    if ! try_until 60 groot test -s "$SESSION/confirm.rc"; then
        tty1_diagnostics
        die 'the script typed on tty1 did not finish'
    fi
    expect_console_confirmed /dev/tty1
    ok 'the VGA console confirmed'
}

# nft older than the minimum is refused before anything changes. The shim is
# what the CLI finds first under sudo; the services never see it.
scenario_lockout_nft_older_than_minimum_refused() {
    confirm_baseline
    foreign_begin
    {
        policy_allow
        policy_rule vps-extra any host:self 8081 allow 20
    } | stage_policy extra
    ruleset_bytes "$scenario_dir/ruleset-before.nft"
    records_listing "$scenario_dir/records-before.txt"
    groot sh -c "install -m 0755 $G/vps-nft-fault.sh /usr/local/sbin/nft
mkdir -p /run/mfw-vps; echo old-version >/run/mfw-vps/fault"
    session apply extra 60
    groot rm -f /usr/local/sbin/nft /run/mfw-vps/fault
    fetch_session old
    [[ "$(session_rc old apply)" =~ ^[1-9][0-9]*$ ]] || die 'Apply ran with nft 1.0.8'
    expect_diagnostic "$scenario_dir/old-apply.err" 'below 1.0.9'
    ok 'Apply with nft 1.0.8 was refused as below 1.0.9'
    ruleset_bytes "$scenario_dir/ruleset-after.nft"
    cmp -s "$scenario_dir/ruleset-before.nft" "$scenario_dir/ruleset-after.nft" \
        || die 'the refused Apply changed the ruleset'
    records_listing "$scenario_dir/records-after.txt"
    cmp -s "$scenario_dir/records-before.txt" "$scenario_dir/records-after.txt" \
        || die 'the refused Apply left a transaction or arm record'
    ok 'the ruleset and the records are unchanged'
}

# SIGKILLs `manyfw confirm` while it takes the ruleset listing it compares,
# before it records anything.
kill_confirm_midway() {
    local name=$1 pid
    groot sh -c "install -m 0755 $G/vps-nft-fault.sh /usr/local/sbin/nft
mkdir -p /run/mfw-vps; rm -f /run/mfw-vps/hung; echo hang-confirm >/run/mfw-vps/fault"
    session confirm </dev/null >"$scenario_dir/$name-killed.log" 2>&1 &
    pid=$!
    wait_until 60 'confirm to reach its ruleset listing' groot test -f /run/mfw-vps/hung
    groot pkill -KILL -f 'manyfw [c]onfirm'
    groot rm -f /usr/local/sbin/nft /run/mfw-vps/fault /run/mfw-vps/hung
    wait "$pid" || die 'the confirm session failed'
    fetch_session "$name"
    [[ "$(session_rc "$name" confirm)" == 137 ]] \
        || die "confirm was not killed by SIGKILL ($name): status $(session_rc "$name" confirm)"
}

scenario_lockout_confirm_sigkill_keeps_pending() {
    confirm_baseline
    foreign_begin
    {
        policy_allow
        policy_rule vps-extra any host:self 8081 allow 20
    } | stage_policy extra
    apply_policy apply extra 180
    kill_confirm_midway killed
    expect_state "$APPLY_ID" confirmation
    ok 'SIGKILL during confirm left the transaction pending'
    confirm_new confirm
    expect_confirmed confirm
    ok 'a later confirm from a new connection was accepted'
    owned_table "$scenario_dir/owned-before.json"
    {
        policy_allow
        policy_rule vps-extra2 any host:self 8082 allow 20
    } | stage_policy extra2
    apply_policy second extra2 90
    kill_confirm_midway abandoned
    wait_state rolled_back 120 "$APPLY_ID"
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    ok 'a confirm killed and not retried rolled back at the deadline'
}

# A deny of the harness's own source, applied with the override and left
# unconfirmed. A failed probe counts only if it ran wholly while the guest
# listed the drop rule (lib/rule-window.py), so a slow probe cannot pass for a
# loss.
scenario_lockout_timeout_rollback_restores_ssh() {
    local t0 t1 guest offset error start status failures=0 deadline
    confirm_baseline
    owned_table "$scenario_dir/owned-before.json"
    foreign_begin
    policy_cut | stage_policy cut
    t0=$(now)
    guest=$(vm_ssh python3 -c 'import time; print(time.time())')
    t1=$(now)
    read -r offset error < <(python3 -c 'import sys
t0, guest, t1 = map(float, sys.argv[1:])
print(guest - (t0 + t1) / 2, (t1 - t0) / 2)' "$t0" "$guest" "$t1")
    note "guest clock offset $offset s, uncertainty $error s"
    groot sh -c "mkdir -p /run/mfw-vps; rm -f /run/mfw-vps/window.jsonl
nohup python3 -I $G/rule-window.py record --pattern 'saddr ${ssh_source//./\\.} .*drop' \
    --out /run/mfw-vps/window.jsonl --seconds 150 >/dev/null 2>&1 </dev/null &"
    session apply cut 30 --allow-management-change
    : >"$scenario_dir/probes.jsonl"
    deadline=$((SECONDS + 100))
    export MANYFW_VM_SSH_CONNECT_TIMEOUT=1
    while ((SECONDS < deadline)); do
        start=$(now)
        status=true
        vm_ssh_bounded 4 true >/dev/null 2>&1 || status=false
        printf '{"start": %s, "end": %s, "ok": %s}\n' "$start" "$(now)" "$status" \
            >>"$scenario_dir/probes.jsonl"
        if [[ "$status" == false ]]; then
            failures=$((failures + 1))
        elif ((failures >= 3)); then
            break
        fi
        sleep 0.5
    done
    export MANYFW_VM_SSH_CONNECT_TIMEOUT=$(scaled 5)
    wait_ssh || die 'the rollback did not restore SSH'
    expect_applied cut
    wait_state rolled_back 60 "$APPLY_ID"
    groot cat /run/mfw-vps/window.jsonl >"$scenario_dir/window.jsonl"
    python3 -B "$KVM_DIR/lib/rule-window.py" check --window "$scenario_dir/window.jsonl" \
        --probes "$scenario_dir/probes.jsonl" --offset "$offset" --error "$error" \
        >"$scenario_dir/loss.json" || die 'the SSH loss was not proven against the listed drop rule'
    ok "SSH was lost while the drop rule was listed and returned after it: $(cat "$scenario_dir/loss.json")"
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    ok 'the deadline rollback restored the confirmed table'
}

# netns6 COMMAND: a new SSH connection from 2001:db8:77::2.
netns6() {
    groot ip netns exec vpsclient ssh -i "/home/$GUEST_USER/.ssh/mfw-vps" -o BatchMode=yes \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
        "$GUEST_USER@2001:db8:77::1" "$1"
}

# QEMU forwards only IPv4, so the IPv6 operator is a network namespace of the
# guest whose address the host namespace does not hold.
scenario_lockout_ipv6_management() {
    local run="$PRIV env MFW_PRIV=$PRIV MFW_USER=$GUEST_USER $G/vps-session.sh"
    reset_manyfw
    foreign_begin
    policy_allow | stage_policy v4only
    netns6 "$run apply /var/tmp/vps-v4only.toml 60"
    fetch_session v4only
    [[ "$(session_rc v4only apply)" =~ ^[1-9][0-9]*$ ]] \
        || die 'an IPv4-only deny policy was applied over an IPv6 management connection'
    expect_diagnostic "$scenario_dir/v4only-apply.err" 'management path:'
    expect_no_owned_table
    ok 'a plan closing the IPv6 management path was refused'
    {
        policy_allow
        policy_rule vps-management6 cidr:2001:db8:77::2/128 host:self 22 allow 6
    } | stage_policy dual
    netns6 "$run same /var/tmp/vps-dual.toml 90"
    expect_applied dual
    [[ "$(json_get "$scenario_dir/dual-apply.json" management.check)" == new_connection_accepted ]] \
        || die 'Apply did not judge the IPv6 connection accepted'
    [[ "$(json_get "$scenario_dir/dual-apply.json" management.connections.0.client)" == *2001:db8:77::2* ]] \
        || die 'Apply did not detect the IPv6 management connection'
    ok 'the IPv6 management connection was detected through sudo'
    expect_refused_confirm dual "$LOCKOUT_OLD"
    expect_state "$APPLY_ID" confirmation
    ok 'the applying IPv6 session could not confirm'
    netns6 "$PRIV $G/vps-session.sh confirm"
    fetch_session confirm
    expect_confirmed confirm
    ok 'a new IPv6 connection confirmed'
}

# --- DHCPv6 under a deny default --------------------------------------------
#
# The upstream link is a network namespace on a veth pair: dnsmasq serves
# stateful DHCPv6 there and isc-dhclient runs the exchange on the host end,
# mfw-dh0, so that replies reach this host from a link-local address, udp/547 to
# udp/546. Nothing comes from the outer network. The server's and the client's
# files are where the distribution's AppArmor profiles allow them. A failure of
# the bed itself says `test bed`, never that the product dropped something.

DHCP6_PREFIX=2001:db8:d6:
DHCP6_LEASES=/var/lib/dhcp/dhclient6-mfw.leases

dhcpv6_bed_up() {
    groot sh -c 'set -e
mkdir -p /run/mfw-vps /var/lib/dhcp /var/lib/misc
ip netns add vpsdhcp
ip link add mfw-dh0 type veth peer name mfw-dh1
ip link set mfw-dh1 netns vpsdhcp
sysctl -qw net.ipv6.conf.mfw-dh0.accept_ra=0 net.ipv6.conf.mfw-dh0.accept_dad=0
ip netns exec vpsdhcp sysctl -qw net.ipv6.conf.mfw-dh1.accept_dad=0
ip link set mfw-dh0 up
ip -n vpsdhcp link set lo up
ip -n vpsdhcp link set mfw-dh1 up
ip -n vpsdhcp address add 2001:db8:d6::1/64 dev mfw-dh1 nodad'
}

# Removes the bed and says whether anything of it is left.
dhcpv6_bed_down() {
    groot sh -c 'for pid in /run/dnsmasq-mfw-vps.pid /run/dhclient6-mfw.pid; do
    [ ! -s "$pid" ] || kill "$(cat "$pid")" 2>/dev/null || true
done
ip netns delete vpsdhcp
ip link delete mfw-dh0 2>/dev/null || true
rm -f /var/lib/dhcp/dhclient6*mfw* /var/lib/misc/dnsmasq*mfw-vps* /run/dnsmasq-mfw-vps.pid /run/dhclient6-mfw.pid'
    groot sh -c '[ ! -e /sys/class/net/mfw-dh0 ] && ! ip netns list | grep -q "^vpsdhcp" \
        && [ -z "$(ls /var/lib/dhcp/dhclient6*mfw* /var/lib/misc/dnsmasq*mfw-vps* 2>/dev/null)" ]'
}

# link_local NETNS-OR-EMPTY INTERFACE: its link-local address, once usable.
dhcpv6_link_local() {
    local -a prefix=()
    [[ -z "$1" ]] || prefix=(ip netns exec "$1")
    groot "${prefix[@]}" ip -6 -o addr show dev "$2" scope link \
        | awk '!/tentative/ {sub("/.*", "", $4); print $4; exit}'
}

dhcpv6_has_link_local() {
    [[ -n "$(dhcpv6_link_local vpsdhcp mfw-dh1)" && -n "$(dhcpv6_link_local '' mfw-dh0)" ]]
}

dhcpv6_server_listening() { [[ -n "$(groot ip netns exec vpsdhcp ss -Hlun 'sport = :547')" ]]; }
dhcpv6_server_start() {
    groot sh -c 'rm -f /var/lib/misc/dnsmasq.mfw-vps.leases
nohup ip netns exec vpsdhcp dnsmasq --keep-in-foreground --conf-file=/dev/null --user=root --port=0 \
    --interface=mfw-dh1 --dhcp-range=2001:db8:d6::100,2001:db8:d6::1ff,64,2m --dhcp-option=option6:dns-server \
    --dhcp-leasefile=/var/lib/misc/dnsmasq.mfw-vps.leases --pid-file=/run/dnsmasq-mfw-vps.pid \
    --log-dhcp --log-facility=- >>/run/mfw-vps/dnsmasq.log 2>&1 </dev/null &'
    wait_until 30 'the DHCPv6 server to listen' dhcpv6_server_listening
}
dhcpv6_server_stop() {
    groot sh -c 'kill "$(cat /run/dnsmasq-mfw-vps.pid)"'
    wait_until 30 'the DHCPv6 server to stop' dhcpv6_server_gone
}
dhcpv6_server_gone() {
    local listening
    listening=$(groot ip netns exec vpsdhcp ss -Hlun 'sport = :547') && [[ -z "$listening" ]]
}

# dhcpv6_exchange NAME: one new lease from scratch (Solicit to Reply), then the
# client is stopped. 0 only when a lease of the server's range was recorded.
dhcpv6_exchange() {
    local name=$1 lease=1
    groot sh -c "rm -f $DHCP6_LEASES
timeout 40 dhclient -6 -1 -v -lf $DHCP6_LEASES -pf /run/dhclient6-mfw.pid mfw-dh0 >/run/mfw-vps/dhclient.log 2>&1
echo \$? >/run/mfw-vps/dhclient.rc"
    try_until 10 groot grep -q "iaaddr $DHCP6_PREFIX" "$DHCP6_LEASES" && lease=0
    groot cat /run/mfw-vps/dhclient.log >"$scenario_dir/$name-dhclient.log" || true
    groot cat /run/mfw-vps/dhclient.rc >"$scenario_dir/$name-dhclient.rc" || true
    groot cat "$DHCP6_LEASES" >"$scenario_dir/$name-lease.txt" 2>/dev/null || true
    groot cat /run/mfw-vps/dnsmasq.log >"$scenario_dir/$name-dnsmasq.log" || true
    groot sh -c '[ ! -s /run/dhclient6-mfw.pid ] || kill "$(cat /run/dhclient6-mfw.pid)" 2>/dev/null; rm -f /run/dhclient6-mfw.pid'
    groot pkill -f 'dhclient6-mfw[.]leases' || true
    return "$lease"
}

# Whether mfw-dh0 holds ADDRESS, ready to be bound.
dhcpv6_has_address() {
    groot ip -6 -o addr show dev mfw-dh0 \
        | awk -v want="$1" '!/tentative|dadfailed/ && index($4, want "/") == 1 {found = 1} END {exit !found}'
}
dhcpv6_drop_global() {
    groot ip -6 address flush dev mfw-dh0 scope global || die 'test bed: cannot flush the global addresses'
}

dhcpv6_probe_output() { groot cat /run/mfw-vps/udp.out; }
dhcpv6_probe_ready() { dhcpv6_probe_output | grep -qx ready; }
dhcpv6_probe_judged() { dhcpv6_probe_output | grep -qE '^(received .+|nothing)$'; }

# udp_probe NAME SOURCE SPORT DESTINATION DPORT EXPECTED: one datagram from the
# namespace to this host; EXPECTED is `received` or `nothing`. The namespace
# resolves DESTINATION anew, so a `nothing` is of datagrams that reached this
# host's link and not of an address that was never there.
udp_probe() {
    local name=$1 source=$2 sport=$3 destination=$4 dport=$5 expected=$6 output neighbour
    dhcpv6_has_address "$destination" \
        || die "test bed: mfw-dh0 has no usable $destination for the $name probe"
    groot ip -n vpsdhcp -6 neigh flush dev mfw-dh1 || die 'test bed: cannot flush the neighbours'
    groot sh -c "rm -f /run/mfw-vps/udp.out
nohup python3 -I $G/vps-udp.py recv $destination mfw-dh0 $dport 8 >/run/mfw-vps/udp.out 2>&1 </dev/null &"
    try_until 30 dhcpv6_probe_ready \
        || die "test bed: the receiver of the $name probe did not start: $(dhcpv6_probe_output | tail -n 1)"
    groot ip netns exec vpsdhcp python3 -I "$G/vps-udp.py" send "$source" "$sport" "$destination" "$dport" mfw-dh1 \
        || die "test bed: cannot send the $name probe"
    try_until 30 dhcpv6_probe_judged \
        || die "test bed: no verdict for the $name probe: $(dhcpv6_probe_output | tail -n 1)"
    output=$(dhcpv6_probe_output)
    printf '%s\n' "$output" >"$scenario_dir/$name.txt"
    neighbour=$(groot ip -n vpsdhcp -6 neigh show to "$destination" dev mfw-dh1) \
        || die 'test bed: cannot read the neighbours'
    [[ "$neighbour" == *lladdr* ]] \
        || die "test bed: the namespace did not resolve $destination, so the $name probe never reached this host"
    [[ "$(grep -E '^(received|nothing)' <<<"$output" | awk '{print $1}')" == "$expected" ]] \
        || die "the $name probe (udp $source:$sport to $destination:$dport) ended '$output', expected $expected"
}

# udp_probes PHASE REPLY OTHER-PORT OTHER-SOURCE-PORT GLOBAL-SOURCE, each
# `received` or `nothing`. SERVER and CLIENT are the link-local addresses.
# The global destination is set here and removed after: dhclient's script
# flushes the permanent global addresses of its interface before an exchange,
# and no leased address is left to expire while a plan is applied.
udp_probes() {
    local global=${DHCP6_PREFIX}:2
    dhcpv6_drop_global
    groot ip -6 address add "$global/64" dev mfw-dh0 nodad \
        || die "test bed: cannot add $global to mfw-dh0"
    udp_probe "$1-reply" "$SERVER" 547 "$CLIENT" 546 "$2"
    udp_probe "$1-other-port" "$SERVER" 547 "$CLIENT" 5546 "$3"
    udp_probe "$1-other-source-port" "$SERVER" 5547 "$CLIENT" 546 "$4"
    udp_probe "$1-global-source" "${DHCP6_PREFIX}:1" 547 "$global" 546 "$5"
    dhcpv6_drop_global
}

# The one DHCPv6 rule of the confirmed table: `ip6 saddr fe80::/10 udp sport 547
# udp dport 546 accept`, no more (SECURITY: link-local sources, to the client
# port, nothing else).
expect_dhcpv6_exception() {
    groot /usr/sbin/nft --json list table inet manyfw >"$scenario_dir/table.json" \
        || die 'there is no inet manyfw table'
    python3 -I -c 'import json,sys
rules = [o["rule"] for o in json.load(open(sys.argv[1]))["nftables"] if "rule" in o]
found = [r for r in rules if r.get("comment") == "manyfw-exception-v1-dhcpv6-client"]
assert len(found) == 1 and found[0]["chain"] == "input", found
payload = lambda protocol, field, right: {"match": {"op": "==", "left": {"payload": {
    "protocol": protocol, "field": field}}, "right": right}}
assert found[0]["expr"] == [
    payload("ip6", "saddr", {"prefix": {"addr": "fe80::", "len": 10}}),
    payload("udp", "sport", 547), payload("udp", "dport", 546), {"accept": None}], found[0]["expr"]
others = [r for r in rules if r is not found[0] and r["chain"] == "input"
          and "\"protocol\": \"udp\"" in json.dumps(r["expr"])]
assert not others, others' "$scenario_dir/table.json" \
        || die 'the DHCPv6 exception is not exactly the documented rule'
}

# Required: a guest whose repositories offer no DHCPv6 server or client is the
# only NotApplicable, with the reason lib/vps_host_shards.py accepts.
scenario_lockout_dhcpv6_under_deny() {
    local package candidate policy SERVER CLIENT
    reset_manyfw
    vm_apt update >"$scenario_dir/apt.log" 2>&1 || die 'apt-get update failed'
    for package in dnsmasq-base isc-dhcp-client; do
        policy=$(vm_ssh env LC_ALL=C apt-cache policy "$package") || die "cannot query apt for $package"
        candidate=$(awk '$1 == "Candidate:" {print $2}' <<<"$policy")
        [[ -n "$candidate" && "$candidate" != '(none)' ]] \
            || not_applicable "no DHCPv6 package in the guest's repositories: $package"
    done
    vm_apt install -y dnsmasq-base isc-dhcp-client >>"$scenario_dir/apt.log" 2>&1 \
        || die 'cannot install the DHCPv6 server and client'
    dhcpv6_bed_up
    wait_until 30 'the link-local address of the server link' dhcpv6_has_link_local
    SERVER=$(dhcpv6_link_local vpsdhcp mfw-dh1)
    CLIENT=$(dhcpv6_link_local '' mfw-dh0)
    note "server $SERVER, client $CLIENT"

    dhcpv6_server_start
    dhcpv6_exchange without-table \
        || die "the test bed does not work: no DHCPv6 lease with no ManyFW table (see without-table-*.log)"
    dhcpv6_server_stop
    udp_probes without-table received received received received
    ok 'with no ManyFW table the exchange completes and all four probe datagrams arrive'

    foreign_begin
    confirm_baseline
    expect_dhcpv6_exception
    ok 'the confirmed deny table accepts only link-local udp sport 547 to dport 546 for DHCPv6'
    dhcpv6_server_start
    dhcpv6_exchange denied \
        || die "DHCPv6 stopped working under the deny default (see denied-*.log)"
    ok 'under the deny default, with no DHCPv6 rule of the policy, the exchange completes'
    dhcpv6_server_stop
    udp_probes denied received nothing nothing nothing
    ok 'under the deny default another port, another source port and a global source are dropped'
    dhcpv6_bed_down || die 'the DHCPv6 test bed was not removed'
    ok 'the namespace, the veth pair and the lease files are removed'
}

# The connection snapshot cannot be written after the commit: roll back.
scenario_lockout_snapshot_failure_rolls_back() {
    local states
    confirm_baseline
    owned_table "$scenario_dir/owned-before.json"
    foreign_begin
    {
        policy_allow
        policy_rule vps-extra any host:self 8081 allow 20
    } | stage_policy extra
    groot sh -c "install -m 0755 $G/vps-nft-fault.sh /usr/local/sbin/nft
mkdir -p /run/mfw-vps; echo block-snapshot >/run/mfw-vps/fault"
    session apply extra 60
    groot rm -f /usr/local/sbin/nft /run/mfw-vps/fault
    fetch_session extra
    [[ "$(session_rc extra apply)" =~ ^[1-9][0-9]*$ ]] \
        || die 'Apply succeeded although its connection snapshot could not be written'
    states=$(groot python3 -I -c 'import glob,json,sys
for path in glob.glob("/var/lib/manyfw/transactions/*.json"):
    record = json.load(open(path))
    if "plan" in record and record["plan"]["transaction_id"] != sys.argv[1]:
        print(record["state"])' "$BASELINE_ID")
    [[ "$states" == rolled_back ]] || die "the failed Apply is '$states', expected rolled_back"
    ok 'a failed snapshot write rolled the change back'
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    groot sh -c 'find /var/lib/manyfw/transactions -maxdepth 1 -type d -name "*.connections" -exec rmdir {} +'
    ok 'the confirmed table is restored'
}

scenario_lockout_tampered_snapshot_refused() {
    local sidecar
    reset_manyfw
    foreign_begin
    policy_allow | stage_policy allow
    apply_policy apply allow 90
    sidecar="/var/lib/manyfw/transactions/$(python3 -c 'import sys; print(sys.argv[1].encode().hex())' "$APPLY_ID").connections"
    groot sh -c "cp -p $sidecar /root/vps-sidecar && printf '%s' '{\"version\":1,\"connections\":[]}' >$sidecar"
    confirm_new tampered
    expect_refused_confirm tampered 'does not match the transaction record'
    expect_state "$APPLY_ID" confirmation
    ok 'a tampered connection snapshot refused confirm'
    groot cp -p /root/vps-sidecar "$sidecar"
    confirm_new confirm
    expect_confirmed confirm
    ok 'the untouched snapshot confirms'
}

# OpenRC shard: a Dropbear session is detected like an OpenSSH one.
scenario_lockout_dropbear_detection() {
    local run="$PRIV env MFW_PRIV=$PRIV MFW_USER=$GUEST_USER $G/vps-session.sh"
    local -a client=(ip netns exec vpsdrop ssh -p 2222 -i "/home/$GUEST_USER/.ssh/mfw-vps"
        -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
        -o ConnectTimeout=10 "$GUEST_USER@10.99.0.1")
    reset_manyfw
    foreign_begin
    groot sh -c 'mkdir -p /run/mfw-vps /etc/dropbear
ip netns add vpsdrop
ip link add mfw-drop type veth peer name mfw-dropp
ip link set mfw-dropp netns vpsdrop
ip address add 10.99.0.1/24 dev mfw-drop
ip link set mfw-drop up
ip -n vpsdrop address add 10.99.0.2/24 dev mfw-dropp
ip -n vpsdrop link set lo up
ip -n vpsdrop link set mfw-dropp up
dropbear -R -s -p 10.99.0.1:2222 -P /run/mfw-vps/dropbear.pid'
    {
        policy_allow
        policy_rule vps-dropbear cidr:10.99.0.2/32 host:self 2222 allow 6
    } | stage_policy drop
    groot "${client[@]}" "$run same /var/tmp/vps-drop.toml 90"
    expect_applied drop
    [[ "$(json_get "$scenario_dir/drop-apply.json" management.connections.0.client)" == 10.99.0.2:* \
        && "$(json_get "$scenario_dir/drop-apply.json" management.connections.0.local)" == 10.99.0.1:2222 ]] \
        || die 'Apply did not detect the Dropbear connection'
    ok 'the Dropbear management connection was detected'
    expect_refused_confirm drop "$LOCKOUT_OLD"
    ok 'the applying Dropbear session could not confirm'
    groot "${client[@]}" "$PRIV $G/vps-session.sh confirm"
    fetch_session confirm
    expect_confirmed confirm
    ok 'a new Dropbear connection confirmed'
}
