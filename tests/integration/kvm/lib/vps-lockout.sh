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

# Drives the real serial console (QEMU chardev socket). Unverified until a KVM
# run: ttyS0 getty, root login once it has a password, and `Defaults use_pty`
# giving sudo's command a pseudo-terminal.
scenario_lockout_console_serial_confirm() {
    [[ -S "$CURRENT_DIR/serial.sock" ]] || die 'the guest has no serial input channel'
    reset_manyfw
    foreign_begin
    serial_console_confirm "$CURRENT_DIR/serial.sock" /dev/ttyS0
    ok 'the serial console confirmed'
}

# The virtio console (/dev/hvc0), which the suite adds to this shard's guest.
# Unverified until a KVM run: the image's virtio_console driver and a getty
# started on hvc0.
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

# Unverified until a KVM run: the PS/2 keyboard of q35 reaching tty1 through
# QMP send-key, and the image's getty on tty1.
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

# 1 means "no reply" to the caller, so a failed lookup must be something else.
dhcpv6_probe() {
    local interface
    interface=$(primary_interface) || return 3
    [[ -n "$interface" ]] || return 3
    groot python3 -I "$G/vps-dhcpv6.py" "$interface"
}

scenario_lockout_dhcpv6_under_deny() {
    local rc=0
    reset_manyfw
    dhcpv6_probe >"$scenario_dir/control.txt" 2>&1 || rc=$?
    [[ "$rc" != 1 ]] \
        || not_applicable 'the guest network answered no DHCPv6 Information-Request with no ManyFW table'
    [[ "$rc" == 0 ]] || die "the DHCPv6 control could not run: $(cat "$scenario_dir/control.txt")"
    foreign_begin
    ok 'DHCPv6 answered before any ManyFW table'
    confirm_baseline
    groot /usr/sbin/nft list table inet manyfw >"$scenario_dir/table.nft"
    grep -q 'manyfw-exception-v1-dhcpv6-client' "$scenario_dir/table.nft" \
        || die 'the confirmed deny table has no DHCPv6 exception'
    dhcpv6_probe >"$scenario_dir/denied.txt" 2>&1 \
        || die "DHCPv6 stopped working under the deny default: $(cat "$scenario_dir/denied.txt")"
    ok 'DHCPv6 still answers under the deny default'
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
