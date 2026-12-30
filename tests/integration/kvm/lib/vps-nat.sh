# shellcheck shell=bash
# NAT and lockout-simulator scenarios of suites/vps-host.sh (#69): the dry
# run's management verdict against real new connections, and the NAT entries
# of a confirmed plan across reboots. The `nat` shard runs them.

# --- the simulator against real connections ----------------------------------

# netns4 COMMAND: a new SSH connection from 198.18.51.2 to the guest's second
# interface (mfw-vps0c, 198.18.51.1).
netns4() {
    groot ip netns exec vpsclient ssh -i "/home/$GUEST_USER/.ssh/mfw-vps" -o BatchMode=yes \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
        -o ServerAliveInterval=10 -o ServerAliveCountMax=6 \
        "$GUEST_USER@198.18.51.1" "$1"
}

# remote_session RUN MODE [...]: session, over the connection RUN opens.
remote_session() {
    local run=$1 mode=$2 command
    shift 2
    command="$PRIV env MFW_PRIV=$PRIV MFW_USER=$GUEST_USER $G/vps-session.sh $mode"
    if [[ "$mode" != confirm ]]; then
        command+=" /var/tmp/vps-$1.toml $2"
        shift 2
    fi
    "$run" "$command $*"
}
netns_session() { remote_session netns4 "$@"; }

# One real verdict: accepted when any of three new connections gets through.
harness_connects() {
    local _
    for _ in 1 2 3; do
        vm_ssh_bounded 8 true >/dev/null 2>&1 && return 0
    done
    return 1
}
netns_connects() {
    local _
    for _ in 1 2 3; do
        netns4 true >/dev/null 2>&1 && return 0
    done
    return 1
}

# The dry run's verdict for the connection RUN goes over, left in VERDICT.
# Only a `management path:` refusal is a verdict; any other refusal fails.
dry_verdict() {
    local name=$1 policy=$2 run=$3
    "$run" dry "$policy" 60
    fetch_session "$name"
    if [[ "$(session_rc "$name" dry)" == 0 ]]; then
        [[ "$(json_get "$scenario_dir/$name-dry.json" management.check)" == new_connection_accepted ]] \
            || die "the dry run passed without judging the connection: $(cat "$scenario_dir/$name-dry.json")"
        VERDICT=accepted
    else
        expect_diagnostic "$scenario_dir/$name-dry.err" 'management path:'
        VERDICT=refused
    fi
    note "$name: the lockout simulator says $VERDICT"
}

# The refused change is over: its session left Apply's result, and no
# transaction is still live.
refused_change_over() { groot test -s "$SESSION/apply.rc" && no_pending_transaction; }

# simulate NAME POLICY EXPECTED RUN PROBE: the dry run's verdict, then the same
# plan applied with the override and judged by real new connections. An
# accepted change is confirmed over a new connection (which proves it was still
# in force); a refused one is left to roll back. Both must say EXPECTED, or
# with `agree` only say the same.
simulate() {
    local name=$1 policy=$2 expected=$3 run=$4 probe=$5 actual=refused
    dry_verdict "$name" "$policy" "$run"
    "$run" apply "$policy" 60 --allow-management-change
    if "$probe"; then actual=accepted; fi
    note "$name: a new connection was $actual"
    if [[ "$actual" == accepted ]]; then
        "$run" confirm
    fi
    wait_ssh || die "$name: SSH did not come back after the change"
    # One new connection can get through while a refused change is still live,
    # and the next ones are refused again (KVM run 52788394647; probably a
    # source port QEMU's user network reused against an older conntrack entry,
    # unproven). Judged then, Apply's result cannot be read. So wait until the
    # change is over; the checks below are what judges it.
    if [[ "$actual" == refused ]]; then
        wait_until 120 "$name: the refused change to end and Apply's result to be readable" \
            refused_change_over
    fi
    expect_applied "$name"
    if [[ "$actual" == accepted ]]; then
        [[ "$(session_rc "$name" confirm)" == 0 ]] \
            || die "$name: a new connection got through but could not confirm: $(tail -1 "$scenario_dir/$name-confirm.err" 2>/dev/null)"
        wait_state confirmed 15 "$APPLY_ID"
    else
        wait_state rolled_back 120 "$APPLY_ID"
    fi
    [[ "$VERDICT" == "$actual" ]] \
        || die "$name: the lockout simulator says $VERDICT, a real new connection was $actual"
    [[ "$expected" == agree || "$actual" == "$expected" ]] \
        || die "$name: expected $expected, simulator and connection say $actual"
}

# nat_entry ID ACTION SOURCE DESTINATION PROTOCOL PORT [KEY VALUE...], a dstnat.
nat_entry() {
    local id=$1 action=$2 source=$3 destination=$4 protocol=$5 port=$6
    shift 6
    printf '[[nat]]\nid = "%s"\nchain = "dstnat"\naction = "%s"\nsource = "%s"\ndestination = "%s"\nprotocol = "%s"\nports = [%s]\npriority = 10\n' \
        "$id" "$action" "$source" "$destination" "$protocol" "$port"
    while (($# >= 2)); do
        printf '%s = %s\n' "$1" "$2"
        shift 2
    done
    printf '\n'
}

# No allow for SSH: only the NAT entry's derived accept can admit it.
redirect_ssh_policy() {
    policy_header
    policy_rule vps-other cidr:198.18.51.0/24 host:self 8081 allow 20
    nat_entry vps-redirect redirect "cidr:$ssh_source/32" host:self tcp 22 "$@"
}
dnat_ssh_policy() {
    policy_header
    policy_rule vps-other cidr:198.18.51.0/24 host:self 8081 allow 20
    nat_entry vps-dnat dnat "cidr:$ssh_source/32" host:self tcp 22 to_address "\"$1\""
}

# The redirect keeps the port and nothing else allows SSH: the dry run and a new
# connection must agree. Which verdict is right turns on the kernel: a
# connection already to the redirect's target is not marked `ct status dnat`
# (nf_nat_setup_info), so the derived accept should not admit it.
scenario_lockout_simulator_redirect_port_kept() {
    confirm_baseline
    foreign_begin
    redirect_ssh_policy | stage_policy kept
    simulate kept kept agree session harness_connects
    ok "a redirect that keeps the port: simulator and new connection agree ($VERDICT)"
}

scenario_lockout_simulator_redirect_port_moved() {
    confirm_baseline
    owned_table "$scenario_dir/owned-before.json"
    foreign_begin
    redirect_ssh_policy to_port 2222 | stage_policy moved
    simulate moved moved refused session harness_connects
    ok 'a redirect to another port: simulator and new connection agree (refused)'
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
}

# A dnat that keeps the port and moves SSH to another address this host holds:
# the simulator reads the listening sockets, and SSH listens on the wildcard, so
# a new connection is judged accepted and Apply needs no override. A real new
# connection to the dialled address then shows that it works.
scenario_lockout_simulator_dnat_local() {
    # The confirmed dnat stays past this scenario, until release_dnat_address
    # in the cleanup. The marker has vps-boot-state.sh recreate the address at
    # every boot, so that a reset cannot leave SSH translated to nowhere.
    groot sh -c "mkdir -p /etc/mfw-vps && touch /etc/mfw-vps/dnat-address && sh $G/vps-boot-state.sh net"
    confirm_baseline
    foreign_begin
    dnat_ssh_policy 192.0.2.77 | stage_policy local
    dry_verdict local-dry local session
    [[ "$VERDICT" == accepted ]] \
        || die "the simulator refuses a dnat to an address where SSH listens: $(cat "$scenario_dir/local-dry-dry.err")"
    python3 -I -c 'import json,sys
management = json.load(open(sys.argv[1], encoding="utf-8"))["management"]
assert "not known" not in json.dumps(management), management' "$scenario_dir/local-dry-dry.json" \
        || die 'the dry run says it does not know what listens on the new address'
    ok 'the dry run judges a new connection accepted: SSH listens on the new address'
    session apply local 60
    harness_connects || die 'a new connection to the dialled address was not accepted'
    ok 'without the override a new connection to the dialled address is accepted'
    session confirm
    wait_ssh || die 'SSH did not stay reachable after the change'
    expect_applied local
    expect_confirmed local
    ok 'that new path confirmed the transaction'
}

# --- a dnat to an address where nothing listens ------------------------------

# The management peer is a second sshd on 198.18.51.1:2200 alone, so that no
# other address of this host has a listener on that port. The system's sshd and
# ssh.socket, and so the harness's SSH, are not touched.
ALT_SSH_PORT=2200
# alt_sshd_start LISTEN-ADDRESS [PORT]: it and no other; port ALT_SSH_PORT
# unless PORT says otherwise.
alt_sshd_start() {
    groot sh -c 'set -e
mkdir -p /run/mfw-vps /run/sshd
printf "%s\n" "Port $2" "ListenAddress $1" "PidFile /run/mfw-vps/sshd.pid" \
    "UsePAM yes" "PasswordAuthentication no" >/run/mfw-vps/sshd_config
/usr/sbin/sshd -f /run/mfw-vps/sshd_config' alt-sshd "$1" "${2:-$ALT_SSH_PORT}"
}
# alt_peer COMMAND: a new SSH connection from 198.18.51.2 to that server.
alt_peer() {
    groot ip netns exec vpsclient ssh -p "$ALT_SSH_PORT" -i "/home/$GUEST_USER/.ssh/mfw-vps" -o BatchMode=yes \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
        "$GUEST_USER@198.18.51.1" "$1"
}
alt_session() { remote_session alt_peer "$@"; }
# A listener bound to ADDRESS itself (`0.0.0.0` for the wildcard).
listens_on() { [[ -n "$(groot ss -Hltn "src $1:$ALT_SSH_PORT")" ]]; }
not_listening_on() {
    local listening
    listening=$(groot ss -Hltn "src $1:$ALT_SSH_PORT") && [[ -z "$listening" ]]
}

# alt_policy [ADDRESS]: the harness's SSH and the namespace client's to the
# second server. With ADDRESS the client's connections are dnatted to it, and,
# as in dnat_local, no allow names them: the NAT entry's derived accept does.
# An allow for host:self beside the dnat is refused by the planner as
# conflicting with it.
alt_policy() {
    policy_header
    policy_rule vps-management "cidr:$ssh_source/32" host:self 22 allow 5
    if [[ -z "${1:-}" ]]; then
        policy_rule vps-alt cidr:198.18.51.2/32 host:self "$ALT_SSH_PORT" allow 6
    else
        nat_entry vps-alt-dnat dnat cidr:198.18.51.2/32 host:self tcp "$ALT_SSH_PORT" to_address "\"$1\""
    fi
}

# The client's connections are dnatted to another address of this host. The
# verdict turns on what listens there: nothing, the plan cuts them; a socket of
# its own, it cannot be told whether that is the management service; the one
# wildcard socket that also serves the dialled address, they are accepted.
scenario_lockout_simulator_dnat_no_listener() {
    local address dialled=198.18.51.1
    address=$(primary_address "$(primary_interface)")
    [[ -n "$address" && "$address" != "$dialled" ]] || die "no primary address: '$address'"
    reset_manyfw
    foreign_begin
    alt_sshd_start "$dialled"
    wait_until 30 'the second SSH server to accept the client' alt_peer true
    not_listening_on "$address" || die "test bed: something already listens on $address:$ALT_SSH_PORT"
    alt_policy | stage_policy altplain
    dry_verdict control-dry altplain alt_session
    [[ "$VERDICT" == accepted ]] || die 'the control without nat is not judged accepted'
    ok 'the control: the client connection with no nat is judged accepted'
    alt_policy "$address" | stage_policy nolistener
    dry_verdict nolistener-dry nolistener alt_session
    [[ "$VERDICT" == refused ]] || die 'the simulator accepts a dnat to an address where nothing listens'
    expect_diagnostic "$scenario_dir/nolistener-dry-dry.err" "nothing listens on $address:$ALT_SSH_PORT"
    ok "the dry run is refused: nothing listens on $address:$ALT_SSH_PORT"
    ruleset_bytes "$scenario_dir/ruleset-before.nft"
    records_listing "$scenario_dir/records-before.txt"
    alt_session apply nolistener 60
    fetch_session nolistener-apply
    [[ "$(session_rc nolistener-apply apply)" =~ ^[1-9][0-9]*$ ]] \
        || die 'Apply applied a dnat to an address where nothing listens'
    expect_diagnostic "$scenario_dir/nolistener-apply-apply.err" "nothing listens on $address:$ALT_SSH_PORT"
    no_pending_transaction || die 'the refused Apply left a transaction pending'
    records_listing "$scenario_dir/records-after.txt"
    cmp -s "$scenario_dir/records-before.txt" "$scenario_dir/records-after.txt" \
        || die 'the refused Apply left a transaction or arm record'
    expect_no_owned_table
    ruleset_bytes "$scenario_dir/ruleset-after.nft"
    cmp -s "$scenario_dir/ruleset-before.nft" "$scenario_dir/ruleset-after.nft" \
        || die 'the refused Apply changed the ruleset'
    ok 'Apply without the override refused it and changed nothing'
    groot sh -c "nohup python3 -I $G/vps-listen.py $ALT_SSH_PORT $address >/dev/null 2>&1 </dev/null &"
    wait_until 30 "the harness listener on $address:$ALT_SSH_PORT" listens_on "$address"
    dry_verdict other-socket-dry nolistener alt_session
    [[ "$VERDICT" == refused ]] \
        || die 'the simulator accepts a dnat to an address that another socket serves'
    expect_diagnostic "$scenario_dir/other-socket-dry-dry.err" \
        "a different listening socket than the one serving $dialled:$ALT_SSH_PORT may answer on $address:$ALT_SSH_PORT"
    ok 'a socket of its own on that address: refused, it may not be the management service'
    # The same server again, now on one wildcard socket serving both addresses.
    groot pkill -f "vps-listen[.]py $ALT_SSH_PORT" || die 'test bed: cannot stop the harness listener'
    groot sh -c 'kill "$(cat /run/mfw-vps/sshd.pid)"' || die 'test bed: cannot stop the second SSH server'
    wait_until 30 'the harness listener to stop' not_listening_on "$address"
    wait_until 30 'the second SSH server to stop' not_listening_on "$dialled"
    alt_sshd_start 0.0.0.0
    wait_until 30 'the second SSH server to accept the client again' alt_peer true
    dry_verdict wildcard-dry nolistener alt_session
    [[ "$VERDICT" == accepted ]] \
        || die 'the simulator refuses a dnat that the same wildcard socket answers'
    ok 'the one wildcard socket serving both addresses: the same plan is judged accepted'
}

# The confirmed dnat of the scenario above translates the harness's SSH to an
# address on mfw-addr: the policy goes first, then the address. `disable`
# refuses while a transaction is pending, so one is waited out (recovery rolls
# an unconfirmed one back at its deadline). Removing the last nat chain ends
# the translation of the connection that carries the command, so `disable` runs
# detached and its outcome is read over new connections. Whatever fails leaves
# the address, and with it the harness's way in.
release_dnat_address() {
    try_until 120 no_pending_transaction \
        || { echo 'cleanup: a transaction is still pending; the dnat and its address stay'; return 1; }
    groot sh -c 'mkdir -p /run/mfw-vps; rm -f /run/mfw-vps/disable.rc
nohup sh -c "manyfw disable >/run/mfw-vps/disable.log 2>&1; echo \$? >/run/mfw-vps/disable.rc" >/dev/null 2>&1 </dev/null &' \
        || true
    try_until 90 groot test -s /run/mfw-vps/disable.rc
    groot sh -c 'cat /run/mfw-vps/disable.log; [ "$(cat /run/mfw-vps/disable.rc)" = 0 ]' \
        || { echo 'cleanup: manyfw disable did not succeed; the address stays'; return 1; }
    groot sh -c 'rm -f /etc/mfw-vps/dnat-address && ip link delete mfw-addr'
}

# Forwarding persisted as an operator must have it; the cleanup removes it.
enable_forwarding() {
    groot sh -c 'echo net.ipv4.ip_forward=1 >/etc/sysctl.d/99-mfw-vps-nat.conf && sysctl -qw net.ipv4.ip_forward=1'
}

# A dnat to an address this host does not hold forwards SSH elsewhere.
scenario_lockout_simulator_dnat_diverted() {
    enable_forwarding
    confirm_baseline
    owned_table "$scenario_dir/owned-before.json"
    foreign_begin
    dnat_ssh_policy 198.51.100.7 | stage_policy diverted
    simulate diverted diverted refused session harness_connects
    ok 'a dnat to another host: simulator and new connection agree (refused)'
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
}

# The interface with the default route, and its IPv4 address.
primary_interface() { vm_ssh sh -c "ip -o route show default | awk '{print \$5; exit}'"; }
primary_address() {
    vm_ssh sh -c "ip -4 -o address show dev $1 scope global | awk '{split(\$4, a, \"/\"); print a[1]; exit}'"
}

# The connection arrives on a second interface and address: the verdict turns
# on which of the host's addresses the allow names.
multihomed_policy() {
    policy_allow
    policy_rule vps-second cidr:198.18.51.2/32 "host:local-address:$1" 22 allow 6
}
scenario_lockout_simulator_multihomed() {
    local interface address
    interface=$(primary_interface)
    address=$(primary_address "$interface")
    [[ -n "$address" && "$address" != 198.18.51.1 ]] || die "no primary address: '$address'"
    reset_manyfw
    # The baseline admits the namespace, so that its session is tracked before
    # the change and survives a plan that refuses new ones.
    multihomed_policy 198.18.51.1 | stage_policy second
    apply_policy baseline second 90
    confirm_new baseline
    expect_confirmed baseline
    foreign_begin
    multihomed_policy "$address" | stage_policy wrong
    simulate wrong wrong refused netns_session netns_connects
    ok 'an allow naming the other address: simulator and new connection agree (refused)'
    {
        multihomed_policy 198.18.51.1
        policy_rule vps-extra any host:self 8081 allow 20
    } | stage_policy right
    simulate right right accepted netns_session netns_connects
    ok 'an allow naming the arrival address: simulator and new connection agree (accepted)'
}

# --- the simulator on a schema v1 policy -------------------------------------

# The management peer of the v1 pair is its own network namespace, so that the
# harness's session, which every policy of the pair allows, can watch while a
# change that cuts the peer is pending. v1 emits its explicit INPUT rules before
# the established accept (SECURITY), so the pair's deny rule also stalls the
# peer's open session; a default deny alone would not.
v1_netns_setup() {
    groot sh -c 'set -e
ip netns add vpsv1
ip link add mfw-v1 type veth peer name mfw-v1p
ip link set mfw-v1p netns vpsv1
ip address add 10.98.0.1/24 dev mfw-v1
ip link set mfw-v1 up
ip -n vpsv1 address add 10.98.0.2/24 dev mfw-v1p
ip -n vpsv1 link set lo up
ip -n vpsv1 link set mfw-v1p up'
}
# v1_peer COMMAND: a new SSH connection from 10.98.0.2.
v1_peer() {
    groot ip netns exec vpsv1 ssh -i "/home/$GUEST_USER/.ssh/mfw-vps" -o BatchMode=yes \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 \
        -o ServerAliveInterval=10 -o ServerAliveCountMax=6 \
        "$GUEST_USER@10.98.0.1" "$1"
}
v1_session() { remote_session v1_peer "$@"; }
v1_peer_connects() {
    local _
    for _ in 1 2 3; do
        v1_peer true >/dev/null 2>&1 && return 0
    done
    return 1
}
v1_drop_listed() {
    groot sh -c "/usr/sbin/nft list chain inet manyfw input | grep -Eq 'saddr 10\.98\.0\.2 .*drop'"
}

# probe_while_listed LISTED PROBE: sets ACTUAL to what a new connection got
# while LISTED held before and after it; anything else proves nothing.
probe_while_listed() {
    local listed=$1 probe=$2
    wait_until 30 'the drop rule to be listed' "$listed"
    ACTUAL=refused
    if "$probe"; then ACTUAL=accepted; fi
    "$listed" || die 'the drop rule was gone after the new connection was tried: the verdict proves nothing'
}

# v1_policy ACTION: the harness allowed, the peer's SSH given ACTION.
v1_policy() {
    printf 'version = 1\ndefault_action = "deny"\n\n'
    policy_rule vps-management "cidr:$ssh_source/32" host:self 22 allow 5
    policy_rule vps-peer cidr:10.98.0.2/32 host:self 22 "$1" 6
}

scenario_lockout_simulator_v1_pair() {
    local pid
    reset_manyfw
    foreign_begin
    v1_netns_setup
    wait_until 30 'the peer to reach SSH before any policy' v1_peer_connects

    v1_policy allow | stage_policy v1safe
    dry_verdict v1safe-dry v1safe v1_session
    [[ "$VERDICT" == accepted ]] || die 'the simulator refuses the v1 plan that allows the peer'
    v1_session apply v1safe 60
    expect_applied v1safe
    [[ "$(json_get "$scenario_dir/v1safe-apply.json" management.check)" == new_connection_accepted \
        && "$(json_get "$scenario_dir/v1safe-apply.json" management.connections.0.client)" == 10.98.0.2:* ]] \
        || die 'Apply did not judge the peer connection accepted'
    v1_peer_connects || die 'the simulator says accepted, a real new connection was refused'
    v1_session confirm
    fetch_session v1safe
    expect_confirmed v1safe
    ok 'safe v1 plan: simulator and new connection agree (accepted)'
    owned_table "$scenario_dir/owned-before.json"

    v1_policy deny | stage_policy v1cut
    dry_verdict v1cut-dry v1cut v1_session
    [[ "$VERDICT" == refused ]] || die 'the simulator accepts the v1 plan that cuts the peer'
    ruleset_bytes "$scenario_dir/ruleset-before.nft"
    v1_session apply v1cut 60
    fetch_session v1cut-plain
    [[ "$(session_rc v1cut-plain apply)" =~ ^[1-9][0-9]*$ ]] || die 'a v1 plan that cuts the peer was applied'
    expect_diagnostic "$scenario_dir/v1cut-plain-apply.err" 'management path:'
    ruleset_bytes "$scenario_dir/ruleset-after.nft"
    cmp -s "$scenario_dir/ruleset-before.nft" "$scenario_dir/ruleset-after.nft" \
        || die 'the refused Apply changed the ruleset'
    ok 'the v1 plan that cuts the management path was refused and changed nothing'

    # The peer's session stalls until the rollback, so it runs beside the probe.
    v1_session apply v1cut 60 --allow-management-change >"$scenario_dir/v1cut-session.log" 2>&1 &
    pid=$!
    probe_while_listed v1_drop_listed v1_peer_connects
    note "v1cut: a new connection was $ACTUAL"
    wait "$pid" || note "v1cut: the stalled peer session ended with status $?"
    expect_applied v1cut
    [[ "$VERDICT" == "$ACTUAL" ]] \
        || die "the lockout simulator says $VERDICT, a real new connection was $ACTUAL"
    wait_state rolled_back 120 "$APPLY_ID"
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    ok 'cutting v1 plan: simulator and new connection agree (refused), and it rolled back'
}

# --- NAT entries across reboots ----------------------------------------------

# A redirect of host:self, a dnat and a masquerade to a zone, as in
# examples/manyfw-v2.toml. Only the redirect is exercised with traffic.
nat_policy() {
    policy_header
    printf '[zones.wan]\ninterfaces = ["%s"]\n\n' "$1"
    policy_rule vps-management "cidr:$ssh_source/32" host:self 22 allow 5
    nat_entry vps-redirect redirect cidr:198.18.51.0/24 host:self tcp 18202 to_port 18203
    nat_entry vps-dnat dnat cidr:198.18.51.0/24 host:local-address:198.18.51.1 udp 27015 \
        to_address '"198.51.100.7"' to_port 27015
    printf '[[nat]]\nid = "vps-masquerade"\nchain = "srcnat"\naction = "masquerade"\nsource = "cidr:198.18.51.0/24"\ndestination = "zone:wan"\npriority = 10\n'
}

redirect_answers() {
    groot ip netns exec vpsclient python3 -I "$G/vps-connect.py" 198.18.51.2 198.18.51.1 18202
}

# Applies and confirms nat_policy; a healthy status with current addresses.
confirm_nat_policy() {
    local interface
    enable_forwarding
    interface=$(primary_interface)
    nat_policy "$interface" | stage_policy nat
    apply_policy apply nat 90
    confirm_new confirm
    expect_confirmed confirm
    start_listener 18203
    wait_until 30 'the redirected port to answer' redirect_answers
    expect_healthy before
    expect_status nat_host_addresses.state current
}

expect_nat_restored() {
    expect_boot_restored
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    start_listener 18203
    wait_until 30 'the redirected port to answer after the reboot' redirect_answers
}

scenario_boot_nat_restore_after_reboot() {
    reset_manyfw
    confirm_nat_policy
    owned_table "$scenario_dir/owned-before.json"
    foreign_begin reboot
    reboot_guest
    expect_nat_restored
    ok 'the reboot restored the nat chains and derived accepts, and the redirect answers'
    expect_healthy restored
    expect_status nat_host_addresses.state current
    ok 'with the same host addresses status is healthy and current'
}

# The boot restore brings the confirmed plan back as it was, with the frozen
# addresses; `status` is what reports that they changed (SECURITY, "No
# confirmation deadline"; SPECIFICATION, nat_host_addresses).
scenario_boot_nat_restore_after_address_change() {
    local interface
    reset_manyfw
    # Present at planning and gone after the boot: nothing recreates it.
    groot sh -c 'ip link add mfw-addr type dummy && ip address add 192.0.2.77/32 dev mfw-addr && ip link set mfw-addr up'
    confirm_nat_policy
    owned_table "$scenario_dir/owned-before.json"
    grep -q '192\.0\.2\.77' "$scenario_dir/owned-before.json" \
        || die 'precondition: the confirmed table does not name the address that will change'
    foreign_begin reboot
    reboot_guest
    guest_fails groot ip link show mfw-addr >/dev/null 2>&1 \
        || die 'precondition: the address survived the reboot'
    expect_nat_restored
    ok 'the boot restore restored the confirmed plan with its frozen addresses'
    status changed
    [[ "$STATUS_RC" != 0 ]] || die 'status exits 0 with changed host addresses'
    expect_status boot_restore.state restored
    expect_status nat_host_addresses.state changed
    expect_status overall degraded
    note "status conflicts: $(json_get "$STATUS_FILE" conflicts)"
    ok 'status reports the changed host addresses as degraded'
    interface=$(primary_interface)
    nat_policy "$interface" | stage_policy nat
    apply_policy replan nat 90
    confirm_new replan-confirm
    expect_confirmed replan-confirm
    expect_healthy replanned
    expect_status nat_host_addresses.state current
    ok 'a new plan and Apply freeze the current addresses'
}
