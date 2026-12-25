# shellcheck shell=bash
# Scenarios of the suites/vps-host.sh guests where another firewall manager
# owns an INPUT base chain: UFW, firewalld and netfilter-persistent with saved
# INPUT rules (#69). One-step Apply works beside such a chain only on narrow
# conditions (ADR-0007, owner decision 2026-12-24; docs/SPECIFICATION.md,
# one-step Apply preconditions), writes only `inet manyfw` and names the
# manager. Some scenarios also keep the lifecycle of a host with no confirmed
# policy.
#
# Provisioning gives every manager SSH, MANAGER_PORT accepted (no policy here
# allows it) and DROPPED_PORT dropped. The probes of MANAGER_PORT come from the
# namespace client, an address no policy allows.

MANAGER_PORT=18080
DROPPED_PORT=18081

# The manager and chain that the notice and the refusals name on this guest.
manager_input_chain() {
    case $manager in
        ufw) echo 'ufw: filter/INPUT' ;;
        firewalld) echo 'firewalld: firewalld/filter_INPUT' ;;
        iptables-persistent | iptables-services) echo 'iptables: filter/INPUT' ;;
        *) return 1 ;;
    esac
}

# The stock Ubuntu 24.04 cloud image with firewalld has an ordering cycle of
# its own through network-pre.target: cloud-init.service is before
# sysinit.target and after the network, firewalld is before network-pre.target
# and after it. systemd breaks it by deleting a job, which one varies by boot
# (runs 51624455707 and 51630276585: networkd-wait-online, cloud-init.service,
# or manyfw-restore and then firewalld). Cloud-init has configured the guest by
# then, netplan keeps the network, so the shard disables it the documented way
# to have a boot without that cycle; the last scenario enables it again.
disable_cloud_init() {
    groot touch /etc/cloud/cloud-init.disabled || die 'cannot disable cloud-init'
}

# record_systemd_state PREFIX: what systemd answers for firewalld's state and
# job and for its unit search path, raw. Recorded, never judged.
record_systemd_state() {
    groot systemctl show --property=ActiveState --property=Job firewalld.service \
        >"$1-firewalld-state.txt" 2>&1 || true
    groot systemctl show --property=UnitPath >"$1-unit-path.txt" 2>&1 || true
}

# The cycle reports of the systemd boot journal FILE, one per line.
ordering_cycle_lines() {
    grep -iE 'systemd\[[0-9]+\]: .*(ordering cycle|dependency cycle)' "$1" || true
}

boot_journal() {
    groot journalctl -b --no-pager -o short-monotonic >"$1" || die 'cannot read the boot journal'
    grep -qE 'systemd\[[0-9]+\]: ' "$1" || die "$1 holds no systemd message: it is not a boot journal"
}

expect_no_ordering_cycle() {
    local lines
    lines=$(ordering_cycle_lines "$1")
    [[ -z "$lines" ]] \
        || die "this boot has an ordering cycle with cloud-init disabled, so the guest cannot show ManyFW's ordering: $lines"
}

scenario_manager_enable_without_policy() {
    remove_manyfw
    foreign_begin
    ruleset_bytes "$scenario_dir/ruleset-before.nft"
    enable_manyfw first
    unit_state_checks
    enable_manyfw second
    unit_state_checks
    ruleset_bytes "$scenario_dir/ruleset-after.nft"
    cmp -s "$scenario_dir/ruleset-before.nft" "$scenario_dir/ruleset-after.nft" \
        || die 'enable changed the ruleset of a host with no confirmed plan'
    expect_no_owned_table
    ok 'enable, twice, installed and enabled the services and left the ruleset byte-identical'
}

# What systemd orders is units. ufw.service and netfilter-persistent are
# oneshot: active means their rules are loaded. firewalld.service is Type=dbus
# and is active once it has its bus name, which it takes before it loads its
# rules (run 51683574382, where the restore validated a host without them). So
# the journals of the restore and the manager of this boot are kept, as NAME's
# evidence of what came first; nothing is judged from them.
record_restore_order() {
    local service
    local -a units=(-u manyfw-restore.service)
    for service in $(manager_services); do units+=(-u "$service"); done
    groot journalctl -b --no-pager -o short-monotonic "${units[@]}" >"$scenario_dir/$1-restore-order.txt" \
        || die 'cannot read the journal of the restore and the manager'
}

# The foreign state is taken before `enable`, so the manager's ruleset after the
# reboot must equal the one ManyFW was never enabled beside. The ordering cycles
# of the guest are recorded on a boot of that state too. The order asserted is of
# the units, which for firewalld is not the order of its rules; with no
# confirmed policy the restore validates nothing that would tell.
scenario_manager_boot_ordering_without_policy() {
    remove_manyfw
    record_ordering_baseline
    [[ "$manager" != firewalld ]] || expect_no_ordering_cycle "$scenario_dir/baseline-journal.txt"
    foreign_begin reboot
    enable_manyfw enable
    reboot_guest
    boot_result "$scenario_dir/boot-restore.json"
    [[ "$(json_get "$scenario_dir/boot-restore.json" status)" == no_confirmed_plan ]] \
        || die "the boot restore did not find nothing to restore: $(cat "$scenario_dir/boot-restore.json")"
    [[ "$(json_get "$scenario_dir/boot-restore.json" boot_id)" == "$(boot_id)" ]] \
        || die 'the boot restore result is not from this boot'
    ok 'the boot restore ran in this boot and had nothing to restore'
    expect_no_owned_table
    expect_boot_order
    status no-plan
    expect_status boot_restore.state no_confirmed_plan
    expect_status owned_table.state none
    expect_status overall no_confirmed_plan
    ok 'status reports no confirmed plan and no inet manyfw table'
}

scenario_manager_disable_without_policy() {
    reset_manyfw
    foreign_begin
    ruleset_bytes "$scenario_dir/ruleset-before.nft"
    expect_disable_removes_only_manyfw
    ruleset_bytes "$scenario_dir/ruleset-after.nft"
    cmp -s "$scenario_dir/ruleset-before.nft" "$scenario_dir/ruleset-after.nft" \
        || die "disable changed the manager's ruleset"
    ok "the manager's ruleset is byte-identical"
}

# --- one-step Apply beside the manager ---------------------------------------

manager_probe() {
    groot ip netns exec vpsclient python3 -I "$G/vps-connect.py" 198.18.51.2 198.18.51.1 "$MANAGER_PORT"
}
# The same listener from this host, which loopback reaches whatever the policy.
manager_port_listening() {
    groot python3 -I "$G/vps-connect.py" 198.18.51.1 198.18.51.1 "$MANAGER_PORT"
}
expect_manager_port_open() {
    wait_until 30 "the port the manager allows, from the client ($1)" manager_probe
    ok "$1: the port the manager allows is reachable from the client"
}
# The client's connection to MANAGER_PORT is dropped by the deny default.
expect_port_dropped() {
    wait_until 30 "the listener on the port the manager allows ($1)" manager_port_listening
    guest_fails manager_probe >"$scenario_dir/$1-client.txt" 2>&1 \
        || die "the deny default admits the port the manager allows ($1)"
    # A dropped SYN times out; a client path that is down fails another way.
    grep -q 'timed out' "$scenario_dir/$1-client.txt" \
        || die "the client was not refused by a drop: $(cat "$scenario_dir/$1-client.txt")"
}
expect_manager_port_closed() {
    expect_port_dropped "$1"
    ok "$1: the port the manager allows and the policy does not is dropped"
}

# would_apply_notice FILE CHAIN: the one notice of a would-apply dry run, which
# names CHAIN and says that the deny default closes ports.
would_apply_notice() {
    python3 -I -c 'import json,sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["status"] == "would_apply", report["status"]
found = [w for w in report["warnings"] if "this host also has INPUT rules (" in w]
assert len(found) == 1, report["warnings"]
for text in (sys.argv[2], "that ManyFW does not manage",
             "deny default closes the ports they allow"):
    assert text in found[0], (text, found[0])
print(found[0])' "$1" "$2"
}

# apply_beside_manager NAME: the dry run, Apply and confirm of the policy that
# keeps only the harness's SSH, each with its notice, and the manager's rules
# as they were. Sets APPLY_ID.
apply_beside_manager() {
    local name=$1 chain notice
    chain=$(manager_input_chain) || die "no coexistence contract for manager $manager"
    policy_allow | stage_policy allow
    snapshot_foreign "$scenario_dir/$name-manager-before.json" ordered
    session dry allow 90
    fetch_session "$name"
    [[ "$(session_rc "$name" dry)" == 0 ]] \
        || die "the dry run was refused: $(tail -1 "$scenario_dir/$name-dry.err" 2>/dev/null)"
    notice=$(would_apply_notice "$scenario_dir/$name-dry.json" "$chain") \
        || die "the dry run has no notice naming $chain: $(cat "$scenario_dir/$name-dry.json")"
    ok "the dry run would apply, with a notice naming $chain"
    apply_policy "$name" allow 90
    grep -qF -- "warning: $notice" "$scenario_dir/$name-apply.err" \
        || die "Apply's review does not carry the dry run's notice"
    ok 'Apply printed the same notice as a warning'
    confirm_new "$name"
    expect_confirmed "$name"
    vm_ssh true || die 'the harness source cannot open a new SSH connection'
    ok 'a new connection confirmed, and SSH from the harness source is accepted'
    snapshot_foreign "$scenario_dir/$name-manager-after.json" ordered
    cmp -s "$scenario_dir/$name-manager-before.json" "$scenario_dir/$name-manager-after.json" \
        || die "Apply changed the manager's rules"
    ok "the manager's rules are unchanged"
}

# --- refusals beside the manager ---------------------------------------------

# The diagnostic of the refusal that ends the stderr FILE.
refusal_diagnostic() {
    python3 -I -c 'import json,sys
lines = [line for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
report = json.loads(lines[-1])
assert report["status"] == "error", report
print(report["diagnostic"])' "$1"
}

# conflict_refusal DIAGNOSTIC RULE: refused because RULE is (possibly) shadowed,
# and for no ownership reason: every other condition holds.
conflict_refusal() {
    [[ "$1" == *"allow rule $2 conflicts with "* || "$1" == *"allow rule $2 may conflict with "* ]] \
        || die "the refusal is not a conflict of rule $2: $1"
    [[ "$1" != *'Ownership {'* ]] || die "the refusal also has an ownership reason: $1"
}
# unread_refusal DIAGNOSTIC CHAIN: refused for a statement that is not read.
unread_refusal() {
    local needle
    for needle in "one-step Apply is not supported beside another manager's INPUT chain (" \
        "$2" 'statements this analysis cannot read'; do
        [[ "$1" == *"$needle"* ]] || die "the refusal does not say '$needle': $1"
    done
}

# expect_refused_beside POLICY CHECK ARGUMENT: the planner refuses the dry run
# and Apply of the staged POLICY, CHECK accepts the diagnostic, and nothing
# changes.
expect_refused_beside() {
    local policy=$1 check=$2 argument=$3 phase diagnostic
    ruleset_bytes "$scenario_dir/ruleset-before.nft"
    records_listing "$scenario_dir/records-before.txt"
    for phase in dry apply; do
        session "$phase" "$policy" 60
        fetch_session "$phase"
        [[ "$(session_rc "$phase" "$phase")" =~ ^[1-9][0-9]*$ ]] \
            || die "$phase was not refused: status $(session_rc "$phase" "$phase")"
        diagnostic=$(refusal_diagnostic "$scenario_dir/$phase-$phase.err") \
            || die "$phase left no refusal: $(tail -1 "$scenario_dir/$phase-$phase.err" 2>/dev/null)"
        [[ "$diagnostic" == *'planner refused:'* ]] || die "not a planner refusal: $diagnostic"
        "$check" "$diagnostic" "$argument"
        note "$phase diagnostic: $diagnostic"
        ok "$phase was refused: $check $argument"
    done
    no_pending_transaction || die 'the refused Apply left a transaction pending'
    records_listing "$scenario_dir/records-after.txt"
    cmp -s "$scenario_dir/records-before.txt" "$scenario_dir/records-after.txt" \
        || die 'the refused Apply left a transaction or arm record'
    expect_no_owned_table
    ruleset_bytes "$scenario_dir/ruleset-after.nft"
    cmp -s "$scenario_dir/ruleset-before.nft" "$scenario_dir/ruleset-after.nft" \
        || die 'the refused Apply changed the ruleset'
    vm_ssh true || die 'a new SSH connection was refused'
    ok 'nothing was applied: no transaction, record or table, and the ruleset is byte-identical'
}

# unread_rule add|remove, through the manager (guest/vps-unread-rule.sh).
unread_rule() { groot sh "$G/vps-unread-rule.sh" "$1" "$manager" || die "cannot $1 the unread rule"; }

# The IPv4 SSH allow plus an IPv6 one. UFW's `rt` drop and firewalld's
# reverse-path drop are never proven not to match.
policy_allow_ipv6() {
    policy_allow
    policy_rule vps-management-v6 cidr:::/0 host:self 22 allow 6
}

scenario_manager_apply_beside_manager() {
    reset_manyfw
    start_listener "$MANAGER_PORT"
    expect_manager_port_open before-apply
    foreign_begin
    apply_beside_manager beside
    expect_manager_port_closed applied
    expect_healthy beside
    ok 'status is healthy beside the manager'
}

# Beside firewalld the restore must have waited for firewalld's own report
# that its rules are loaded (#68): the unit is started before they are.
expect_manager_wait() {
    [[ "$manager" == firewalld ]] || return 0
    [[ "$(json_get "$1" waited_for.0.manager)" == firewalld \
        && "$(json_get "$1" waited_for.0.state)" == RUNNING ]] \
        || die "the boot restore did not wait for firewalld to report RUNNING: $(cat "$1")"
    note "the restore waited $(json_get "$1" waited_for.0.waited_ms) ms for firewalld to report RUNNING"
}

# The restore runs after the manager, on the rules it has loaded again.
scenario_manager_coexistence_survives_reboot() {
    remove_manyfw
    record_ordering_baseline
    [[ "$manager" != firewalld ]] || expect_no_ordering_cycle "$scenario_dir/baseline-journal.txt"
    reset_manyfw
    apply_beside_manager beside
    start_listener "$MANAGER_PORT"
    expect_manager_port_closed applied
    owned_table "$scenario_dir/owned-before.json"
    foreign_begin reboot
    reboot_guest
    record_restore_order rebooted
    expect_boot_restored
    [[ "$(json_get "$scenario_dir/boot-restore.json" transaction_id)" == "$APPLY_ID" ]] \
        || die 'the restore used another transaction than the confirmed one'
    expect_manager_wait "$scenario_dir/boot-restore.json"
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    ok 'the reboot restored the confirmed table beside the manager'
    expect_no_restore_warning
    expect_boot_order
    start_listener "$MANAGER_PORT"
    expect_manager_port_closed rebooted
    vm_ssh true || die 'the harness source cannot open a new SSH connection'
    expect_healthy rebooted
    ok 'status is healthy and SSH works after the reboot'
}

scenario_manager_shadowed_allow_refused() {
    reset_manyfw
    foreign_begin
    {
        policy_allow
        policy_rule vps-shadowed cidr:198.18.51.0/24 host:self "$DROPPED_PORT" allow 10
    } | stage_policy shadowed
    expect_refused_beside shadowed conflict_refusal vps-shadowed
    ok 'an allow the manager drops is refused as a conflict'
}

scenario_manager_unread_rule_refused() {
    local chain
    chain=$(manager_input_chain) || die "no coexistence contract for manager $manager"
    reset_manyfw
    unread_rule add
    foreign_begin
    policy_allow | stage_policy unread
    expect_refused_beside unread unread_refusal "$chain"
    unread_rule remove
    # The manager's own change: the foreign state is compared from here.
    foreign_begin
    apply_beside_manager removed
    expect_healthy removed
    ok 'without the unread rule the same policy applies'
}

# A manager's rules change after a confirmed Apply. Nothing watches them, so
# `status` and the next boot restore must show it.
scenario_manager_changed_after_apply() {
    local service detail
    reset_manyfw
    apply_beside_manager first
    expect_healthy before
    unread_rule add
    status changed
    [[ "$STATUS_RC" != 0 ]] || die 'status exits 0 beside a rule it cannot read'
    expect_status overall degraded
    expect_status owned_table.state in_sync
    expect_status conflicts.state refused
    detail=$(json_get "$STATUS_FILE" conflicts.details)
    [[ "$detail" == *'statements this analysis cannot read'* ]] \
        || die "status does not say why: $detail"
    expect_next_boot "$NEXT_BOOT_REFUSES"
    note "status conflicts: refused $detail"
    ok 'status reports conflicts refused for the unread statement and a restore that would refuse, and is degraded'
    snapshot_foreign "$scenario_dir/reboot-manager-before.json" reboot
    reboot_guest
    # The refusal is what shows that the restore saw the manager's whole ruleset.
    record_restore_order changed
    expect_restore_refused changed
    expect_manager_wait "$scenario_dir/changed-boot-restore.json"
    detail=$(json_get "$scenario_dir/changed-boot-restore.json" detail)
    [[ "$detail" == *'statements this analysis cannot read'* ]] \
        || die "the boot restore does not say why: $detail"
    note "boot restore: refused $detail"
    expect_no_owned_table
    for service in $(manager_services); do
        groot systemctl is-active --quiet "$service" || die "$service did not start at boot"
    done
    snapshot_foreign "$scenario_dir/reboot-manager-after.json" reboot
    cmp -s "$scenario_dir/reboot-manager-before.json" "$scenario_dir/reboot-manager-after.json" \
        || die "the manager's rules differ after the reboot"
    vm_ssh true || die 'the harness source cannot open a new SSH connection'
    ok 'the boot restore refused without a ManyFW table, and the manager started with its rules'
    unread_rule remove
    foreign_begin
    apply_beside_manager again
    expect_healthy again
    ok 'without the unread rule a new Apply and confirm return status to healthy'
}

# --- a shadowed allow at boot (UFW) ------------------------------------------

# A documentation address (TEST-NET-3), never the harness's source. UFW's drop
# of it, ahead of its SSH accept, shadows part of an any-source allow of SSH.
SHADOW_ADDRESS=203.0.113.9
# How the finding about that allow starts, definite or possible.
SHADOW_FINDING='allow rule vps-anywhere '
ufw_shadow_add() {
    groot sh -c 'touch /etc/mfw-vps/shadow-deny && ufw insert 1 deny from "$1"' sh "$SHADOW_ADDRESS" \
        || die 'test bed: ufw cannot insert the deny'
}
ufw_shadow_remove() {
    groot sh -c 'ufw delete deny from "$1" && rm -f /etc/mfw-vps/shadow-deny' sh "$SHADOW_ADDRESS" \
        || die 'ufw cannot delete the deny'
}

# The any-source allow, confirmed while nothing shadows it. Sets APPLY_ID.
confirm_any_source() {
    policy_any_source | stage_policy any
    apply_policy any any 90
    confirm_new any
    expect_confirmed any
    expect_healthy before
}

scenario_manager_ufw_boot_restore_shadowed_allow() {
    remove_manyfw
    record_ordering_baseline
    reset_manyfw
    start_listener "$MANAGER_PORT"
    expect_manager_port_open before-apply
    foreign_begin reboot
    confirm_any_source
    expect_manager_port_closed applied
    ok 'an any-source SSH allow is confirmed and healthy beside UFW'
    ufw_shadow_add
    expect_status_shadowed shadowed "$SHADOW_FINDING"
    owned_table "$scenario_dir/owned-before.json"
    snapshot_foreign "$scenario_dir/reboot-manager-before.json" reboot
    reboot_guest
    record_restore_order rebooted
    expect_boot_restored
    [[ "$(json_get "$scenario_dir/boot-restore.json" transaction_id)" == "$APPLY_ID" ]] \
        || die 'the restore used another transaction than the confirmed one'
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    ok 'the reboot restored the confirmed table beside the deny'
    expect_restore_warning vps-anywhere "$SHADOW_FINDING"
    expect_boot_order
    start_listener "$MANAGER_PORT"
    expect_manager_port_closed rebooted
    vm_ssh true || die 'the harness source cannot open a new SSH connection'
    expect_status_shadowed rebooted "$SHADOW_FINDING"
    expect_status_shadowed_restore "$SHADOW_FINDING"
    snapshot_foreign "$scenario_dir/reboot-manager-after.json" reboot
    cmp -s "$scenario_dir/reboot-manager-before.json" "$scenario_dir/reboot-manager-after.json" \
        || die "UFW's rules differ after the reboot"
    ok "SSH works and UFW's rules are unchanged"
    ufw_shadow_remove
    expect_healthy_after_shadow removed
}

# The same deny beside a statement the analysis cannot read: the control is the
# scenario above, so the refusal here is the unread rule's.
scenario_manager_ufw_boot_restore_shadowed_and_unread_refused() {
    local detail
    reset_manyfw
    foreign_begin reboot
    confirm_any_source
    ufw_shadow_add
    unread_rule add
    status mixed
    [[ "$STATUS_RC" != 0 ]] || die 'status exits 0 beside a rule it cannot read'
    expect_status overall degraded
    expect_status conflicts.state refused
    expect_next_boot "$NEXT_BOOT_REFUSES"
    note "status conflicts: refused $(json_get "$STATUS_FILE" conflicts.details)"
    snapshot_foreign "$scenario_dir/reboot-manager-before.json" reboot
    reboot_guest
    record_restore_order mixed
    expect_restore_refused mixed
    detail=$(json_get "$scenario_dir/mixed-boot-restore.json" detail)
    [[ "$detail" == *'statements this analysis cannot read'* ]] \
        || die "the boot restore does not say why: $detail"
    note "boot restore: refused $detail"
    expect_no_restore_warning "$scenario_dir/mixed-boot-restore.json"
    expect_no_owned_table
    snapshot_foreign "$scenario_dir/reboot-manager-after.json" reboot
    cmp -s "$scenario_dir/reboot-manager-before.json" "$scenario_dir/reboot-manager-after.json" \
        || die "UFW's rules differ after the reboot"
    vm_ssh true || die 'the harness source cannot open a new SSH connection'
    ok 'a shadowed allow plus an unread statement refuses the whole restore'
    unread_rule remove
    ufw_shadow_remove
    # UFW's own changes: the foreign state is compared from here.
    foreign_begin
}

# An allow of both families of a port UFW does not open.
DUAL_PORT=18082
# UFW disabled, and a boot that never loaded it, so that no chain of it is
# left. The cleanup enables it again while the marker is there.
ufw_deactivate() {
    local tables
    groot sh -c 'touch /etc/mfw-vps/ufw-disabled && ufw disable' || die 'test bed: cannot disable UFW'
    reboot_guest
    groot ufw status >"$scenario_dir/ufw-inactive.txt" || die 'cannot read the status of UFW'
    grep -qx 'Status: inactive' "$scenario_dir/ufw-inactive.txt" \
        || die "test bed: UFW is not inactive: $(cat "$scenario_dir/ufw-inactive.txt")"
    tables=$(groot /usr/sbin/nft list tables) || die 'cannot list the nftables tables'
    ! grep -qxE 'table ip6? filter' <<<"$tables" \
        || die "test bed: UFW is disabled, yet its filter table is there: $tables"
}
# UFW as provisioned again, SSH allowed before it is enabled; both families
# must drop by default, or the test bed changed.
ufw_activate() {
    local family
    groot sh -c 'set -e
grep -qx IPV6=yes /etc/default/ufw
ufw allow 22/tcp
ufw default deny incoming
ufw --force enable
rm -f /etc/mfw-vps/ufw-disabled' || die 'test bed: cannot enable UFW with IPv6 and a deny default'
    for family in ip ip6; do
        groot /usr/sbin/nft list chain "$family" filter INPUT >"$scenario_dir/ufw-$family-input.nft" \
            || die "test bed changed: there is no $family filter INPUT chain"
        grep -qF 'hook input priority filter; policy drop;' "$scenario_dir/ufw-$family-input.nft" \
            || die "test bed changed: $family filter INPUT does not drop by default"
    done
}

# UFW enabled after the policy was confirmed drops the allow by default in both
# families: the findings about the two are one shadowed allow, not another
# obstacle, and the restore proceeds with a warning.
scenario_manager_ufw_boot_restore_shadowed_dualstack() {
    local finding='allow rule vps-dual '
    # With UFW enabled, as on the boot whose order is checked.
    remove_manyfw
    record_ordering_baseline
    ufw_deactivate
    reset_manyfw
    {
        policy_allow
        policy_rule vps-dual any host:self "$DUAL_PORT" allow 10
    } | stage_policy dual
    apply_policy dual dual 90
    confirm_new dual
    expect_confirmed dual
    expect_healthy before
    ok 'with UFW disabled an allow of both families is confirmed and healthy'
    ufw_activate
    vm_ssh true || die 'the harness source cannot open a new SSH connection'
    # UFW's own changes are over: the foreign state is compared from here.
    foreign_begin reboot
    expect_status_shadowed enabled "$finding"
    owned_table "$scenario_dir/owned-before.json"
    snapshot_foreign "$scenario_dir/reboot-manager-before.json" reboot
    reboot_guest
    record_restore_order rebooted
    expect_boot_restored
    [[ "$(json_get "$scenario_dir/boot-restore.json" transaction_id)" == "$APPLY_ID" ]] \
        || die 'the restore used another transaction than the confirmed one'
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    ok "the reboot restored the confirmed table beside UFW's deny defaults"
    expect_restore_warning vps-dual "$finding"
    expect_boot_order
    start_listener "$MANAGER_PORT"
    expect_manager_port_closed rebooted
    vm_ssh true || die 'the harness source cannot open a new SSH connection'
    expect_status_shadowed rebooted "$finding"
    expect_status_shadowed_restore "$finding"
    snapshot_foreign "$scenario_dir/reboot-manager-after.json" reboot
    cmp -s "$scenario_dir/reboot-manager-before.json" "$scenario_dir/reboot-manager-after.json" \
        || die "UFW's rules differ after the reboot"
    ok "SSH works and UFW's rules are unchanged"
}

scenario_manager_ipv6_allow_refused() {
    reset_manyfw
    foreign_begin
    policy_allow_ipv6 | stage_policy ipv6
    expect_refused_beside ipv6 conflict_refusal vps-management-v6
    ok 'an IPv6 allow is refused as a possible conflict'
}

# netfilter-persistent: the product did not test an IPv6 allow beside it, so
# the outcome is recorded and not judged. Only a dry run: nothing is applied.
scenario_manager_ipv6_allow_observed() {
    local rc diagnostic
    reset_manyfw
    foreign_begin
    policy_allow_ipv6 | stage_policy ipv6
    ruleset_bytes "$scenario_dir/ruleset-before.nft"
    session dry ipv6 60
    fetch_session ipv6
    rc=$(session_rc ipv6 dry)
    if [[ "$rc" == 0 ]]; then
        note "IPv6 allow: $(json_get "$scenario_dir/ipv6-dry.json" status)"
    elif [[ "$rc" =~ ^[1-9][0-9]*$ ]]; then
        diagnostic=$(refusal_diagnostic "$scenario_dir/ipv6-dry.err") \
            || die "the dry run failed without a diagnostic: $(tail -1 "$scenario_dir/ipv6-dry.err")"
        note "IPv6 allow: refused: $diagnostic"
    else
        die "the dry run left no status: $rc"
    fi
    expect_no_owned_table
    ruleset_bytes "$scenario_dir/ruleset-after.nft"
    cmp -s "$scenario_dir/ruleset-before.nft" "$scenario_dir/ruleset-after.nft" \
        || die 'the dry run changed the ruleset'
    ok 'the outcome of an IPv6 allow is recorded and the dry run changed nothing'
}

scenario_manager_disable_after_coexistence() {
    reset_manyfw
    start_listener "$MANAGER_PORT"
    expect_manager_port_open before-apply
    ruleset_bytes "$scenario_dir/ruleset-before.nft"
    apply_beside_manager beside
    expect_manager_port_closed applied
    foreign_begin
    expect_disable_removes_only_manyfw
    ruleset_bytes "$scenario_dir/ruleset-after.nft"
    cmp -s "$scenario_dir/ruleset-before.nft" "$scenario_dir/ruleset-after.nft" \
        || die 'the ruleset after disable is not the one before ManyFW'
    ok 'the ruleset after disable is byte-identical to the one before Apply'
    expect_manager_port_open disabled
}

# A boot of the stock image can delete a job SSH needs to break its cycle, and
# which job differs from boot to boot.
STOCK_BOOTS=4
# reboot_stock_guest NAME [ENABLE_STATUS]: reboot_guest for that image. A boot
# that brings no SSH, and whose own serial log shows such a deletion, is a
# recorded finding and is reset again, up to STOCK_BOOTS boots in all; after
# `enable`, which exited ENABLE_STATUS, only when `enable` reported a cycle that
# fits it (lib/ordering-cycles.py). Such a boot is given up after 80 of the 150 s
# any reboot gets; every other one keeps them all. Sets LOST_BOOTS.
reboot_stock_guest() {
    local name=$1 enable_rc=${2:-} old boot offset serial finding
    LOST_BOOTS=0
    groot sync
    old=$(boot_id) || die 'cannot read the boot ID before the reset'
    for ((boot = 1; boot <= STOCK_BOOTS; boot++)); do
        offset=$(stat -c %s "$CURRENT_DIR/serial.log") || die 'there is no serial log'
        reset_guest
        if new_boot_within 80 "$old"; then
            finish_boot
            return 0
        fi
        serial="$scenario_dir/$name-boot$boot-serial.log"
        tail -c +$((offset + 1)) "$CURRENT_DIR/serial.log" >"$serial" || die 'cannot read the serial log'
        if ! finding=$(python3 -I "$KVM_DIR/lib/ordering-cycles.py" lost-ssh "$serial" \
            2>"$scenario_dir/$name-lost-ssh.err"); then
            if new_boot_within 70 "$old"; then
                finish_boot
                return 0
            fi
            die "the guest did not come back with a new boot ID after the reset ($name): $(cat "$scenario_dir/$name-lost-ssh.err")"
        fi
        note "$name, boot $boot: $finding"
        LOST_BOOTS=$boot
        [[ -z "$enable_rc" ]] \
            || python3 -I "$KVM_DIR/lib/ordering-cycles.py" enable "$enable_rc" "$scenario_dir/enable.json" \
                "$serial" >"$scenario_dir/$name-boot$boot-enable.txt" 2>"$scenario_dir/$name-enable.err" \
            || die "what enable said does not fit the boot that lost SSH: $(cat "$scenario_dir/$name-enable.err")"
    done
    die "boot_without_ssh_after_cycle: none of $STOCK_BOOTS boots answered SSH ($name)"
}

# The stock image as a user has it, foreign cycle included. Which job systemd
# deletes is not ManyFW's to choose, so either outcome passes: the restore ran
# and had nothing to restore, or it was deleted and status says it did not run.
# The image's ordering graph has that cycle at every boot, so the boot before
# `enable` must log one (without it the bed has changed) and `enable` must report
# one, or say it could not check, whatever job systemd deletes afterwards
# (lib/ordering-cycles.py enable). It exits 1 when the cycle runs through a
# ManyFW unit, so it is not run through enable_manyfw.
# Last in its shard: on such a boot firewalld itself may not start.
scenario_manager_stock_image_foreign_cycle() {
    local enabled_in restored_in recorded firewalld cycles enable_rc=0 finding findings
    remove_manyfw
    groot rm -f /etc/cloud/cloud-init.disabled || die 'cannot enable cloud-init again'
    reboot_stock_guest pre-enable
    boot_journal "$scenario_dir/pre-enable-journal.txt"
    cycles=$(ordering_cycle_lines "$scenario_dir/pre-enable-journal.txt")
    note "ordering cycle lines before enable: ${cycles:-none}"
    if [[ -z "$cycles" ]]; then
        note 'stock_image_has_no_cycle'
        die 'stock_image_has_no_cycle: the boot before enable, cloud-init enabled, logged no ordering cycle: the test bed changed, and nothing here would require enable to report one'
    fi
    # systemd may have deleted it on that boot; the comparison needs its rules.
    groot systemctl start firewalld.service || die 'cannot start firewalld'
    record_systemd_state "$scenario_dir/pre-enable"
    foreign_begin reboot
    groot manyfw enable >"$scenario_dir/enable.json" 2>"$scenario_dir/enable.err" || enable_rc=$?
    note "enable exited $enable_rc: $(cat "$scenario_dir/enable.json")"
    note "enable stderr: $(cat "$scenario_dir/enable.err")"
    unit_state_checks
    enabled_in=$(boot_id) || die 'cannot read the boot ID'
    reboot_stock_guest enabled "$enable_rc"
    boot_journal "$scenario_dir/journal.txt"
    cycles=$(ordering_cycle_lines "$scenario_dir/journal.txt")
    note "ordering cycle lines after enable: ${cycles:-none}"
    firewalld=$(groot systemctl is-active firewalld.service || true)
    note "firewalld.service after the reboot: ${firewalld:-unknown}"
    # Kept before the verdict, so that a failing one leaves the boot's outcome.
    boot_result "$scenario_dir/boot-restore.json"
    note "boot restore: $(cat "$scenario_dir/boot-restore.json")"
    findings=$(python3 -I "$KVM_DIR/lib/ordering-cycles.py" enable "$enable_rc" "$scenario_dir/enable.json" \
        "$scenario_dir/journal.txt" 2>"$scenario_dir/enable-cycle.err") \
        || die "what enable said does not fit this image: $(cat "$scenario_dir/enable-cycle.err")"
    while IFS= read -r finding; do note "$finding"; done <<<"$findings"
    [[ "$enable_rc" == 0 ]] || grep -q '^ERROR: restore_ordering_cycle:' "$scenario_dir/enable.err" \
        || die "enable exited $enable_rc without its error line: $(cat "$scenario_dir/enable.err")"
    ok "enable installed and enabled the units; ${findings%%$'\n'*}"
    recorded=$(json_get "$scenario_dir/boot-restore.json" boot_id)
    restored_in=$(boot_id) || die 'cannot read the boot ID'
    status stock
    # With no confirmed policy the overall grade ignores the items: only
    # boot_restore tells a restore that did not run.
    [[ "$STATUS_RC" != 0 ]] || die 'status exits 0 with no confirmed policy'
    expect_status overall no_confirmed_plan
    expect_status owned_table.state none
    expect_no_owned_table
    if grep -qE 'systemd\[[0-9]+\]: .*Job manyfw-restore\.service/start deleted to break ordering cycle' \
        "$scenario_dir/journal.txt"; then
        note 'restore branch: systemd deleted manyfw-restore.service'
        # What enable left, or the result of a boot without SSH whose restore
        # did run.
        [[ "$(json_get "$scenario_dir/boot-restore.json" status)" == pending_next_boot \
            && "$recorded" == "$enabled_in" ]] \
            || [[ "$LOST_BOOTS" != 0 && "$(json_get "$scenario_dir/boot-restore.json" status)" == no_confirmed_plan \
                && "$recorded" != "$enabled_in" && "$recorded" != "$restored_in" ]] \
            || die "a deleted restore left another result: $(cat "$scenario_dir/boot-restore.json")"
        expect_status boot_restore.state not_run_this_boot
        ok 'systemd deleted the restore job, and status reports that it did not run this boot'
    else
        note 'restore branch: the restore ran'
        [[ "$(json_get "$scenario_dir/boot-restore.json" status)" == no_confirmed_plan \
            && "$recorded" == "$restored_in" ]] \
            || die "the restore neither ran nor was deleted: $(cat "$scenario_dir/boot-restore.json")"
        expect_status boot_restore.state no_confirmed_plan
        ok 'the restore ran in this boot and had nothing to restore'
    fi
    groot systemctl start firewalld.service || die 'cannot start firewalld'
}
