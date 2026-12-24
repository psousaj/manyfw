# shellcheck shell=bash
# Scenarios of the suites/vps-host.sh guests where another firewall manager
# owns an INPUT base chain: UFW, firewalld and netfilter-persistent with a saved
# INPUT rule (#69, ADR-0007 6). The one-step Apply path refuses there, for every
# policy shape, with an `Ownership` block reason naming that chain; relaxing it
# is an open owner decision. These prove the refusal, and the lifecycle of a
# host with no confirmed policy: none of them needs a successful Apply.

# The block reason Apply must give on this guest, word for word.
manager_input_refusal() {
    case $manager in
        ufw | iptables-persistent) echo 'Ownership { resource: "filter/INPUT", owner: Unknown }' ;;
        firewalld) echo 'Ownership { resource: "firewalld/filter_INPUT", owner: Unknown }' ;;
        *) return 1 ;;
    esac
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

# The dry run and Apply of the policy that only keeps the harness's SSH.
scenario_manager_apply_refused_foreign_input() {
    local refusal phase control="$CURRENT_DIR/cm"
    refusal=$(manager_input_refusal) || die "no refusal contract for manager $manager"
    reset_manyfw
    foreign_begin
    policy_allow | stage_policy allow
    ruleset_bytes "$scenario_dir/ruleset-before.nft"
    records_listing "$scenario_dir/records-before.txt"
    # A connection opened before both and used again after them.
    ssh_options
    ssh -o ControlMaster=yes -o "ControlPath=$control" -o ControlPersist=300 \
        "${SSH_OPTIONS[@]}" "$GUEST_USER@127.0.0.1" 'printf "%s\n" "$SSH_CONNECTION"' \
        >"$scenario_dir/connection-before.txt"
    for phase in dry apply; do
        session "$phase" allow 60
        fetch_session "$phase"
        [[ "$(session_rc "$phase" "$phase")" =~ ^[1-9][0-9]*$ ]] \
            || die "$phase was not refused: status $(session_rc "$phase" "$phase")"
        expect_diagnostic "$scenario_dir/$phase-$phase.err" 'planner refused:'
        expect_diagnostic "$scenario_dir/$phase-$phase.err" "$refusal"
        expect_diagnostic "$scenario_dir/$phase-$phase.err" \
            'one-step Apply is not supported beside another manager'
        ok "$phase refused: $refusal"
    done
    no_pending_transaction || die 'the refused Apply left a transaction pending'
    records_listing "$scenario_dir/records-after.txt"
    cmp -s "$scenario_dir/records-before.txt" "$scenario_dir/records-after.txt" \
        || die 'the refused Apply left a transaction or arm record'
    ok 'no transaction record or recovery arm was written'
    expect_no_owned_table
    ruleset_bytes "$scenario_dir/ruleset-after.nft"
    cmp -s "$scenario_dir/ruleset-before.nft" "$scenario_dir/ruleset-after.nft" \
        || die 'the refused Apply changed the ruleset'
    ok "there is no inet manyfw table and the manager's ruleset is byte-identical"
    ssh -o "ControlPath=$control" "${SSH_OPTIONS[@]}" "$GUEST_USER@127.0.0.1" \
        'printf "%s\n" "$SSH_CONNECTION"' >"$scenario_dir/connection-after.txt" \
        || die 'the connection opened before the refusals no longer works'
    cmp -s "$scenario_dir/connection-before.txt" "$scenario_dir/connection-after.txt" \
        || die 'the connection opened before the refusals did not survive them'
    vm_ssh true || die 'a new SSH connection was refused'
    ok 'SSH works over the connection opened before and over a new one'
}

# The foreign state is taken before `enable`, so the manager's ruleset after the
# reboot must equal the one ManyFW was never enabled beside. The ordering cycles
# of the guest are recorded on a boot of that state too.
scenario_manager_boot_ordering_without_policy() {
    remove_manyfw
    record_ordering_baseline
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
