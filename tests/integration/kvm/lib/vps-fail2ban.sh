# shellcheck shell=bash
# fail2ban beside ManyFW (#69): the distribution's package and sshd jail on an
# Ubuntu guest with no other manager, with real rules. The coexistence contract
# (docs/SECURITY.md) is what is judged: an allow a fail2ban reject reaches is
# refused, `status` reports what a dry run of the confirmed policy says,
# fail2ban's rules are never written, and the harness is never cut off. What
# the contract does not decide is recorded: whether fail2ban has a chain before
# any ban, what an allow from the harness source alone gets, what is refused
# after a ban ended, and what the boot restore does when fail2ban starts after
# it. Provisioning leaves fail2ban installed and disabled.

# A documentation address (TEST-NET-3), never the harness's source.
F2B_ADDRESS=203.0.113.9
F2B_CONFIG=/etc/fail2ban/jail.d/zz-mfw-vps.conf

# Stopped, with no ban remembered.
fail2ban_stop() {
    groot sh -c 'systemctl disable --now fail2ban >/dev/null 2>&1
rm -f /var/lib/fail2ban/fail2ban.sqlite3
! systemctl is-active --quiet fail2ban' || die 'cannot stop fail2ban'
}
# fail2ban_configure default|BANACTION: the harness's source is never banned,
# and a ban outlasts the scenario unless it says otherwise.
fail2ban_configure() {
    {
        printf '[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 %s\nbantime = 3600\n' "$ssh_source"
        [[ "$1" == default ]] || printf 'banaction = %s\n' "$1"
    } >"$scenario_dir/jail.conf"
    vm_scp_to "$scenario_dir/jail.conf" /tmp/mfw-vps-jail.conf >/dev/null
    groot install -m 0644 /tmp/mfw-vps-jail.conf "$F2B_CONFIG" || die 'cannot configure fail2ban'
}
fail2ban_jail() { groot fail2ban-client status sshd; }
fail2ban_start() {
    groot systemctl enable --now fail2ban || die 'cannot start fail2ban'
    wait_until 60 'the sshd jail of fail2ban' fail2ban_jail
}

# Whether fail2ban's ban of the address is loaded in the kernel.
fail2ban_holds() {
    groot /usr/sbin/nft --json list ruleset >"$scenario_dir/holds.json" || die 'cannot list the ruleset'
    python3 -I "$KVM_DIR/lib/nft-input.py" holds "$F2B_ADDRESS" "$scenario_dir/holds.json"
}
# Fails for a ban that stays; a listing that cannot be read stops the scenario.
fail2ban_released() {
    local status=0
    fail2ban_holds || status=$?
    case $status in
        0) return 1 ;;
        1) return 0 ;;
        *) die "cannot tell whether the ban is still loaded (status $status)" ;;
    esac
}
fail2ban_ban() {
    groot fail2ban-client set sshd banip "$F2B_ADDRESS" >/dev/null || die 'fail2ban refused to ban'
    wait_until 30 "the ban of $F2B_ADDRESS in the ruleset" fail2ban_holds
}

# fail2ban_save NAME: the real ruleset, and what it puts on INPUT. Sets
# F2B_CHAINS.
fail2ban_save() {
    groot /usr/sbin/nft -s list ruleset >"$scenario_dir/$1-ruleset.nft" || die 'cannot list the ruleset'
    groot /usr/sbin/nft --json list ruleset >"$scenario_dir/$1-ruleset.json" || die 'cannot list the ruleset'
    groot iptables-save >"$scenario_dir/$1-iptables-save.txt" || die 'cannot save the iptables rules'
    fail2ban_jail >"$scenario_dir/$1-jail.txt" || die 'the sshd jail is gone'
    F2B_CHAINS=$(python3 -I "$KVM_DIR/lib/nft-input.py" chains "$scenario_dir/$1-ruleset.json") \
        || die 'cannot read the ruleset listing'
    note "$1: foreign INPUT base chains: ${F2B_CHAINS:-none}"
}

# The refusals the contract has for a drop beside an allow: the allow is (or
# may be) shadowed, or the foreign ruleset is not fully read.
fail2ban_refusal() {
    [[ "$1" == *'statements this analysis cannot read'* ]] && return 0
    conflict_refusal "$1" "$2"
}

# fail2ban_dry NAME POLICY RULE: a dry run, which changes nothing. Sets
# F2B_VERDICT to accepted or refused; either must be a documented answer.
fail2ban_dry() {
    local name=$1 policy=$2 rule=$3 rc diagnostic
    ruleset_bytes "$scenario_dir/$name-before.nft"
    session dry "$policy" 90
    fetch_session "$name"
    ruleset_bytes "$scenario_dir/$name-after.nft"
    cmp -s "$scenario_dir/$name-before.nft" "$scenario_dir/$name-after.nft" \
        || die "the dry run changed the ruleset ($name)"
    rc=$(session_rc "$name" dry)
    if [[ "$rc" == 0 ]]; then
        [[ "$(json_get "$scenario_dir/$name-dry.json" status)" == would_apply ]] \
            || die "a dry run that succeeded would not apply: $(cat "$scenario_dir/$name-dry.json")"
        # The plan says that it stands beside another INPUT chain.
        [[ -z "$F2B_CHAINS" ]] \
            || grep -q 'this host also has INPUT rules (' "$scenario_dir/$name-dry.json" \
            || die "the plan beside fail2ban's chain does not name it: $(cat "$scenario_dir/$name-dry.json")"
        F2B_VERDICT=accepted
        note "$name: would apply"
    elif [[ "$rc" =~ ^[1-9][0-9]*$ ]]; then
        diagnostic=$(refusal_diagnostic "$scenario_dir/$name-dry.err") \
            || die "the dry run failed without a diagnostic: $(tail -1 "$scenario_dir/$name-dry.err")"
        [[ "$diagnostic" == *'planner refused:'* ]] || die "not a planner refusal: $diagnostic"
        fail2ban_refusal "$diagnostic" "$rule"
        F2B_VERDICT=refused
        note "$name: refused: $diagnostic"
    else
        die "the dry run left no status: $rc"
    fi
}

# fail2ban_phase NAME: an allow from anywhere (F2B_ANY), one from the harness
# source alone (F2B_HARNESS, the confirmed policy), and `status`, which must
# say of the confirmed policy what its dry run says.
fail2ban_phase() {
    fail2ban_save "$1"
    fail2ban_dry "$1-any" any vps-anywhere
    F2B_ANY=$F2B_VERDICT
    fail2ban_dry "$1-harness" harness vps-management
    F2B_HARNESS=$F2B_VERDICT
    status "$1"
    if [[ "$F2B_HARNESS" == refused ]]; then
        expect_status conflicts.state refused
        expect_status overall degraded
        [[ "$STATUS_RC" != 0 ]] || die 'a degraded status exited 0'
        note "$1: status conflicts: refused $(json_get "$STATUS_FILE" conflicts.details)"
    else
        expect_status conflicts.state clear
        note "$1: status overall $(json_get "$STATUS_FILE" overall), conflicts clear"
    fi
    vm_ssh true || die "the harness source cannot open a new SSH connection ($1)"
}

# With the ban loaded: a real Apply of an allow the dry run refused is refused
# too and writes nothing; one it accepted applies, confirms and leaves
# fail2ban's rules as they were.
fail2ban_apply_with_ban() {
    local diagnostic
    ruleset_bytes "$scenario_dir/refused-before.nft"
    session apply any 60
    fetch_session refused
    [[ "$(session_rc refused apply)" =~ ^[1-9][0-9]*$ ]] \
        || die "Apply was not refused: status $(session_rc refused apply)"
    diagnostic=$(refusal_diagnostic "$scenario_dir/refused-apply.err") \
        || die "Apply left no refusal: $(tail -1 "$scenario_dir/refused-apply.err" 2>/dev/null)"
    fail2ban_refusal "$diagnostic" vps-anywhere
    no_pending_transaction || die 'the refused Apply left a transaction pending'
    ruleset_bytes "$scenario_dir/refused-after.nft"
    cmp -s "$scenario_dir/refused-before.nft" "$scenario_dir/refused-after.nft" \
        || die 'the refused Apply changed the ruleset'
    ok 'with a ban, Apply of the refused allow writes nothing'
    [[ "$F2B_HARNESS" == accepted ]] || return 0
    snapshot_foreign "$scenario_dir/banned-foreign-before.json" ordered
    apply_policy banned-apply harness 90
    confirm_new banned-apply
    expect_confirmed banned-apply
    snapshot_foreign "$scenario_dir/banned-foreign-after.json" ordered
    cmp -s "$scenario_dir/banned-foreign-before.json" "$scenario_dir/banned-foreign-after.json" \
        || die "Apply changed fail2ban's rules"
    ok "with a ban, the allow from the harness applies and fail2ban's rules are unchanged"
}

# A reboot with the confirmed policy and a ban fail2ban remembers. The restore
# runs before fail2ban, whose rules may then be absent.
fail2ban_reboot() {
    local restored restore_start fail2ban_active
    owned_table "$scenario_dir/owned-before.json"
    reboot_guest
    groot journalctl -b --no-pager -o short-monotonic -u manyfw-restore.service -u fail2ban.service \
        >"$scenario_dir/restore-order.txt" || die 'cannot read the journal of the restore and fail2ban'
    boot_result "$scenario_dir/boot-restore.json"
    # Whether fail2ban had any rule when the restore validated.
    restore_start=$(unit_time manyfw-restore.service ExecMainStartTimestampMonotonic)
    fail2ban_active=$(unit_time fail2ban.service ActiveEnterTimestampMonotonic)
    note "monotonic us: the restore started at $restore_start, fail2ban was active at $fail2ban_active"
    [[ "$(json_get "$scenario_dir/boot-restore.json" boot_id)" == "$(boot_id)" ]] \
        || die 'the boot restore result is not from this boot'
    restored=$(json_get "$scenario_dir/boot-restore.json" status)
    note "boot restore beside fail2ban: $(cat "$scenario_dir/boot-restore.json")"
    case $restored in
        restored)
            owned_table "$scenario_dir/owned-after.json"
            expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
            ;;
        refused) expect_no_owned_table ;;
        *) die "the boot restore neither restored nor refused: $restored" ;;
    esac
    wait_until 90 'the sshd jail of fail2ban after the reboot' fail2ban_jail
    if try_until 60 fail2ban_holds; then
        note 'after the reboot fail2ban loaded its ban again'
    else
        note 'after the reboot fail2ban did not load its ban again within 60 s'
    fi
    fail2ban_phase rebooted
    expect_status boot_restore.state "$restored"
    ok "after the reboot the restore $restored, status reports it, and SSH works"
}

# fail2ban_run default|BANACTION: the phases of one ban action, with a
# confirmed policy that keeps only the harness's SSH.
fail2ban_run() {
    fail2ban_stop
    fail2ban_configure "$1"
    {
        policy_header
        policy_rule vps-anywhere cidr:0.0.0.0/0 host:self 22 allow 5
    } | stage_policy any
    policy_allow | stage_policy harness
    # Confirmed before fail2ban runs, so that there is a confirmed policy
    # whatever fail2ban's rules then get.
    confirm_baseline
    fail2ban_start
    groot sh -c 'cat /etc/fail2ban/jail.d/defaults-debian.conf; fail2ban-client get sshd actions
fail2ban-client --version | head -1' >"$scenario_dir/fail2ban-defaults.txt" \
        || die 'cannot read the jail configuration'
    note "jail actions: $(groot fail2ban-client get sshd actions | tail -1)"

    fail2ban_phase before
    if [[ -z "$F2B_CHAINS" ]]; then
        [[ "$F2B_ANY $F2B_HARNESS" == 'accepted accepted' ]] \
            || die 'a host with no foreign INPUT chain refused an SSH allow'
        ok 'before any ban fail2ban has no INPUT chain, and both allows would apply'
    fi
    if [[ "$F2B_HARNESS" == accepted ]]; then
        snapshot_foreign "$scenario_dir/apply-foreign-before.json" ordered
        apply_policy running harness 90
        confirm_new running
        expect_confirmed running
        expect_healthy running
        snapshot_foreign "$scenario_dir/apply-foreign-after.json" ordered
        cmp -s "$scenario_dir/apply-foreign-before.json" "$scenario_dir/apply-foreign-after.json" \
            || die "Apply changed fail2ban's rules"
        ok "before any ban: applied, confirmed and healthy beside fail2ban, whose rules are unchanged"
    fi

    fail2ban_ban
    fail2ban_phase banned
    [[ "$F2B_ANY" == refused ]] \
        || die "an allow from anywhere would apply beside fail2ban's reject of $F2B_ADDRESS"
    ok 'with a ban, an allow from anywhere is refused, and status agrees with the dry run'
    fail2ban_apply_with_ban
    fail2ban_reboot

    # Ban again when the reboot did not, so that there is a ban to lift.
    fail2ban_holds || fail2ban_ban
    groot fail2ban-client set sshd unbanip "$F2B_ADDRESS" >/dev/null || die 'fail2ban refused to unban'
    wait_until 30 'the lifted ban to leave the ruleset' fail2ban_released
    fail2ban_phase unbanned
    ok "after unban: an allow from anywhere $F2B_ANY, from the harness $F2B_HARNESS, and status agrees"

    groot fail2ban-client set sshd bantime 15 >/dev/null || die 'cannot shorten the ban time'
    fail2ban_ban
    wait_until 90 'the expired ban to leave the ruleset' fail2ban_released
    fail2ban_phase expired
    ok "after expiry: an allow from anywhere $F2B_ANY, from the harness $F2B_HARNESS, and status agrees"
}

# The ban action of the distribution's jail, whatever it is (recorded).
scenario_fail2ban_default_action() {
    fail2ban_run default
    foreign_begin
    expect_disable_removes_only_manyfw
    ok "disable left fail2ban's rules as they were"
}

scenario_fail2ban_iptables_action() {
    fail2ban_run iptables-multiport
    foreign_begin
    expect_disable_removes_only_manyfw
    ok "disable left fail2ban's rules as they were"
}
