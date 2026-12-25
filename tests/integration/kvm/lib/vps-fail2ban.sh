# shellcheck shell=bash
# fail2ban beside ManyFW (#69): the distribution's package and sshd jail on an
# Ubuntu guest with no other manager, with real rules. The coexistence contract
# (docs/SECURITY.md) is what is judged: foreign set elements are read, so an
# allow from anywhere is refused exactly while an address is banned, an allow
# from the harness source alone always applies, `status` stays healthy for it,
# fail2ban's rules are never written, and the harness is never cut off. A ban
# landing between plan and Apply invalidates no bundle: the live elements judge
# it. A ban or unban while a confirmation is pending is judged by the same
# rules, also where it adds a rule, a chain or a table that can only drop or
# reject; any other foreign change still rolls back. The boot restore is judged
# with fail2ban's table loaded before it. What the contract does not decide is
# recorded: whether fail2ban has a chain before any ban, and whether a ban is
# loaded again after a reboot. Provisioning leaves fail2ban installed and
# disabled.

# A documentation address (TEST-NET-3), never the harness's source.
F2B_ADDRESS=203.0.113.9
# Another one (TEST-NET-2), banned and unbanned while a confirmation is pending.
F2B_SECOND=198.51.100.23
# The element of the harness's own set with a timeout (TEST-NET-3).
TIMED_ADDRESS=203.0.113.50
# What a finding adds for the ban in the set of the nftables action.
F2B_SET_NOTE="(source address in set addr-set-sshd, for example $F2B_ADDRESS)"
# fail2ban's table, saved to be loaded at boot before the restore.
F2B_PRELOAD=/etc/mfw-vps/f2b.nft
F2B_CONFIG=/etc/fail2ban/jail.d/zz-mfw-vps.conf

# Stopped, with no ban remembered.
fail2ban_stop() {
    groot sh -c 'systemctl disable --now fail2ban >/dev/null 2>&1
rm -f /var/lib/fail2ban/fail2ban.sqlite3
! systemctl is-active --quiet fail2ban' || die 'cannot stop fail2ban'
}
# Stopped, and its table gone, whatever its stop left.
fail2ban_remove() {
    fail2ban_stop
    groot sh -c '! /usr/sbin/nft list table inet f2b-table >/dev/null 2>&1 \
|| /usr/sbin/nft delete table inet f2b-table' || die 'cannot delete the table fail2ban left'
}
# fail2ban_configure default|BANACTION: the harness's source is never banned,
# and a ban outlasts the scenario unless it says otherwise.
# The iptables action leaves the `filter` table iptables-nft made for it, empty,
# until the next boot. Deleted only while it holds nothing, so that the state
# compared across a reboot is one a boot makes.
fail2ban_drop_empty_filter() {
    local families family
    groot /usr/sbin/nft --json list ruleset >"$scenario_dir/leftover.json" || die 'cannot list the ruleset'
    families=$(python3 -I "$KVM_DIR/lib/nft-input.py" empty-filters "$scenario_dir/leftover.json") \
        || die 'cannot read the ruleset'
    for family in $families; do
        groot /usr/sbin/nft delete table "$family" filter || die "cannot delete the empty $family filter table"
        note "deleted the empty $family filter table left by the iptables action"
    done
}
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

# fail2ban_holds [ADDRESS]: whether fail2ban's ban of it is loaded in the kernel.
fail2ban_holds() {
    groot /usr/sbin/nft --json list ruleset >"$scenario_dir/holds.json" || die 'cannot list the ruleset'
    python3 -I "$KVM_DIR/lib/nft-input.py" holds "${1:-$F2B_ADDRESS}" "$scenario_dir/holds.json"
}
# Fails for a ban that stays; a listing that cannot be read stops the scenario.
fail2ban_released() {
    local status=0
    fail2ban_holds "$@" || status=$?
    case $status in
        0) return 1 ;;
        1) return 0 ;;
        *) die "cannot tell whether the ban is still loaded (status $status)" ;;
    esac
}
# fail2ban_ban [ADDRESS] and fail2ban_unban [ADDRESS], until the kernel shows it.
fail2ban_ban() {
    local address=${1:-$F2B_ADDRESS}
    groot fail2ban-client set sshd banip "$address" >/dev/null || die 'fail2ban refused to ban'
    wait_until 30 "the ban of $address in the ruleset" fail2ban_holds "$address"
}
fail2ban_unban() {
    local address=${1:-$F2B_ADDRESS}
    groot fail2ban-client set sshd unbanip "$address" >/dev/null || die 'fail2ban refused to unban'
    wait_until 30 'the lifted ban to leave the ruleset' fail2ban_released "$address"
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

# fail2ban_dry NAME POLICY RULE: a dry run, which changes nothing. Sets
# F2B_VERDICT to accepted or refused, and F2B_DIAGNOSTIC; a refusal must be a
# conflict of RULE.
fail2ban_dry() {
    local name=$1 policy=$2 rule=$3 rc diagnostic
    ruleset_bytes "$scenario_dir/$name-before.nft"
    session dry "$policy" 90
    fetch_session "$name"
    ruleset_bytes "$scenario_dir/$name-after.nft"
    cmp -s "$scenario_dir/$name-before.nft" "$scenario_dir/$name-after.nft" \
        || die "the dry run changed the ruleset ($name)"
    rc=$(session_rc "$name" dry)
    F2B_DIAGNOSTIC=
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
        conflict_refusal "$diagnostic" "$rule"
        F2B_DIAGNOSTIC=$diagnostic
        F2B_VERDICT=refused
        note "$name: refused: $diagnostic"
    else
        die "the dry run left no status: $rc"
    fi
}

# With the distribution's nftables action the banned addresses are a named
# set, whose elements are read: the conflict is definite, and names the set and
# the banned address.
fail2ban_definite() {
    [[ "$F2B_ACTION" != default ]] && return 0
    [[ "$1" == *"allow rule vps-anywhere conflicts with "* ]] \
        || die "the conflict with the banned addresses is not definite: $1"
    [[ "$1" == *"$F2B_SET_NOTE"* ]] \
        || die "the conflict does not name the set and the banned address: $1"
}

# fail2ban_phase NAME banned|free: an allow from anywhere, refused exactly while
# an address is banned; one from the harness source alone (the confirmed
# policy), which always applies; and `status` of it, healthy.
fail2ban_phase() {
    local state=$2 any diagnostic
    fail2ban_save "$1"
    fail2ban_dry "$1-any" any vps-anywhere
    any=$F2B_VERDICT
    diagnostic=$F2B_DIAGNOSTIC
    fail2ban_dry "$1-harness" harness vps-management
    [[ "$F2B_VERDICT" == accepted ]] \
        || die "$1: the allow from the harness was refused: $F2B_DIAGNOSTIC"
    if [[ "$state" == banned ]]; then
        [[ "$any" == refused ]] \
            || die "an allow from anywhere would apply beside fail2ban's reject of $F2B_ADDRESS"
        fail2ban_definite "$diagnostic"
    else
        [[ "$any" == accepted ]] || die "$1: the allow from anywhere was refused with no ban: $diagnostic"
    fi
    expect_healthy "$1"
    expect_status conflicts.state clear
    vm_ssh true || die "the harness source cannot open a new SSH connection ($1)"
}

# fail2ban_bundle NAME POLICY: the bound bundle of the staged POLICY, planned
# now and staged as NAME.json.
fail2ban_bundle() {
    groot manyfw plan -f "/var/tmp/vps-$2.toml" --observe --experimental --bind \
        >"$scenario_dir/$1.json" 2>"$scenario_dir/$1-plan.err" \
        || die "cannot plan the bundle $1: $(tail -1 "$scenario_dir/$1-plan.err")"
    python3 -I -c 'import json,sys; json.load(open(sys.argv[1]))["owned_state_binding"]' \
        "$scenario_dir/$1.json" || die "$1 is not a bound bundle"
    vm_scp_to "$scenario_dir/$1.json" "/var/tmp/vps-$1.json" >/dev/null
}

# fail2ban_refused_apply NAME: the Apply of NAME was refused and nothing was
# written since ruleset NAME-before.nft. Sets F2B_DIAGNOSTIC.
fail2ban_refused_apply() {
    [[ "$(session_rc "$1" apply)" =~ ^[1-9][0-9]*$ ]] \
        || die "Apply was not refused ($1): status $(session_rc "$1" apply)"
    F2B_DIAGNOSTIC=$(refusal_diagnostic "$scenario_dir/$1-apply.err") \
        || die "Apply left no refusal: $(tail -1 "$scenario_dir/$1-apply.err" 2>/dev/null)"
    no_pending_transaction || die 'the refused Apply left a transaction pending'
    ruleset_bytes "$scenario_dir/$1-after.nft"
    cmp -s "$scenario_dir/$1-before.nft" "$scenario_dir/$1-after.nft" \
        || die "the refused Apply changed the ruleset ($1)"
}

# A ban landed between plan and Apply: both bundles were planned without it,
# and it invalidates neither. Apply judges the live elements: the allow from
# anywhere is refused as a definite conflict, and the one from the harness
# applies.
fail2ban_apply_planned() {
    ruleset_bytes "$scenario_dir/planned-any-before.nft"
    session apply planned-any.json 60
    fetch_session planned-any
    fail2ban_refused_apply planned-any
    conflict_refusal "$F2B_DIAGNOSTIC" vps-anywhere
    fail2ban_definite "$F2B_DIAGNOSTIC"
    note "Apply of the any-source bundle planned before the ban: refused: $F2B_DIAGNOSTIC"
    ok 'an Apply planned before the ban of an allow from anywhere writes nothing'

    snapshot_foreign "$scenario_dir/planned-foreign-before.json" ordered
    apply_policy planned-harness planned-harness.json 90
    confirm_new planned-harness
    expect_confirmed planned-harness
    snapshot_foreign "$scenario_dir/planned-foreign-after.json" ordered
    cmp -s "$scenario_dir/planned-foreign-before.json" "$scenario_dir/planned-foreign-after.json" \
        || die "Apply changed fail2ban's rules"
    expect_healthy planned
    ok "the harness-only bundle planned before the ban applied, healthy, and fail2ban's rules are unchanged"
}

# With the ban loaded: a real Apply of the allow from anywhere is refused and
# writes nothing; the one from the harness applies, confirms and leaves
# fail2ban's rules as they were.
fail2ban_apply_with_ban() {
    ruleset_bytes "$scenario_dir/refused-before.nft"
    session apply any 60
    fetch_session refused
    fail2ban_refused_apply refused
    conflict_refusal "$F2B_DIAGNOSTIC" vps-anywhere
    fail2ban_definite "$F2B_DIAGNOSTIC"
    ok 'with a ban, Apply of the allow from anywhere writes nothing'
    snapshot_foreign "$scenario_dir/banned-foreign-before.json" ordered
    apply_policy banned-apply harness 90
    confirm_new banned-apply
    expect_confirmed banned-apply
    snapshot_foreign "$scenario_dir/banned-foreign-after.json" ordered
    cmp -s "$scenario_dir/banned-foreign-before.json" "$scenario_dir/banned-foreign-after.json" \
        || die "Apply changed fail2ban's rules"
    ok "with a ban, the allow from the harness applies and fail2ban's rules are unchanged"
}

# A reboot with the confirmed policy and a ban fail2ban remembers. Nothing
# shadows the harness's allow, so the restore restores whether fail2ban's rules
# are there or not.
fail2ban_reboot() {
    local restore_start fail2ban_active state=free
    owned_table "$scenario_dir/owned-before.json"
    reboot_guest
    groot journalctl -b --no-pager -o short-monotonic -u manyfw-restore.service -u fail2ban.service \
        >"$scenario_dir/restore-order.txt" || die 'cannot read the journal of the restore and fail2ban'
    expect_boot_restored
    # Whether fail2ban had any rule when the restore validated.
    restore_start=$(unit_time manyfw-restore.service ExecMainStartTimestampMonotonic)
    fail2ban_active=$(unit_time fail2ban.service ActiveEnterTimestampMonotonic)
    note "monotonic us: the restore started at $restore_start, fail2ban was active at $fail2ban_active"
    [[ "$(json_get "$scenario_dir/boot-restore.json" boot_id)" == "$(boot_id)" ]] \
        || die 'the boot restore result is not from this boot'
    expect_no_restore_warning
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    wait_until 90 'the sshd jail of fail2ban after the reboot' fail2ban_jail
    if try_until 60 fail2ban_holds; then
        state=banned
        note 'after the reboot fail2ban loaded its ban again'
    else
        note 'after the reboot fail2ban did not load its ban again within 60 s'
    fi
    fail2ban_phase rebooted "$state"
    expect_status boot_restore.state restored
    ok 'after the reboot the confirmed policy is restored, status is healthy, and SSH works'
}

# fail2ban_run default|BANACTION: the phases of one ban action, with a
# confirmed policy that keeps only the harness's SSH.
fail2ban_run() {
    F2B_ACTION=$1
    fail2ban_stop
    fail2ban_configure "$1"
    policy_any_source | stage_policy any
    policy_allow | stage_policy harness
    # Confirmed before fail2ban runs, so that there is a confirmed policy
    # whatever fail2ban's rules then get.
    confirm_baseline
    fail2ban_start
    groot sh -c 'cat /etc/fail2ban/jail.d/defaults-debian.conf; fail2ban-client get sshd actions
fail2ban-client --version | head -1' >"$scenario_dir/fail2ban-defaults.txt" \
        || die 'cannot read the jail configuration'
    note "jail actions: $(groot fail2ban-client get sshd actions | tail -1)"

    fail2ban_phase before free
    [[ -n "$F2B_CHAINS" ]] || ok 'before any ban fail2ban has no INPUT chain, and both allows would apply'
    snapshot_foreign "$scenario_dir/apply-foreign-before.json" ordered
    apply_policy running harness 90
    confirm_new running
    expect_confirmed running
    expect_healthy running
    snapshot_foreign "$scenario_dir/apply-foreign-after.json" ordered
    cmp -s "$scenario_dir/apply-foreign-before.json" "$scenario_dir/apply-foreign-after.json" \
        || die "Apply changed fail2ban's rules"
    ok "before any ban: applied, confirmed and healthy beside fail2ban, whose rules are unchanged"

    fail2ban_bundle planned-any any
    fail2ban_bundle planned-harness harness
    fail2ban_ban
    fail2ban_apply_planned
    fail2ban_phase banned banned
    if [[ "$F2B_ACTION" == default ]]; then
        [[ "$F2B_CHAINS" == *'inet f2b-table '* ]] \
            || die "test bed: the default ban action is not nftables: $F2B_CHAINS"
    fi
    ok 'with a ban, an allow from anywhere is refused, and the harness policy stays healthy'
    fail2ban_apply_with_ban
    fail2ban_reboot

    # Ban again when the reboot did not, so that there is a ban to lift.
    fail2ban_holds || fail2ban_ban
    fail2ban_unban
    fail2ban_phase unbanned free
    ok 'after unban both allows would apply and status is healthy'

    groot fail2ban-client set sshd bantime 15 >/dev/null || die 'cannot shorten the ban time'
    fail2ban_ban
    wait_until 90 'the expired ban to leave the ruleset' fail2ban_released
    fail2ban_phase expired free
    ok 'after expiry both allows would apply and status is healthy'
}

# The ban action of the distribution's jail: nftables, a named set.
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

# --- while a confirmation is pending -------------------------------------------

# fail2ban_window NAME POLICY CHANGE...: Apply the staged POLICY, run CHANGE
# while the confirmation is pending, then `confirm` over a new connection.
# Neither Apply nor confirm may change fail2ban's rules or other foreign state.
fail2ban_window() {
    local name=$1 policy=$2
    shift 2
    snapshot_foreign "$scenario_dir/$name-before-apply.json" ordered
    apply_policy "$name" "$policy" 90
    snapshot_foreign "$scenario_dir/$name-applied.json" ordered
    cmp -s "$scenario_dir/$name-before-apply.json" "$scenario_dir/$name-applied.json" \
        || die "Apply changed the foreign rules ($name)"
    "$@"
    snapshot_foreign "$scenario_dir/$name-changed.json" ordered
    confirm_new "$name"
    snapshot_foreign "$scenario_dir/$name-confirmed.json" ordered
    cmp -s "$scenario_dir/$name-changed.json" "$scenario_dir/$name-confirmed.json" \
        || die "confirm changed the foreign rules ($name)"
}

# The change of the window NAME was confirmed and is in place, and healthy.
fail2ban_confirmed() {
    expect_confirmed "$1"
    expect_healthy "$1"
    expect_status owned_table.state in_sync
    expect_status confirmed_plan.transaction_id "$APPLY_ID"
    vm_ssh true || die "the harness source cannot open a new SSH connection ($1)"
}

# The change made in the window NAME was not admitted: `confirm` was refused,
# the transaction rolled back to the table confirmed as PREVIOUS (saved as
# previous.json), which is healthy, and nothing foreign was touched. Sets
# F2B_DIAGNOSTIC.
fail2ban_rolled_back() {
    local name=$1 previous=$2
    [[ "$(session_rc "$name" confirm)" =~ ^[1-9][0-9]*$ ]] \
        || die "confirm was not refused ($name): status $(session_rc "$name" confirm)"
    F2B_DIAGNOSTIC=$(refusal_diagnostic "$scenario_dir/$name-confirm.err") \
        || die "confirm left no refusal: $(tail -1 "$scenario_dir/$name-confirm.err" 2>/dev/null)"
    [[ "$F2B_DIAGNOSTIC" != *'deadline has expired'* ]] \
        || die "confirm was refused for its deadline, not for the change ($name): $F2B_DIAGNOSTIC"
    note "confirm refused ($name): $F2B_DIAGNOSTIC"
    wait_state rolled_back 120 "$APPLY_ID"
    snapshot_foreign "$scenario_dir/$name-rolled-back.json" ordered
    cmp -s "$scenario_dir/$name-changed.json" "$scenario_dir/$name-rolled-back.json" \
        || die "the rollback changed the foreign rules ($name)"
    owned_table "$scenario_dir/restored.json"
    expect_same_owned_table "$scenario_dir/previous.json" "$scenario_dir/restored.json"
    expect_healthy rolled-back
    expect_status confirmed_plan.transaction_id "$previous"
    vm_ssh true || die "the harness source cannot open a new SSH connection ($name)"
}

# The harness's own drop of SSH from one address, held in a set whose element
# ages: its `expires` differs in every listing.
timed_table_add() {
    groot sh -c 'set -e
/usr/sbin/nft add table inet vps_timeout
/usr/sbin/nft add set inet vps_timeout banned "{ type ipv4_addr ; flags timeout ; }"
/usr/sbin/nft add element inet vps_timeout banned "{ $1 timeout 1h }"
/usr/sbin/nft add chain inet vps_timeout input "{ type filter hook input priority 0 ; policy accept ; }"
/usr/sbin/nft add rule inet vps_timeout input tcp dport 22 ip saddr @banned drop' sh "$TIMED_ADDRESS" \
        || die 'test bed: cannot add the set with a timeout'
}
# The seconds the element has left.
timed_expires() {
    groot /usr/sbin/nft --json list set inet vps_timeout banned >"$scenario_dir/timed-set.json" \
        || die 'cannot list the set with a timeout'
    python3 -I -c 'import json,sys
sets = [o["set"] for o in json.load(open(sys.argv[1]))["nftables"] if "set" in o]
print(sets[0]["elem"][0]["elem"]["expires"])' "$scenario_dir/timed-set.json"
}
timed_ticked() { (($(timed_expires) <= $1 - 3)); }
# Until the listing shows 3 s of the timeout gone since now.
timed_wait() {
    local left
    left=$(timed_expires) || die 'the element of the set has no expiry'
    wait_until 30 "3 s of the element's timeout to pass" timed_ticked "$left"
    note "the element had $left s left after Apply, and $(timed_expires) s before confirm"
}

# A ban or unban that the confirmed allow does not meet costs a pending change
# nothing; a ban that reaches an allow of it does, and the confirmed table comes
# back. An element that merely ages is no change at all.
scenario_fail2ban_confirm_window() {
    local previous
    fail2ban_remove
    foreign_begin
    fail2ban_configure default
    policy_any_source | stage_policy any
    policy_allow | stage_policy harness
    confirm_baseline
    fail2ban_start
    # The first ban makes the table and its set: from here only elements change.
    fail2ban_ban
    fail2ban_save window
    [[ "$F2B_CHAINS" == *'inet f2b-table '* ]] \
        || die "test bed: the default ban action is not nftables: $F2B_CHAINS"

    fail2ban_window ban harness fail2ban_ban "$F2B_SECOND"
    fail2ban_confirmed ban
    ok 'a ban of another address while pending: confirmed and healthy, fail2ban untouched'
    fail2ban_window unban harness fail2ban_unban "$F2B_SECOND"
    fail2ban_confirmed unban
    ok 'an unban while pending: confirmed and healthy, fail2ban untouched'

    # The set stays, empty.
    fail2ban_unban
    previous=$APPLY_ID
    owned_table "$scenario_dir/previous.json"
    fail2ban_window reached any fail2ban_ban
    fail2ban_rolled_back reached "$previous"
    ok 'a ban that reaches the allow while pending: not confirmed, the confirmed table is back and SSH works'

    timed_table_add
    fail2ban_window timed harness timed_wait
    fail2ban_confirmed timed
    ok 'an element of a foreign set that only aged while pending: confirmed and healthy'
    groot /usr/sbin/nft delete table inet vps_timeout || die 'cannot delete the set with a timeout'
    expect_healthy removed
    fail2ban_remove
}

# --- a ban that adds rules, a chain or a table while pending -------------------

# No table of fail2ban's: its own, and the empty `filter` tables its iptables
# action leaves.
fail2ban_clean() {
    fail2ban_remove
    fail2ban_drop_empty_filter
}
# fail2ban_pending_start ACTION: a confirmed allow of the harness's SSH, and
# fail2ban running with that ban action and nothing banned.
fail2ban_pending_start() {
    fail2ban_configure "$1"
    policy_any_source | stage_policy any
    policy_allow | stage_policy harness
    confirm_baseline
    fail2ban_start
}
# Test bed: no table FAMILY NAME, so that what follows makes it.
expect_no_table() {
    local tables
    tables=$(groot /usr/sbin/nft list tables) || die 'cannot list the nftables tables'
    ! grep -qx "table $1 $2" <<<"$tables" || die "test bed: table $1 $2 exists before the change"
}
# Test bed: the nftables action made its table, set and chain with the ban.
expect_f2b_table() {
    local listing
    listing=$(groot /usr/sbin/nft -s list table inet f2b-table) \
        || die 'test bed: the ban made no inet f2b-table'
    [[ "$listing" == *'set addr-set-sshd '* && "$listing" == *'hook input'* \
        && "$listing" == *reject* && "$listing" == *"$F2B_ADDRESS"* ]] \
        || die "test bed: inet f2b-table does not ban $F2B_ADDRESS as expected: $listing"
}
# expect_f2b_chain ADDRESS...: the iptables action's chain, the jump to it from
# INPUT, and its reject of exactly these of the two addresses the harness bans.
expect_f2b_chain() {
    local listing address
    listing=$(groot /usr/sbin/nft -s list table ip filter) \
        || die 'test bed: the ban made no ip filter table'
    [[ "$listing" == *'chain f2b-sshd '* && "$listing" == *'hook input'* \
        && "$listing" == *'jump f2b-sshd'* ]] \
        || die "test bed: the iptables action made no chain and jump: $listing"
    for address in "$F2B_ADDRESS" "$F2B_SECOND"; do
        if [[ " $* " == *" $address "* ]]; then
            grep -qE "ip saddr ${address//./\\.} .*reject" <<<"$listing" \
                || die "test bed: no reject of $address: $listing"
        else
            [[ "$listing" != *"$address"* ]] || die "test bed: $address is still banned: $listing"
        fi
    done
}

# The first ban of the nftables action makes a table, a set, a chain and a
# rule, none of which can admit anything.
scenario_fail2ban_pending_new_table() {
    fail2ban_clean
    foreign_begin
    fail2ban_pending_start default
    expect_no_table inet f2b-table
    fail2ban_window first harness fail2ban_ban
    expect_f2b_table
    fail2ban_confirmed first
    ok 'the first ban, which creates inet f2b-table, while pending: confirmed and healthy'
    fail2ban_clean
    expect_healthy removed
}

# The iptables action adds rules, and with its first ban a table and chains.
scenario_fail2ban_pending_iptables_bans() {
    fail2ban_clean
    foreign_begin
    fail2ban_pending_start iptables-multiport
    expect_no_table ip filter
    fail2ban_window first harness fail2ban_ban
    expect_f2b_chain "$F2B_ADDRESS"
    fail2ban_confirmed first
    ok 'the first ban, which creates the chain, its jump and reject, while pending: confirmed and healthy'
    fail2ban_window second harness fail2ban_ban "$F2B_SECOND"
    expect_f2b_chain "$F2B_ADDRESS" "$F2B_SECOND"
    fail2ban_confirmed second
    ok 'a second ban, one more reject, while pending: confirmed and healthy'
    fail2ban_window unban harness fail2ban_unban "$F2B_SECOND"
    expect_f2b_chain "$F2B_ADDRESS"
    fail2ban_confirmed unban
    ok 'an unban, one reject less, while pending: confirmed and healthy'
    fail2ban_clean
    expect_healthy removed
}

# The same kind of change reaching an allow of the pending policy.
scenario_fail2ban_pending_ban_reaches_allow() {
    local previous
    fail2ban_clean
    foreign_begin
    fail2ban_pending_start iptables-multiport
    expect_no_table ip filter
    previous=$BASELINE_ID
    owned_table "$scenario_dir/previous.json"
    fail2ban_window reached any fail2ban_ban
    expect_f2b_chain "$F2B_ADDRESS"
    fail2ban_rolled_back reached "$previous"
    conflict_refusal "$F2B_DIAGNOSTIC" vps-anywhere
    ok 'a ban that reaches the allow while pending: not confirmed, the confirmed table is back and SSH works'
    fail2ban_unban
    expect_healthy unbanned
    ok 'after unban the previous confirmed policy is healthy'
    fail2ban_clean
    expect_healthy removed
}

accept_table_add() {
    groot sh -c 'set -e
/usr/sbin/nft add table inet vps_accept
/usr/sbin/nft add chain inet vps_accept input "{ type filter hook input priority 0 ; policy accept ; }"
/usr/sbin/nft add rule inet vps_accept input ip saddr "$1" accept' sh "$F2B_ADDRESS" \
        || die 'test bed: cannot add the table with an accept'
}

# The control: a harmless `accept` is not a change that can only drop or
# reject, so it rolls back although the policy would still be admitted.
scenario_fail2ban_pending_foreign_accept() {
    local previous
    fail2ban_clean
    foreign_begin
    policy_allow | stage_policy harness
    confirm_baseline
    previous=$BASELINE_ID
    owned_table "$scenario_dir/previous.json"
    expect_no_table inet vps_accept
    fail2ban_window accept harness accept_table_add
    fail2ban_rolled_back accept "$previous"
    [[ "$F2B_DIAGNOSTIC" == *'ownership changed outside the transaction'* \
        && "$F2B_DIAGNOSTIC" != *'conflicts with'* && "$F2B_DIAGNOSTIC" != *'may conflict with'* ]] \
        || die "the accept was not refused as a foreign change: $F2B_DIAGNOSTIC"
    # The same policy beside the same accept is admitted.
    F2B_CHAINS='inet vps_accept input'
    fail2ban_dry accept-admitted harness vps-management
    [[ "$F2B_VERDICT" == accepted ]] \
        || die "test bed: the policy is not admitted beside the accept: $F2B_DIAGNOSTIC"
    ok 'a foreign accept added while pending: not confirmed although the policy is admitted beside it'
    groot /usr/sbin/nft delete table inet vps_accept || die 'cannot delete the table with an accept'
    expect_healthy removed
}

# fail2ban's rules in the kernel BEFORE the boot restore, which the shard's real
# start order never gives: the table the distribution's action makes, with its
# banned address, loaded at boot by the harness's unit, against a confirmed
# allow from anywhere.
scenario_fail2ban_boot_restore_shadowed_allow() {
    local loaded restore_start finding
    fail2ban_stop
    fail2ban_drop_empty_filter
    fail2ban_configure default
    reset_manyfw
    foreign_begin reboot
    fail2ban_start
    fail2ban_ban
    groot sh -c '/usr/sbin/nft -s list table inet f2b-table >/tmp/mfw-vps-f2b.nft' \
        || die 'test bed: the default ban action made no inet f2b-table'
    groot cat /tmp/mfw-vps-f2b.nft >"$scenario_dir/f2b-table.nft" || die 'cannot read the saved table'
    grep -qF "$F2B_ADDRESS" "$scenario_dir/f2b-table.nft" \
        && grep -q 'set addr-set-sshd ' "$scenario_dir/f2b-table.nft" \
        && grep -q 'hook input' "$scenario_dir/f2b-table.nft" \
        || die "test bed: the saved table does not ban $F2B_ADDRESS on input"
    fail2ban_remove

    confirm_any_source
    start_listener "$MANAGER_PORT"
    expect_port_dropped applied
    groot sh -c "install -m 0600 /tmp/mfw-vps-f2b.nft $F2B_PRELOAD \\
&& sh /usr/local/lib/mfw-vps/vps-boot-state.sh foreign" || die 'cannot load the saved table'
    finding="allow rule vps-anywhere conflicts with "
    expect_status_shadowed loaded "$F2B_SET_NOTE"
    owned_table "$scenario_dir/owned-before.json"
    snapshot_foreign "$scenario_dir/reboot-foreign-before.json" reboot
    reboot_guest
    loaded=$(unit_time mfw-vps-foreign.service ExecMainExitTimestampMonotonic)
    restore_start=$(unit_time manyfw-restore.service ExecMainStartTimestampMonotonic)
    note "monotonic us: the table was loaded by $loaded, the restore started at $restore_start"
    ((loaded <= restore_start)) || die "test bed: the restore started before fail2ban's table was loaded"
    expect_boot_restored
    [[ "$(json_get "$scenario_dir/boot-restore.json" transaction_id)" == "$APPLY_ID" ]] \
        || die 'the restore used another transaction than the confirmed one'
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    ok "with fail2ban's table loaded first the reboot restored the confirmed table"
    expect_restore_warning vps-anywhere "$F2B_SET_NOTE"
    expect_restore_warning vps-anywhere "$finding"
    start_listener "$MANAGER_PORT"
    expect_port_dropped rebooted
    ok 'the deny default of the restored table drops a port no rule allows'
    vm_ssh true || die 'the harness source cannot open a new SSH connection'
    expect_status_shadowed rebooted "$F2B_SET_NOTE"
    expect_status_shadowed_restore "$F2B_SET_NOTE"
    snapshot_foreign "$scenario_dir/reboot-foreign-after.json" reboot
    cmp -s "$scenario_dir/reboot-foreign-before.json" "$scenario_dir/reboot-foreign-after.json" \
        || die "the foreign rules differ after the reboot"
    ok "SSH works and fail2ban's table is unchanged"
    groot sh -c "rm -f $F2B_PRELOAD /tmp/mfw-vps-f2b.nft && /usr/sbin/nft delete table inet f2b-table" \
        || die 'cannot delete the loaded table'
    expect_healthy_after_shadow removed
}
