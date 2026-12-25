# shellcheck shell=bash
# Lifecycle, boot restore and status scenarios of suites/vps-host.sh (#68,
# ADR-0007 5). Reboots are QMP resets; see lib/vps_host_shards.py for which
# guest runs each scenario.

unit_state_checks() {
    if systemd_guest; then
        groot systemctl is-enabled --quiet manyfw-recovery.service manyfw-restore.service \
            || die 'enable did not enable the recovery and restore units'
        groot systemctl is-active --quiet manyfw-recovery.service || die 'recovery is not running'
        guest_fails groot systemctl is-active --quiet manyfw-restore.service \
            || die 'enable started the boot restore'
    else
        groot sh -c 'rc-update show boot | grep -q manyfw-restore && rc-update show default | grep -q manyfw-recovery' \
            || die 'enable did not add the restore and recovery services to their runlevels'
        groot rc-service manyfw-recovery status >/dev/null || die 'recovery is not running'
        guest_fails groot rc-service manyfw-restore status >/dev/null 2>&1 \
            || die 'enable started the boot restore'
    fi
}

scenario_boot_enable_is_read_only() {
    wait_until 120 'the pending transaction of an earlier scenario to end' no_pending_transaction
    groot sh -c 'rm -f /usr/local/sbin/nft; manyfw disable >/dev/null 2>&1 || true; rm -rf /var/lib/manyfw'
    foreign_begin
    ruleset_bytes "$scenario_dir/first-before.nft"
    enable_manyfw first
    ruleset_bytes "$scenario_dir/first-after.nft"
    cmp -s "$scenario_dir/first-before.nft" "$scenario_dir/first-after.nft" \
        || die 'enable changed the ruleset of a host with no confirmed plan'
    unit_state_checks
    ok 'enable installed and enabled the services and left the ruleset byte-identical'
    policy_allow | stage_policy allow
    apply_policy apply allow 90
    confirm_new confirm
    expect_confirmed confirm
    ruleset_bytes "$scenario_dir/second-before.nft"
    enable_manyfw second
    ruleset_bytes "$scenario_dir/second-after.nft"
    cmp -s "$scenario_dir/second-before.nft" "$scenario_dir/second-after.nft" \
        || die 'enable changed the ruleset of a host with a confirmed plan'
    unit_state_checks
    ok 'enable after a confirmation left the ruleset byte-identical'
}

unit_time() {
    local value
    value=$(groot systemctl show --value -p "$2" "$1")
    [[ "$value" =~ ^[1-9][0-9]*$ ]] || die "$1 has no $2 in this boot"
    printf '%s\n' "$value"
}

# The unit that configured the network in this systemd guest: netplan's
# systemd-networkd on the cloud images, ifupdown's networking.service, or
# NetworkManager on the RHEL family.
network_unit() {
    local unit
    for unit in systemd-networkd.service networking.service NetworkManager.service; do
        if groot systemctl is-active --quiet "$unit"; then
            printf '%s\n' "$unit"
            return 0
        fi
    done
    die 'none of systemd-networkd, networking.service and NetworkManager is active: which unit configures the network is unknown'
}

# The restore finished before networking was configured.
expect_restored_before_network() {
    local finished started network
    if systemd_guest; then
        network=$(network_unit)
        finished=$(unit_time manyfw-restore.service ExecMainExitTimestampMonotonic)
        started=$(unit_time "$network" ExecMainStartTimestampMonotonic)
        note "restore exited at $finished us, $network started at $started us"
        ((finished <= started)) || die 'networking started before the restore finished'
    else
        # Alpine's networking service and the rc_logger lines of /var/log/rc.log.
        groot cat /var/log/rc.log >"$scenario_dir/rc.log" \
            || die 'there is no /var/log/rc.log: rc_logger is not logging this guest'
        python3 -I -c 'import sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
assert "rc boot logging started" in text, "rc.log holds no boot runlevel: " + text[-2000:]
boot = text[text.rindex("rc boot logging started"):]
restore = boot.find("Restoring the confirmed ManyFW policy")
network = boot.find("Starting networking")
assert restore >= 0, "the restore did not run in the boot runlevel"
assert network >= 0, "no networking start in rc.log"
assert restore < network, "networking started before the restore"' "$scenario_dir/rc.log" \
            || die 'the restore is not ordered before networking'
    fi
    ok 'the restore ran before networking'
}

expect_boot_restored() {
    boot_result "$scenario_dir/boot-restore.json"
    [[ "$(json_get "$scenario_dir/boot-restore.json" status)" == restored ]] \
        || die "the boot restore did not restore: $(cat "$scenario_dir/boot-restore.json")"
}

docker_guest() {
    [[ "$manager" == docker || "$manager" == docker-nftables ]]
}
bridge_ifindex() { groot cat "/sys/class/net/$1/ifindex"; }

# The documented limit (SECURITY, `docker:` source bridges after a reboot):
# under a FORWARD default, an exempted bridge that is no `docker:` source
# (docker0) keeps status degraded until a new plan when a reboot changed its
# ifindex. Docker's default network has a new ID at every boot (run
# 51630276585), so nothing can re-correlate it. Accepted only when that is all
# that is wrong; then the remedy must work. PLANNED and LIVE are docker0's
# ifindex when the confirmed plan was made and after the reboot.
expect_only_renumbered_docker0() {
    local planned=$1 live=$2
    [[ "$planned" != "$live" ]] \
        || die "docker0 kept its ifindex, yet status is not healthy: $(cat "$STATUS_FILE")"
    [[ "$STATUS_RC" != 0 ]] || die 'a degraded status exited 0'
    python3 -I -c 'import json,sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
planned, live, transaction = sys.argv[2:]
items = {"confirmed_plan": "confirmed", "pending_transaction": "none", "owned_table": "in_sync",
         "recovery_supervisor": "running", "boot_restore": "restored", "restore_blocker": "none",
         "docker_sync": "not_needed", "nat_host_addresses": "none", "conflicts": "clear",
         "ssh_access": "none"}
assert set(report) == {"version", "overall", "docker_publications", *items}, sorted(report)
assert report["overall"] == "degraded", report["overall"]
for name, state in items.items():
    assert report[name]["state"] == state, (name, report[name])
assert report["confirmed_plan"]["transaction_id"] == transaction, report["confirmed_plan"]
defaults = report["confirmed_plan"]["summary"]["defaults"]
assert "forward ipv4: deny" in defaults, defaults
drift = report["docker_publications"]
named = f"(planned docker0 (ifindex {planned}), live docker0 (ifindex {live}))"
assert drift["status"] == "drifted" and len(drift["details"]) == 1, drift
assert named in drift["details"][0], (named, drift)' \
        "$STATUS_FILE" "$planned" "$live" "$BASELINE_ID" \
        || die "status is degraded by more than the renumbered docker0: $(cat "$STATUS_FILE")"
    note 'status branch: degraded only by the renumbered docker0 (docker_publications drifted)'
    ok 'every other status item is good, and the drift names docker0 and both ifindexes'
    start_listener 18210
    wait_until 30 'the listener from this host' \
        groot python3 -I "$G/vps-connect.py" 198.18.51.1 198.18.51.1 18210
    guest_fails groot ip netns exec vpsclient python3 -I "$G/vps-connect.py" \
        198.18.51.2 198.18.51.1 18210 >"$scenario_dir/denied-client.txt" 2>&1 \
        || die 'the deny default admits a client no rule allows'
    # A dropped SYN times out; a client path that is down fails another way.
    grep -q 'timed out' "$scenario_dir/denied-client.txt" \
        || die "the client was not refused by a drop: $(cat "$scenario_dir/denied-client.txt")"
    vm_ssh true || die 'the allowed SSH source cannot open a new connection'
    ok 'a new SSH connection is accepted and a client no rule allows is dropped'
    apply_policy replan baseline 90
    confirm_new replan-confirm
    expect_confirmed replan-confirm
    expect_healthy replanned
    ok 'a new plan, Apply and confirm from a new connection return status to healthy'
}

scenario_boot_restore_after_reboot() {
    local planned='' live=''
    confirm_baseline
    if docker_guest; then
        planned=$(bridge_ifindex docker0) || die 'cannot read the planned ifindex of docker0'
    fi
    owned_table "$scenario_dir/owned-before.json"
    foreign_begin reboot
    reboot_guest
    expect_boot_restored
    [[ "$(json_get "$scenario_dir/boot-restore.json" transaction_id)" == "$BASELINE_ID" ]] \
        || die 'the restore used another transaction than the confirmed one'
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    ok 'the reboot restored the confirmed table'
    expect_restored_before_network
    if docker_guest; then
        wait_until 90 'Docker after the reboot' groot docker info
        live=$(bridge_ifindex docker0) || die 'cannot read the live ifindex of docker0'
        note "docker0 ifindex planned $planned, live $live"
    fi
    status restored
    if docker_guest && [[ "$(json_get "$STATUS_FILE" overall)" != healthy ]]; then
        expect_only_renumbered_docker0 "$planned" "$live"
        return
    fi
    expect_status overall healthy
    [[ "$STATUS_RC" == 0 ]] || die "a healthy status exited $STATUS_RC"
    expect_status boot_restore.state restored
    note 'status branch: healthy'
    ok 'status is healthy and reports the restore'
}

# Shards that also start the distribution's nftables.service.
loads_nftables_service() { [[ "$shard" == boot || "$shard" == debian ]]; }

manager_services() {
    if loads_nftables_service; then
        echo nftables.service
        return
    fi
    case "$manager" in
        ufw) echo ufw.service ;;
        firewalld) echo firewalld.service ;;
        iptables-persistent) echo netfilter-persistent.service iptables.service ip6tables.service ;;
        iptables-services) echo iptables.service ip6tables.service ;;
    esac
}

# A boot of this guest before `manyfw enable`, with every manager and service of
# the scenario installed: an ordering cycle it has is not ManyFW's. The caller
# removes ManyFW first. OpenRC reports no job to compare with.
record_ordering_baseline() {
    systemd_guest || return 0
    reboot_guest
    groot journalctl -b --no-pager -o short-monotonic >"$scenario_dir/baseline-journal.txt" \
        || die 'cannot read the journal of the boot before enable'
}

# The cycles of this boot, in journal.txt: none may name a ManyFW unit, and any
# other must be one the boot before enable had (lib/ordering-cycles.py).
expect_no_manyfw_ordering_cycle() {
    local cycle
    python3 -I "$KVM_DIR/lib/ordering-cycles.py" "$scenario_dir/baseline-journal.txt" \
        "$scenario_dir/journal.txt" >"$scenario_dir/ordering-cycles.txt" \
        2>"$scenario_dir/ordering-cycles.err" \
        || die "systemd reports an ordering cycle: $(cat "$scenario_dir/ordering-cycles.err")"
    while IFS= read -r cycle; do
        note "ordering cycle of this guest, also on the boot before enable: $cycle"
    done <"$scenario_dir/ordering-cycles.txt"
    ok 'no ordering cycle names a ManyFW unit, and any other was on the boot before enable'
}

# After a boot: no ordering cycle of ManyFW's, and the restore after every
# service of manager_services and before the network. Unit order only: a
# Type=dbus unit (firewalld) is active before its rules are loaded.
expect_boot_order() {
    local service restore_start
    if systemd_guest; then
        groot systemd-analyze verify /etc/systemd/system/manyfw-restore.service \
            >"$scenario_dir/systemd-analyze-verify.txt" 2>&1 || true
        groot systemd-analyze critical-chain manyfw-restore.service \
            >"$scenario_dir/critical-chain.txt" 2>&1 || true
        groot journalctl -b --no-pager -o short-monotonic >"$scenario_dir/journal.txt"
        ! grep -qiE 'ordering cycle|dependency cycle' "$scenario_dir/systemd-analyze-verify.txt" \
            || die 'systemd-analyze verify reports an ordering cycle'
        expect_no_manyfw_ordering_cycle
        restore_start=$(unit_time manyfw-restore.service ExecMainStartTimestampMonotonic)
        for service in $(manager_services); do
            groot systemctl is-active --quiet "$service" || die "$service did not start at boot"
            (($(unit_time "$service" ActiveEnterTimestampMonotonic) <= restore_start)) \
                || die "the restore started before $service was active"
            ok "the restore started after $service"
        done
    else
        expect_restored_before_network
        ! grep -qiE 'circular|dependency cycle' "$scenario_dir/rc.log" \
            || die 'OpenRC reports a dependency cycle'
        ok 'no dependency cycle in rc.log'
    fi
    expect_restored_before_network
}

scenario_boot_ordering_no_cycle() {
    remove_manyfw
    if loads_nftables_service; then
        # The distribution's service starts with `flush ruleset`; a restore
        # ordered before it would lose its table. The baseline reboot loads its
        # table, so that the foreign state before and after the next boot can
        # be compared.
        groot sh -c 'cp -p /etc/nftables.conf /etc/nftables.conf.vps-orig
printf "%s\n" "#!/usr/sbin/nft -f" "flush ruleset" "table inet vps_nftables_service {" "  chain preserved {" "    counter" "  }" "}" >/etc/nftables.conf
systemctl enable nftables.service'
    fi
    record_ordering_baseline
    confirm_baseline
    foreign_begin reboot
    reboot_guest
    expect_boot_restored
    owned_table "$scenario_dir/owned-after.json"
    expect_boot_order
    expect_healthy ordering
    ok 'the restored table survived the other firewall services'
}

scenario_boot_pending_reboot_recovery() {
    local pending outcome
    confirm_baseline
    owned_table "$scenario_dir/owned-before.json"
    foreign_begin reboot
    {
        policy_allow
        policy_rule vps-extra any host:self 8081 allow 20
    } | stage_policy extra
    apply_policy pending extra 300
    pending=$APPLY_ID
    expect_state "$pending" confirmation
    reboot_guest
    wait_state rolled_back 90 "$pending"
    ok 'the transaction pending at the reboot was rolled back by recovery'
    boot_result "$scenario_dir/boot-restore.json"
    outcome=$(json_get "$scenario_dir/boot-restore.json" status)
    # Recovery and the restore start in parallel: the restore either leaves the
    # pending record to recovery, or runs after recovery finished and finds the
    # table. It never creates one over a pending transaction.
    [[ "$outcome" == deferred_to_recovery || "$outcome" == already_present ]] \
        || die "the boot restore reports '$outcome' with a pending transaction"
    ok "the boot restore left it to recovery ($outcome)"
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    ok 'the confirmed table is in force'
}

scenario_boot_unstarted_apply_does_not_block_restore() {
    local unstarted state
    confirm_baseline
    owned_table "$scenario_dir/owned-before.json"
    foreign_begin reboot
    {
        policy_allow
        policy_rule vps-extra any host:self 8081 allow 20
    } | stage_policy extra
    groot sh -c "install -m 0755 $G/vps-nft-fault.sh /usr/local/sbin/nft
mkdir -p /run/mfw-vps; rm -f /run/mfw-vps/hung; echo hang-unstarted >/run/mfw-vps/fault
nohup manyfw apply -f /var/tmp/vps-extra.toml --experimental --timeout 60 --allow-management-change >/root/vps-unstarted.log 2>&1 </dev/null &"
    wait_until 90 'Apply to stop before its first change' groot test -f /run/mfw-vps/hung
    unstarted=$(groot python3 -I -c 'import glob,json
for path in glob.glob("/var/lib/manyfw/transactions/*.json"):
    record = json.load(open(path))
    if record.get("state") in ("preflight", "checkpoint"):
        print(record["plan"]["transaction_id"])')
    [[ -n "$unstarted" && "$unstarted" != *$'\n'* ]] || die 'no single unstarted record exists'
    # Only the boot restore may handle the record in the next boot.
    groot systemctl disable --now manyfw-recovery.service
    groot pkill -KILL -f 'manyfw [a]pply'
    groot rm -f /usr/local/sbin/nft /run/mfw-vps/fault
    state=$(record_state "$unstarted")
    [[ "$state" == preflight || "$state" == checkpoint ]] || die "the killed Apply left state '$state'"
    ok "Apply was killed in $state"
    reboot_guest
    expect_boot_restored
    expect_state "$unstarted" failure
    ok 'the boot restore failed the unstarted record and restored'
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    enable_manyfw recovery-again
}

# --- a restore beside a shadowed allow ---------------------------------------

# How the boot restore records that it restored beside foreign drops or rejects
# that shadow allows (docs/SPECIFICATION.md): boot-restore.json keeps
# `restored` and adds `shadowed_allows`, an allow's ID and the finding about it
# each, absent when there are none; its `detail` and the restore unit's journal
# carry one warning naming the IDs.
SHADOW_WARNING='WARNING: foreign rules drop or reject traffic that these allow rules accept: '

# expect_restore_warning RULE FINDING, after expect_boot_restored: RULE alone is
# recorded as shadowed, its finding says FINDING, and the record and the journal
# warn of it.
expect_restore_warning() {
    local rule=$1 finding=$2 found warning
    found=$(python3 -I -c 'import json,sys
record = json.load(open(sys.argv[1], encoding="utf-8"))
allows = record["shadowed_allows"]
assert [allow["rule"] for allow in allows] == [sys.argv[2]], allows
assert sys.argv[3] in allows[0]["finding"], allows[0]["finding"]
print(allows[0]["finding"])' "$scenario_dir/boot-restore.json" "$rule" "$finding") \
        || die "the restore does not record $rule alone as shadowed, found as '$finding': $(cat "$scenario_dir/boot-restore.json")"
    warning="$SHADOW_WARNING$rule. The policy was restored"
    [[ "$(json_get "$scenario_dir/boot-restore.json" detail)" == *"; $warning"* ]] \
        || die "the detail of the restore does not warn of $rule: $(cat "$scenario_dir/boot-restore.json")"
    groot journalctl -b --no-pager -o cat -u manyfw-restore.service >"$scenario_dir/restore-journal.txt" \
        || die 'cannot read the journal of the restore'
    grep -qF "$warning" "$scenario_dir/restore-journal.txt" \
        || die "the journal of the restore does not warn that $rule is shadowed"
    note "restore finding: $found"
    ok "the restore records $rule as shadowed, and its detail and journal warn of it"
}

# A boot restore that shadows nothing, a refusal included, records no allow and
# warns of none.
expect_no_restore_warning() {
    local record=${1:-$scenario_dir/boot-restore.json}
    python3 -I -c 'import json,sys
record = json.load(open(sys.argv[1], encoding="utf-8"))
assert "shadowed_allows" not in record, record["shadowed_allows"]
assert sys.argv[2] not in record["detail"], record["detail"]' "$record" "$SHADOW_WARNING" \
        || die "the restore warns of a shadowed allow: $(cat "$record")"
}

# The line `status` adds to a refused `conflicts`: what the next boot's restore
# would make of the rules loaded now.
NEXT_BOOT_WARNS="on the rules loaded now, the next boot's restore would restore the policy with a warning, since only drops or rejects of allowed traffic stand in the way"
NEXT_BOOT_REFUSES="on the rules loaded now, the next boot's restore would refuse to restore it"
expect_next_boot() {
    local detail
    detail=$(json_get "$STATUS_FILE" conflicts.details)
    [[ "$detail" == *"$1"* ]] || die "status does not say '$1': $detail"
}

# `status` beside a confirmed policy with a shadowed allow: never healthy.
expect_status_shadowed() {
    local name=$1 finding=$2 detail
    status "$name"
    [[ "$STATUS_RC" != 0 ]] || die 'status exits 0 beside a shadowed allow'
    expect_status overall degraded
    expect_status owned_table.state in_sync
    expect_status conflicts.state refused
    detail=$(json_get "$STATUS_FILE" conflicts.details)
    [[ "$detail" == *"$finding"* ]] || die "status does not say '$finding': $detail"
    expect_next_boot "$NEXT_BOOT_WARNS"
    note "$name: status conflicts: refused $detail"
    ok "$name: status is degraded, reports the conflict and says the next boot would restore with a warning"
}

# The boot restore as `status` reports it for the whole boot after a restore
# beside a shadowed allow, the foreign rule gone or not: what was shadowed, told
# as what happened at boot.
expect_status_shadowed_restore() {
    local finding=${1:-} detail
    expect_status boot_restore.state restored_with_shadowed_allows
    detail=$(json_get "$STATUS_FILE" boot_restore.details)
    [[ "$detail" == *'at boot: allow rule '* && "$detail" == *"$finding"* ]] \
        || die "the boot restore item does not say what was shadowed at boot ('$finding'): $detail"
}

# The foreign rule gone: healthy, with that state still shown.
expect_healthy_after_shadow() {
    expect_healthy "$1"
    expect_status conflicts.state clear
    expect_status_shadowed_restore
    ok 'without the foreign rule status is healthy and still says how the boot restored'
}

expect_restore_refused() {
    local name=$1
    boot_result "$scenario_dir/$name-boot-restore.json"
    [[ "$(json_get "$scenario_dir/$name-boot-restore.json" status)" == refused ]] \
        || die "the boot restore did not refuse: $(cat "$scenario_dir/$name-boot-restore.json")"
    [[ "$(groot systemctl is-failed manyfw-restore.service)" == failed ]] \
        || die 'the refusing restore unit is not failed'
    status "$name"
    [[ "$STATUS_RC" != 0 ]] || die 'status exits 0 after a refused restore'
    expect_status boot_restore.state refused
    ok "$name: the restore refused and status reports it"
}

scenario_boot_refusal_foreign_table() {
    confirm_baseline
    groot sh -c 'cp -p /etc/nftables.conf /etc/nftables.conf.vps-orig
printf "%s\n" "#!/usr/sbin/nft -f" "table inet manyfw {" "  chain vps_foreign {" "    counter" "  }" "}" >/etc/nftables.conf
systemctl enable nftables.service'
    foreign_begin reboot
    reboot_guest
    expect_restore_refused foreign-table
    groot /usr/sbin/nft --json list table inet manyfw >"$scenario_dir/foreign-manyfw.json"
    python3 -I -c 'import json,sys
objects = json.load(open(sys.argv[1]))["nftables"]
assert [o["chain"]["name"] for o in objects if "chain" in o] == ["vps_foreign"], objects
assert len([o for o in objects if "rule" in o]) == 1, objects
assert "comment" not in next(o["table"] for o in objects if "table" in o), objects' \
        "$scenario_dir/foreign-manyfw.json" || die 'the foreign inet manyfw table was not left as found'
    ok 'the foreign inet manyfw table is as nftables.service loaded it'
}

scenario_boot_refusal_damaged_artifact() {
    local artifact
    confirm_baseline
    owned_table "$scenario_dir/owned-before.json"
    foreign_begin reboot
    artifact="/var/lib/manyfw/transactions/$(python3 -c 'import sys; print(sys.argv[1].encode().hex())' "$BASELINE_ID").artifact.json"
    groot cp -p "$artifact" /root/vps-artifact
    groot python3 -I -c 'import json,sys
path = sys.argv[1]
artifact = json.load(open(path))
assert "manyfw-rule-v1-" in artifact["document"]
artifact["document"] = artifact["document"].replace("manyfw-rule-v1-", "manyfw-rule-v1-x", 1)
open(path, "w").write(json.dumps(artifact))' "$artifact"
    reboot_guest
    expect_restore_refused damaged-artifact
    expect_no_owned_table
    ok 'the host was left without a ManyFW table'
    groot cp -p /root/vps-artifact "$artifact"
    reboot_guest
    expect_boot_restored
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    ok 'with the artifact intact again the next boot restores'
}

scenario_boot_status_after_flush() {
    confirm_baseline
    expect_healthy before
    ok 'status is healthy before the flush'
    groot /usr/sbin/nft flush ruleset
    # The flush is the scenario's own change: what status must not alter.
    foreign_begin
    status flushed
    [[ "$STATUS_RC" != 0 ]] || die 'status exits 0 after a flush'
    expect_status overall degraded
    expect_status owned_table.state missing
    ok 'status reports the missing table as degraded and exits non-zero'
}

scenario_boot_status_after_address_change() {
    reset_manyfw
    {
        policy_allow
        printf '[[nat]]\nid = "vps-redirect"\nchain = "dstnat"\naction = "redirect"\nsource = "cidr:198.18.51.0/24"\ndestination = "host:self"\nprotocol = "tcp"\nports = [18202]\nto_port = 18203\npriority = 10\n'
    } | stage_policy nat
    apply_policy apply nat 90
    confirm_new confirm
    expect_confirmed confirm
    foreign_begin
    expect_healthy before
    expect_status nat_host_addresses.state current
    groot sh -c 'ip link add mfw-addr type dummy && ip address add 192.0.2.77/32 dev mfw-addr && ip link set mfw-addr up'
    status changed
    [[ "$STATUS_RC" != 0 ]] || die 'status exits 0 after an address change'
    expect_status overall degraded
    expect_status nat_host_addresses.state changed
    ok 'a new host address grades status degraded and exits non-zero'
    groot ip link delete mfw-addr
    expect_healthy restored
    ok 'status is healthy again without the address'
}

scenario_boot_restore_iptables_capabilities() {
    confirm_baseline
    owned_table "$scenario_dir/owned-before.json"
    groot sh -c "mkdir -p /etc/mfw-vps && touch /etc/mfw-vps/iptables && sh $G/vps-boot-state.sh foreign"
    foreign_begin reboot
    reboot_guest
    groot iptables -C INPUT -p tcp --dport 18099 -j ACCEPT || die 'the iptables-nft rule is absent'
    groot iptables-legacy -C INPUT -p tcp --dport 18098 -j ACCEPT \
        || die 'the iptables-legacy rule is absent'
    groot journalctl -b -u manyfw-restore.service --no-pager >"$scenario_dir/restore-journal.txt"
    expect_boot_restored
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    ok 'the restore unit read both iptables backends and restored'
}

# The scenario above leaves an iptables-nft `ip filter` table and a legacy
# `filter` table, whose base chains the planner rightly takes for foreign ones
# (run 51608494230: MissingHook Forward and Ownership filter/INPUT in the next
# two scenarios). A legacy table goes only with its module, so the guest, which
# had neither table before, is rebooted: nothing is flushed or deleted.
remove_harness_xtables() {
    groot rm -f /etc/mfw-vps/iptables || return 1
    (reboot_guest) || return 1
    groot sh -c 'tables=$(/usr/sbin/nft list tables) || exit 1
if printf "%s\n" "$tables" | grep -qx "table ip filter"; then exit 1; fi
if grep -qsx filter /proc/net/ip_tables_names; then exit 1; fi' \
        || { echo 'cleanup: an xtables filter table survived the reboot'; return 1; }
}

# --- a destination-CIDR allow on INPUT ---------------------------------------

# Two more addresses of this host, inside and outside 198.18.52.0/24, and the
# client namespace's routes to them. Neither survives a reboot.
add_cidr_addresses() {
    groot sh -c 'set -e
ip link add mfw-addr type dummy
ip link set mfw-addr up
ip address add 198.18.52.1/32 dev mfw-addr
ip address add 198.18.53.1/32 dev mfw-addr
ip -n vpsclient route replace 198.18.52.1/32 via 198.18.51.1
ip -n vpsclient route replace 198.18.53.1/32 via 198.18.51.1'
}
# cidr_probe ADDRESS, from the client namespace.
cidr_probe() { groot ip netns exec vpsclient python3 -I "$G/vps-connect.py" 198.18.51.2 "$1" 18210; }

expect_cidr_policy() {
    local stage=$1
    wait_until 30 "the address inside the CIDR ($stage)" cidr_probe 198.18.52.1
    # The listener answers the other address on loopback, so the refusal from
    # the client is the policy's.
    wait_until 30 "the listener on the address outside the CIDR ($stage)" \
        groot python3 -I "$G/vps-connect.py" 198.18.53.1 198.18.53.1 18210
    guest_fails cidr_probe 198.18.53.1 >"$scenario_dir/$stage-outside.txt" 2>&1 \
        || die "an address outside the allowed CIDR is reachable ($stage)"
    ok "$stage: the address inside the CIDR is accepted and the one outside is denied"
}

scenario_boot_input_destination_cidr_after_reboot() {
    reset_manyfw
    add_cidr_addresses
    start_listener 18210
    wait_until 30 'the first address before any policy' cidr_probe 198.18.52.1
    wait_until 30 'the second address before any policy' cidr_probe 198.18.53.1
    {
        policy_allow
        policy_rule vps-cidr cidr:198.18.51.2/32 cidr:198.18.52.0/24 18210 allow 10
    } | stage_policy cidr
    apply_policy apply cidr 90
    confirm_new confirm
    expect_confirmed confirm
    groot /usr/sbin/nft list chain inet manyfw input >"$scenario_dir/input-chain.nft" \
        || die 'the confirmed table has no input chain'
    grep -q 'daddr 198\.18\.52\.0/24' "$scenario_dir/input-chain.nft" \
        || die 'the input chain names no destination CIDR'
    owned_table "$scenario_dir/owned-before.json"
    foreign_begin reboot
    expect_cidr_policy confirmed
    reboot_guest
    expect_boot_restored
    owned_table "$scenario_dir/owned-after.json"
    expect_same_owned_table "$scenario_dir/owned-before.json" "$scenario_dir/owned-after.json"
    ok 'the reboot restored the confirmed table'
    add_cidr_addresses
    start_listener 18210
    expect_cidr_policy rebooted
}

# Unit enablement of everything but ManyFW. A `transient` unit (a login
# session's scope, a container's) has no enablement and is not listed: the
# harness's own sessions come and go between the two listings.
foreign_units() {
    if systemd_guest; then
        groot sh -c "systemctl list-unit-files --no-legend --no-pager | grep -v '^manyfw-' | awk '\$2 != \"transient\" {print \$1, \$2}'" >"$1"
    else
        groot sh -c "rc-update show -v | grep -v manyfw-; ls /etc/init.d | grep -v manyfw-" >"$1"
    fi
}

# --- an SSH listener on a port the confirmed policy closes ---------------------

CLOSED_SSH_PORT=2222
# A runtime drop-in: a reboot, the runner's power cycle included, drops it. The
# marker says until when ssh.socket may hold the port.
SSH_SOCKET_DROPIN=/run/systemd/system/ssh.socket.d/zz-mfw-vps.conf
SSH_SOCKET_MARKER=/run/mfw-vps/ssh-socket
# A socket is not started while its service runs; the service is stopped, which
# keeps open sessions, and the next connection starts it with every socket. A
# failure puts it back, so that port 22 is not lost.
SSH_SOCKET_RELOAD='systemctl daemon-reload
systemctl stop ssh.service
systemctl restart ssh.socket || { systemctl start ssh.service; exit 1; }'

ssh_socket_listen() {
    groot sh -c "set -e
mkdir -p /run/mfw-vps ${SSH_SOCKET_DROPIN%/*}
touch $SSH_SOCKET_MARKER
printf '%s\n' '[Socket]' 'ListenStream=0.0.0.0:$CLOSED_SSH_PORT' >$SSH_SOCKET_DROPIN
$SSH_SOCKET_RELOAD"
}
# Also the runner's cleanup after a scenario that did not get this far.
ssh_socket_restore() {
    groot sh -c "set -e
rm -f $SSH_SOCKET_DROPIN
$SSH_SOCKET_RELOAD
rm -f $SSH_SOCKET_MARKER"
}

# The one definition of what `status` says of SSH ports the confirmed policy
# closes, its `ssh_access`. `ssh_port_noted PORT FILE`: exactly the one line of
# an IPv4 listener on every address at PORT. `ssh_port_noted none FILE`: state
# `none`, without details.
ssh_port_noted() {
    python3 -I -c 'import json,sys
port, path = sys.argv[1:]
expected = {"state": "none"}
if port != "none":
    expected = {"state": "closed_by_policy", "details": [
        f"SSH listens on 0.0.0.0:{port}, and the confirmed policy blocks new IPv4 connections "
        "from every source to it while it is loaded, now and after a reboot: to reach SSH there, "
        f"apply a policy that allows TCP port {port}"]}
sys.exit(0 if json.load(open(path, encoding="utf-8")).get("ssh_access") == expected else 1)' \
        "$1" "$2"
}
# expect_ssh_access NAME PORT|none, in the status report NAME took.
expect_ssh_access() {
    ssh_port_noted "$2" "$STATUS_FILE" \
        || die "status ($1): ssh_access is not that of '$2': $(cat "$STATUS_FILE")"
}

closed_port_probe() {
    groot ip netns exec vpsclient python3 -I "$G/vps-connect.py" 198.18.51.2 198.18.51.1 \
        "$CLOSED_SSH_PORT" SSH-
}
# expect_closed_ssh_listener NAME: an sshd answers on CLOSED_SSH_PORT on this
# host, the policy drops it from the client, and `status` stays healthy and
# says so, of that port alone.
expect_closed_ssh_listener() {
    local name=$1 listener
    listener=$(groot ss -Hltnp "sport = :$CLOSED_SSH_PORT") || die 'cannot list the listeners'
    printf '%s\n' "$listener" >"$scenario_dir/$name-listener.txt"
    [[ "$listener" == *'"sshd"'* ]] \
        || die "test bed: no sshd holds port $CLOSED_SSH_PORT ($name): $listener"
    groot python3 -I "$G/vps-connect.py" 198.18.51.1 198.18.51.1 "$CLOSED_SSH_PORT" SSH- \
        || die "test bed: no SSH server answers on port $CLOSED_SSH_PORT ($name)"
    guest_fails closed_port_probe >"$scenario_dir/$name-client.txt" 2>&1 \
        || die "the confirmed policy admits port $CLOSED_SSH_PORT ($name)"
    grep -q 'timed out' "$scenario_dir/$name-client.txt" \
        || die "the client was not refused by a drop: $(cat "$scenario_dir/$name-client.txt")"
    expect_healthy "$name"
    expect_ssh_access "$name" "$CLOSED_SSH_PORT"
    vm_ssh true || die "the harness source cannot open a new SSH connection ($name)"
}
# Healthy and nothing said, once nothing listens on CLOSED_SSH_PORT.
expect_no_closed_ssh_listener() {
    local listener
    listener=$(groot ss -Hltn "sport = :$CLOSED_SSH_PORT") || die 'cannot list the listeners'
    [[ -z "$listener" ]] || die "test bed: port $CLOSED_SSH_PORT is still listening ($1): $listener"
    vm_ssh true || die "the harness source cannot open a new SSH connection ($1)"
    expect_healthy "$1"
    expect_ssh_access "$1" none
}

port_free() {
    local listener
    listener=$(groot ss -Hltn "sport = :$1") || return 1
    [[ -z "$listener" ]]
}
# A second SSH listener beside port 22, on a port no rule allows: an sshd of
# its own, then the distribution's ssh.socket with one more address.
scenario_boot_status_ssh_port_closed() {
    foreign_begin
    confirm_baseline
    groot systemctl is-active --quiet ssh.socket || die 'test bed: SSH is not socket-activated'
    expect_no_closed_ssh_listener before

    alt_sshd_start 0.0.0.0 "$CLOSED_SSH_PORT"
    expect_closed_ssh_listener process
    ok 'an sshd on a closed port: status is healthy and names it alone'
    groot sh -c 'kill "$(cat /run/mfw-vps/sshd.pid)" && rm -f /run/mfw-vps/sshd.pid' \
        || die 'cannot stop the second sshd'
    wait_until 30 'the second sshd to stop listening' port_free "$CLOSED_SSH_PORT"
    expect_no_closed_ssh_listener process-gone
    ok 'with that sshd gone there is no note'

    ssh_socket_listen || die 'cannot add the port to ssh.socket'
    wait_ssh || die 'SSH was lost when ssh.socket got another port'
    expect_closed_ssh_listener socket
    ok 'ssh.socket on a closed port: status is healthy and names it alone'
    ssh_socket_restore || die 'cannot restore ssh.socket'
    wait_ssh || die 'SSH was lost when ssh.socket was restored'
    expect_no_closed_ssh_listener socket-gone
    ok 'with the port gone from ssh.socket there is no note'
}

# `disable` removes ManyFW's units and table, keeps its history and changes no
# other service.
expect_disable_removes_only_manyfw() {
    local directory left
    foreign_units "$scenario_dir/units-before.txt"
    groot manyfw disable >"$scenario_dir/disable.json" 2>"$scenario_dir/disable.err" \
        || die "manyfw disable failed: $(tail -1 "$scenario_dir/disable.err")"
    directory=/etc/systemd/system
    systemd_guest || directory=/etc/init.d
    left=$(groot ls -1 "$directory") || die "cannot list $directory"
    ! grep -q '^manyfw-' <<<"$left" || die 'disable left ManyFW unit files'
    expect_no_owned_table
    groot test -d /var/lib/manyfw/transactions || die 'disable removed the transaction history'
    ok 'disable removed the ManyFW units and table and kept its history'
    foreign_units "$scenario_dir/units-after.txt"
    cmp -s "$scenario_dir/units-before.txt" "$scenario_dir/units-after.txt" \
        || die 'disable changed other services'
    ok 'other services are unchanged'
}

scenario_boot_disable_removes_only_manyfw() {
    confirm_baseline
    foreign_begin
    expect_disable_removes_only_manyfw
}

# --- an encapsulated route ---------------------------------------------------

# A route that encapsulates can make this host consume packets of a prefix that
# is not local, so the delivery of that prefix is undecided (SECURITY): the
# planner refuses a plan over such routes, and a foreign drop requiring an
# address in the prefix stays a possible conflict, which `status` cannot judge.
# The route is to a documentation prefix (TEST-NET-2) through a tunnel device
# of its own; no route the harness uses changes.
encap_route_add() {
    groot sh -c 'set -e
ip link add mfw-encap type vxlan external dstport 4789
ip link set mfw-encap up
ip route add 198.51.100.0/24 encap ip id 100 dst 192.0.2.1 dev mfw-encap' \
        || die 'test bed: cannot add the encapsulated route'
    groot ip -d route show 198.51.100.0/24 >"$scenario_dir/encap-route.txt" \
        || die 'cannot read the route'
    grep -q 'encap ip' "$scenario_dir/encap-route.txt" \
        || die "test bed: the route is not encapsulated: $(cat "$scenario_dir/encap-route.txt")"
}

scenario_boot_encapsulated_route() {
    local detail diagnostic phase needle
    confirm_baseline
    foreign_begin
    # A drop for one address of the prefix, which this host does not hold.
    groot sh -c 'set -e
/usr/sbin/nft add table inet vps_encap
/usr/sbin/nft add chain inet vps_encap input "{ type filter hook input priority 0 ; policy accept ; }"
/usr/sbin/nft add rule inet vps_encap input ip daddr 198.51.100.5 tcp dport 22 counter drop' \
        || die 'test bed: cannot add the foreign drop'
    status control
    expect_status conflicts.state clear
    expect_status overall healthy
    ok 'without the route a foreign drop for an address this host does not hold is disjoint from the SSH allow'

    encap_route_add
    status encapsulated
    [[ "$STATUS_RC" != 0 ]] || die 'status exits 0 when it cannot tell whether Apply would admit the plan'
    expect_status conflicts.state unknown
    expect_status overall unknown
    detail=$(json_get "$STATUS_FILE" conflicts.details)
    [[ "$detail" == *'cannot be told'* && "$detail" == *'198.51.100.0/24'* ]] \
        || die "status does not say that the prefix cannot be told: $detail"
    note "status conflicts: unknown $detail"
    ok 'with the route the prefix is undecided, and status says it cannot be told'
    vm_ssh true || die 'the harness source cannot open a new SSH connection'

    # The route alone: the planner's refusal, and what status says of it.
    groot /usr/sbin/nft delete table inet vps_encap || die 'cannot delete the foreign drop'
    status route-only
    note "status with the route and no foreign drop: overall $(json_get "$STATUS_FILE" overall), conflicts $(json_get "$STATUS_FILE" conflicts.state)"
    ruleset_bytes "$scenario_dir/ruleset-before.nft"
    records_listing "$scenario_dir/records-before.txt"
    for phase in dry apply; do
        session "$phase" baseline 60
        fetch_session "$phase"
        [[ "$(session_rc "$phase" "$phase")" =~ ^[1-9][0-9]*$ ]] \
            || die "$phase was not refused: status $(session_rc "$phase" "$phase")"
        diagnostic=$(refusal_diagnostic "$scenario_dir/$phase-$phase.err") \
            || die "$phase left no refusal: $(tail -1 "$scenario_dir/$phase-$phase.err" 2>/dev/null)"
        for needle in 'planner refused:' 'host routes observation is incomplete or unavailable' \
            '198.51.100.0/24'; do
            [[ "$diagnostic" == *"$needle"* ]] || die "$phase: the refusal does not say '$needle': $diagnostic"
        done
        note "$phase diagnostic: $diagnostic"
    done
    no_pending_transaction || die 'the refused Apply left a transaction pending'
    records_listing "$scenario_dir/records-after.txt"
    cmp -s "$scenario_dir/records-before.txt" "$scenario_dir/records-after.txt" \
        || die 'the refused Apply left a transaction or arm record'
    ruleset_bytes "$scenario_dir/ruleset-after.nft"
    cmp -s "$scenario_dir/ruleset-before.nft" "$scenario_dir/ruleset-after.nft" \
        || die 'the refused Apply changed the ruleset'
    ok 'the planner refuses the dry run and Apply over the route, naming it, and nothing changes'

    groot ip link delete mfw-encap || die 'cannot delete the encapsulated route'
    expect_healthy removed
    session dry baseline 60
    fetch_session removed
    [[ "$(session_rc removed dry)" == 0 \
        && "$(json_get "$scenario_dir/removed-dry.json" status)" == would_apply ]] \
        || die "the dry run still refuses without the route: $(tail -1 "$scenario_dir/removed-dry.err" 2>/dev/null)"
    vm_ssh true || die 'the harness source cannot open a new SSH connection'
    ok 'without the route status is healthy, the same policy would apply, and SSH works'
}
