# shellcheck shell=bash
# Observed Apply scenarios (#65 stage 6) for production-recovery.sh: the
# product observes the host itself. `manyfw plan -f POLICY --observe` and
# `manyfw apply -f POLICY` take a TOML policy, never a harness-built bundle,
# so nothing here uses docker-forward-bundle, input-apply-bundle or any other
# producer. Sourced after lib/docker-forward.sh, lib/docker-forward-recovery.sh
# and lib/v2-nat.sh; relies on the suite's globals (evidence, KVM_DIR, ssh_source,
# current_stage, ...) and helpers (vm_ssh, vm_scp_to, mark, die, scaled,
# apply_plan, confirm_apply, wait_state, wait_table_absent, reboot_guest,
# save_apply, assert_same_json_ignoring_counters, assert_foreign_rules_preserved,
# ...), and on the seam3_*, issue51_* and v2_nat_* helpers, resolved when these
# functions run. Every mutation happens in the disposable guest.
#
# The judgements are made by lib/observed-plan.py, tested offline by
# evidence/test_observed_plan.py.
#
# Scenarios, each of which first establishes and ASSERTS its precondition (so
# it runs the same sharded, on a fresh guest, and in the unsharded run, after
# the other stages):
#   observed_plan_bare_host_hooks_absent: `plan -f --observe` on an empty
#       ruleset (Docker disabled, the guest rebooted) plans INPUT, OUTPUT,
#       NAT and the forward default on hooks that have no foreign base chain,
#       and changes nothing (the ruleset, the transaction records, no probe
#       table left).
#   observed_apply_bare_host_confirm_and_rollback: `apply -f` on that bare
#       host; packet checks, a confirmation, and a second Apply left
#       unconfirmed that rolls back at its deadline.
#   observed_plan_dry_run_is_read_only: `apply -f --dry-run` changes nothing.
#   observed_apply_docker_published_allow_{iptables,nftables}: a `docker run
#       -p` published service allowed by a v2 rule, reachable from the
#       planned source only, next to an UNLABELLED publishing container that
#       the deny default closes (`container:<id>`).

oa_plan_helper="$KVM_DIR/lib/observed-plan.py"
oa_host_address=198.18.51.1
# The IPv6 side of the same veth pair (issue51_setup_client_namespace).
oa_host_address_v6=2001:db8:51::1
seam3_planned_source_v6=2001:db8:51::2
oa_client_ns=issue51-client
oa_allowed_port=18200
oa_denied_port=18201
oa_redirect_port=18202
oa_redirect_target=18203
oa_unlabelled_port=18083
oa_batches_log=/var/log/manyfw-issue24/production-batches.log

# Runs a judgement of the helper; its reason is the failure message.
oa_expect() {
    local context=$1 reason
    shift
    reason=$(python3 -I "$oa_plan_helper" "$@" 2>&1) || die "$context: $reason"
}

# The bare-host policy: INPUT (the management SSH and one allowed port from
# the planned source), OUTPUT (a deny of this host's egress to one network),
# NAT (a redirect and a masquerade), and a deny default (the FORWARD
# default). Variant b also allows the port variant a keeps closed.
oa_bare_policy() {
    local variant=$1
    printf 'version = 2\ndefault_action = "deny"\n\n'
    printf '[[rules]]\nid = "obs-management-ssh"\nsource = "cidr:%s/32"\ndestination = "host:self"\nprotocol = "tcp"\nports = [22]\naction = "allow"\npriority = 5\n\n' \
        "$ssh_source"
    printf '[[rules]]\nid = "obs-allowed-port"\nsource = "cidr:%s/32"\ndestination = "host:self"\nprotocol = "tcp"\nports = [%s]\naction = "allow"\npriority = 10\n\n' \
        "$seam3_planned_source" "$oa_allowed_port"
    # No IPv6 rule on purpose: the deny default closes INPUT for IPv6 too
    # (owner decision, 2026-12-09), which the probes below prove.
    if [[ "$variant" == b ]]; then
        printf '[[rules]]\nid = "obs-second-port"\nsource = "cidr:%s/32"\ndestination = "host:self"\nprotocol = "tcp"\nports = [%s]\naction = "allow"\npriority = 11\n\n' \
            "$seam3_planned_source" "$oa_denied_port"
    fi
    printf '[[rules]]\nid = "obs-no-smtp"\nsource = "host:self"\ndestination = "cidr:198.51.100.0/24"\nprotocol = "tcp"\nports = [25]\naction = "deny"\npriority = 20\n\n'
    printf '[[nat]]\nid = "obs-redirect"\nchain = "dstnat"\naction = "redirect"\nsource = "cidr:198.18.51.0/24"\ndestination = "host:self"\nprotocol = "tcp"\nports = [%s]\nto_port = %s\npriority = 10\n\n' \
        "$oa_redirect_port" "$oa_redirect_target"
    printf '[[nat]]\nid = "obs-masquerade"\nchain = "srcnat"\naction = "masquerade"\nsource = "cidr:10.8.0.0/24"\ndestination = "any"\npriority = 10\n'
}

# The Docker policy: the management SSH, and the published service allowed
# for the planned source only (a FORWARD allow under the forward default).
oa_docker_policy() {
    printf 'version = 2\ndefault_action = "deny"\n\n'
    printf '[[rules]]\nid = "obs-management-ssh"\nsource = "cidr:%s/32"\ndestination = "host:self"\nprotocol = "tcp"\nports = [22]\naction = "allow"\npriority = 5\n\n' \
        "$ssh_source"
    printf '[[rules]]\nid = "obs-published-web"\nsource = "cidr:%s/32"\ndestination = "docker:issue51-web"\nprotocol = "tcp"\nports = [8080]\naction = "allow"\npriority = 10\n' \
        "$seam3_planned_source"
}

# Writes the policy into the evidence and the guest; prints its guest path.
oa_stage_policy() {
    local name=$1 kind=$2 variant=${3:-a}
    case "$kind" in
        bare) oa_bare_policy "$variant" >"$evidence/$name-policy.toml" ;;
        docker) oa_docker_policy >"$evidence/$name-policy.toml" ;;
        *) die "unknown observed-apply policy kind: $kind" ;;
    esac
    vm_scp_to "$evidence/$name-policy.toml" "/tmp/observed-$name-policy.toml"
    printf '/tmp/observed-%s-policy.toml\n' "$name"
}

# For a policy Apply prints its review (operations, closures, warnings) to
# stderr BEFORE it starts the transaction, and the confirmation token only
# after it: the review is there, in order, and holds no token (the token is
# given on stdin, never on a command line).
oa_assert_review() {
    local name=$1 token=$2 kind=$3 reason
    reason=$(printf '%s\n' "$token" \
        | python3 -I "$oa_plan_helper" apply-review "$evidence/$name-apply.stderr" "$kind" 2>&1) \
        || die "$name: Apply's review is not the expected one: $reason"
}

# What a scenario must leave alone: the whole ruleset, the transaction and
# arm records (by content), and the archive of the nft batches the shim saw.
oa_snapshot() {
    local name=$1 phase=$2
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-$phase.json" \
        || die "cannot list the ruleset: $name $phase"
    vm_ssh sudo bash -c 'cd /var/lib/manyfw 2>/dev/null || exit 0
find transactions arm -type f -exec sha256sum {} + 2>/dev/null | sort -k2
exit 0' >"$evidence/$name-records-$phase.txt" \
        || die "cannot list the transaction records: $name $phase"
    vm_ssh sudo cat "$oa_batches_log" >"$evidence/$name-batches-$phase.txt" \
        || die "cannot read the nft batch archive: $name $phase"
}

# Nothing changed: the ruleset (normalized), the records, and no probe table.
oa_assert_read_only() {
    local name=$1
    assert_same_json_ignoring_counters "$evidence/$name-ruleset-before.json" \
        "$evidence/$name-ruleset-after.json" \
        || die "the ruleset changed: $name"
    oa_expect "$name: a transaction or arm record changed" records-unchanged \
        "$evidence/$name-records-before.txt" "$evidence/$name-records-after.txt"
    oa_expect "$name: a probe table remains" no-probe-table \
        "$evidence/$name-ruleset-after.json"
}

# --- the bare host ---------------------------------------------------------

# Why the guest is not a bare host (nothing printed and status 0 when it is):
# Docker runs, any nftables table exists, iptables holds a table or a rule,
# or an interface looks like a Docker bridge.
oa_bare_problem() {
    local name=$1 reason
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset.json" 2>/dev/null \
        || { echo 'cannot list the nftables ruleset'; return 1; }
    vm_ssh sudo iptables-save >"$evidence/$name-iptables-v4.txt" 2>/dev/null \
        || { echo 'cannot read the iptables rules'; return 1; }
    vm_ssh sudo ip6tables-save >"$evidence/$name-iptables-v6.txt" 2>/dev/null \
        || { echo 'cannot read the ip6tables rules'; return 1; }
    vm_ssh ip -j link show >"$evidence/$name-links.json" 2>/dev/null \
        || { echo 'cannot list the interfaces'; return 1; }
    # iptables-legacy: no table registered (an absent file means no module).
    vm_ssh sudo bash -c 'cat /proc/net/ip_tables_names 2>/dev/null || true' \
        >"$evidence/$name-legacy-tables-v4.txt" 2>/dev/null \
        || { echo 'cannot read the iptables-legacy table names'; return 1; }
    vm_ssh sudo bash -c 'cat /proc/net/ip6_tables_names 2>/dev/null || true' \
        >"$evidence/$name-legacy-tables-v6.txt" 2>/dev/null \
        || { echo 'cannot read the ip6tables-legacy table names'; return 1; }
    if vm_ssh sudo systemctl is-active --quiet docker.service; then
        echo 'Docker is running'
        return 1
    fi
    for check in "empty-ruleset $evidence/$name-ruleset.json" \
        "empty-iptables $evidence/$name-iptables-v4.txt" \
        "empty-iptables $evidence/$name-iptables-v6.txt" \
        "empty-table-names $evidence/$name-legacy-tables-v4.txt" \
        "empty-table-names $evidence/$name-legacy-tables-v6.txt" \
        "no-docker-bridge $evidence/$name-links.json"; do
        # shellcheck disable=SC2086
        if ! reason=$(python3 -I "$oa_plan_helper" $check 2>&1); then
            printf '%s\n' "$reason"
            return 1
        fi
    done
}

# Disables Docker and reboots: the ruleset, Docker's tables and its bridges
# are runtime state, gone after the boot.
oa_make_bare_host() {
    local name=$1 old_boot new_boot
    observed_docker_disabled=yes
    vm_ssh sudo systemctl disable --now docker.service docker.socket \
        >"$evidence/$name-docker-disable.txt" 2>&1 \
        || die "Docker could not be disabled: $name"
    old_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
    reboot_guest
    new_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
    [[ "$old_boot" != "$new_boot" ]] || die "the bare-host reboot did not change the boot ID: $name"
    printf '%s\n%s\n' "$old_boot" "$new_boot" >"$evidence/$name-boot-ids.txt"
    vm_ssh sudo systemctl is-active --quiet manyfw-recovery.service \
        || die "the recovery supervisor did not come back after the reboot: $name"
}

# Establishes the bare host if the guest is not one, then asserts it.
oa_ensure_bare_host() {
    local name=$1 problem
    if ! problem=$(oa_bare_problem "$name-before"); then
        printf '%s\n' "$problem" >"$evidence/$name-not-bare.txt"
        oa_make_bare_host "$name"
    fi
    problem=$(oa_bare_problem "$name") \
        || die "the guest is not a bare host (precondition): $name: $problem"
}

# The listeners the packet checks need, and the client namespace.
oa_start_listeners() {
    issue51_setup_client_namespace
    v2_nat_start_listener issue65-obs-allowed "" allowed local "$oa_allowed_port" "$oa_host_address"
    v2_nat_start_listener issue65-obs-denied "" denied local "$oa_denied_port" "$oa_host_address"
}
oa_stop_listeners() {
    v2_nat_stop_listener issue65-obs-allowed || die 'the allowed-port listener did not stop'
    v2_nat_stop_listener issue65-obs-denied || die 'the denied-port listener did not stop'
}

# One connection to the host from the client namespace, from `source`.
oa_connect_expect() {
    local expectation=$1 name=$2 port=$3 source=$4 address=${5:-$oa_host_address}
    v2_nat_expect "$expectation" "$name" "$oa_client_ns" "$address" "$port" "$source"
}

# A new SSH connection, not the harness's: management is kept.
oa_assert_ssh() {
    local name=$1
    vm_ssh_probe 20 >"$evidence/$name-ssh.txt" 2>&1 \
        || die "a new SSH connection failed: $name ($(tr '\n' ' ' <"$evidence/$name-ssh.txt"))"
}

# Before any ManyFW policy every port answers: the controls that make the
# closed verdicts below mean something.
oa_assert_open() {
    local name=$1
    # IPv6: the same host answers (an RST, nothing listens) before any policy,
    # so the drops below mean something.
    oa_connect_expect refused "$name-v6-denied-port" "$oa_denied_port" "$seam3_planned_source_v6" "$oa_host_address_v6"
    oa_connect_expect "answered:allowed $oa_host_address" "$name-allowed-port" "$oa_allowed_port" "$seam3_planned_source"
    oa_connect_expect "answered:denied $oa_host_address" "$name-denied-port" "$oa_denied_port" "$seam3_planned_source"
    oa_connect_expect "answered:allowed $oa_host_address" "$name-allowed-port-other-source" "$oa_allowed_port" "$seam3_outside_source"
}

# Policy a in force: its port is open to its source only, the other closed.
oa_assert_policy_a() {
    local name=$1
    oa_connect_expect "answered:allowed $oa_host_address" "$name-allowed" "$oa_allowed_port" "$seam3_planned_source"
    oa_connect_expect closed "$name-allowed-port-other-source" "$oa_allowed_port" "$seam3_outside_source"
    oa_connect_expect closed "$name-denied-port" "$oa_denied_port" "$seam3_planned_source"
    # IPv6: the policy has no IPv6 rule, and the deny default closes INPUT for
    # IPv6 as well (owner decision, 2026-12-09): the SYN is dropped (a timeout,
    # not the refusal an open host gives), for the allowed and the other port.
    oa_connect_expect dropped "$name-v6-allowed-port" "$oa_allowed_port" "$seam3_planned_source_v6" "$oa_host_address_v6"
    oa_connect_expect dropped "$name-v6-denied-port" "$oa_denied_port" "$seam3_planned_source_v6" "$oa_host_address_v6"
    oa_assert_ssh "$name"
}

# --- 1. plan -f POLICY --observe on a bare host ----------------------------

observed_plan_bare_host_scenario() {
    local name=observed-plan-bare policy rc=0
    current_stage=observed_plan_bare_host_hooks_absent
    oa_ensure_bare_host "$name-host"
    policy=$(oa_stage_policy "$name" bare a)
    oa_snapshot "$name" before
    vm_ssh sudo manyfw plan -f "$policy" --observe --experimental \
        >"$evidence/$name-plan.json" 2>"$evidence/$name-plan.stderr" || rc=$?
    [[ "$rc" == 0 ]] || die "plan --observe failed on the bare host (status $rc): $(tr '\n' ' ' <"$evidence/$name-plan.stderr")"
    if grep -q 'plan is blocked' "$evidence/$name-plan.stderr"; then
        die "plan --observe reports the bare-host plan blocked: $(tr '\n' ' ' <"$evidence/$name-plan.stderr")"
    fi
    oa_snapshot "$name" after
    oa_expect "$name: the bare-host plan is not the expected one" bare-plan "$evidence/$name-plan.json"
    oa_assert_read_only "$name"
    wait_table_absent "$name" 2 || die "plan --observe left a ManyFW table: $name"
    # The capability probe ran, as a check-only batch, and left nothing.
    oa_expect "$name: no probe batch was archived" check-grew probe \
        "$evidence/$name-batches-before.txt" "$evidence/$name-batches-after.txt"
}

# --- 2. apply -f POLICY on a bare host -------------------------------------

observed_apply_bare_host_scenario() {
    local name=observed-apply-bare policy output transaction_id token pending_id
    current_stage=observed_apply_bare_host_confirm_and_rollback
    oa_ensure_bare_host "$name-host"
    oa_start_listeners
    oa_assert_open "$name-before"
    policy=$(oa_stage_policy "$name" bare a)
    oa_snapshot "$name" before
    output=$(vm_ssh sudo manyfw apply -f "$policy" --experimental --timeout 60 \
        2>"$evidence/$name-apply.stderr") \
        || die "apply -f POLICY failed on the bare host: $name"
    save_apply "$name-apply" "$output"
    oa_expect "$name: Apply's report is not the expected one" apply-report \
        "$evidence/$name-apply.json" bare
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    oa_assert_review "$name" "$token" bare
    # In force before the confirmation, over a new SSH connection.
    oa_assert_policy_a "$name-pending"
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    oa_assert_policy_a "$name-confirmed"
    seam3_owned_table_snapshot "$evidence/$name-confirmed.json"
    oa_expect "$name: the owned table lacks the bare-host layout" owned-layout \
        "$evidence/$name-confirmed.json" bare
    oa_snapshot "$name" after
    assert_foreign_rules_preserved "$evidence/$name-ruleset-before.json" \
        "$evidence/$name-ruleset-after.json" \
        || die "Apply changed foreign nftables state: $name"
    oa_expect "$name: a probe table remains" no-probe-table "$evidence/$name-ruleset-after.json"

    # A second Apply, left unconfirmed, is in force until its deadline and
    # rolls back to the confirmed table exactly.
    policy=$(oa_stage_policy "$name-second" bare b)
    output=$(vm_ssh sudo manyfw apply -f "$policy" --experimental --timeout 30 \
        2>"$evidence/$name-second-apply.stderr") \
        || die "the second apply -f POLICY failed: $name"
    save_apply "$name-second-apply" "$output"
    pending_id=$(seam3_json_field "$output" transaction_id)
    oa_assert_review "$name-second" "$(seam3_json_field "$output" confirmation_token)" bare
    wait_state confirmation 10 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-second-pending.json"
    seam3_assert_owned_tables_differ "$evidence/$name-confirmed.json" \
        "$evidence/$name-second-pending.json" \
        "the second Apply did not change the owned table; the rollback would be vacuous: $name"
    oa_connect_expect "answered:denied $oa_host_address" "$name-second-denied-port" \
        "$oa_denied_port" "$seam3_planned_source"
    oa_assert_ssh "$name-second-pending"
    wait_state rolled_back 60 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-rolled-back.json"
    assert_same_json_ignoring_counters "$evidence/$name-confirmed.json" \
        "$evidence/$name-rolled-back.json" \
        || die "the rollback did not restore the confirmed table exactly: $name"
    oa_assert_policy_a "$name-rolled-back"
    oa_stop_listeners
}

# --- 3. apply -f POLICY --dry-run is read-only -----------------------------

# Establishes a confirmed bare-host policy if the owned table is absent.
oa_ensure_confirmed_policy() {
    local name=$1 policy output transaction_id token
    if vm_ssh sudo bash -c 'nft list table inet manyfw >/dev/null 2>&1'; then
        seam3_owned_table_snapshot "$evidence/$name-precondition.json"
        oa_expect "$name: the owned table is not the confirmed bare-host policy" owned-layout \
            "$evidence/$name-precondition.json" bare
        return 0
    fi
    oa_ensure_bare_host "$name-host"
    policy=$(oa_stage_policy "$name-established" bare a)
    output=$(vm_ssh sudo manyfw apply -f "$policy" --experimental --timeout 60) \
        || die "the policy that the dry run needs in force could not be applied: $name"
    save_apply "$name-established-apply" "$output"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-established-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-precondition.json"
    oa_expect "$name: the owned table is not the confirmed bare-host policy" owned-layout \
        "$evidence/$name-precondition.json" bare
}

observed_plan_dry_run_scenario() {
    local name=observed-dry-run policy rc=0
    current_stage=observed_plan_dry_run_is_read_only
    oa_ensure_confirmed_policy "$name"
    policy=$(oa_stage_policy "$name" bare b)
    oa_snapshot "$name" before
    vm_ssh sudo manyfw apply -f "$policy" --experimental --dry-run \
        >"$evidence/$name-report.json" 2>"$evidence/$name-report.stderr" || rc=$?
    [[ "$rc" == 0 ]] || die "apply --dry-run of a policy refused (status $rc): $(tr '\n' ' ' <"$evidence/$name-report.stderr")"
    oa_snapshot "$name" after
    oa_expect "$name: the dry run's report is not the expected one" dry-run-report \
        "$evidence/$name-report.json"
    oa_assert_read_only "$name"
    seam3_owned_table_snapshot "$evidence/$name-owned-after.json"
    assert_same_json_ignoring_counters "$evidence/$name-precondition.json" \
        "$evidence/$name-owned-after.json" \
        || die "the dry run changed the owned table: $name"
    # The probe, and the dry run's own validation of the change, are check-only
    # batches of their own kinds.
    oa_expect "$name: no probe batch was archived" check-grew probe \
        "$evidence/$name-batches-before.txt" "$evidence/$name-batches-after.txt"
    oa_expect "$name: the change was not validated with nft --check" check-grew owned \
        "$evidence/$name-batches-before.txt" "$evidence/$name-batches-after.txt"
}

# --- 4. a published Docker service, in each Docker mode --------------------

# Harness-only cleanup of the disposable guest, outside any transaction (the
# real nft, as issue51_clear_owned_forward_drops): a policy of an earlier
# scenario would otherwise close this scenario's published ports.
oa_remove_owned_table() {
    local name=$1
    vm_ssh sudo bash -c 'real_nft=/usr/sbin/nft; if "$real_nft" list table inet manyfw >/dev/null 2>&1; then "$real_nft" delete table inet manyfw; fi' \
        || die "the owned table could not be removed: $name"
    wait_table_absent "$name" 2 || die "the owned table is still present: $name"
}

# Docker running in the mode the scenario names, asserted from the daemon.
oa_ensure_docker() {
    local mode=$1 name=$2 backend ready=no
    if ! vm_ssh sudo systemctl is-active --quiet docker.service; then
        vm_ssh sudo systemctl enable --now docker.socket docker.service \
            >"$evidence/$name-docker-enable.txt" 2>&1 \
            || die "Docker could not be enabled: $name"
        observed_docker_disabled=no
    fi
    for _ in $(seq 1 "$(scaled 60)"); do
        if vm_ssh sudo docker info >/dev/null 2>&1; then ready=yes; break; fi
        sleep 1
    done
    [[ "$ready" == yes ]] || die "the Docker daemon did not become ready: $name"
    backend=$(vm_ssh sudo docker info --format '{{.FirewallBackend.Driver}}')
    printf '%s\n' "$backend" >"$evidence/$name-docker-firewall-backend.txt"
    if [[ "$mode" == nftables ]]; then
        [[ "$backend" == nftables ]] || die "Docker is not in native nftables mode (precondition): $name ($backend)"
    else
        [[ -n "$backend" && "$backend" != nftables ]] \
            || die "Docker is not in iptables mode (precondition): $name ($backend)"
    fi
}

# One probe of a published port from `source`: reachable (answered), or
# dropped, by the harness's own probe.
oa_publication_probe() {
    local mode=$1 name=$2 source=$3 port=$4 status=0
    if [[ "$mode" == reachable ]]; then
        vm_ssh sudo /usr/local/bin/issue51-forward-probe reachable \
            "$seam3_published_address" "$source" "$(scaled 30)" "$port" \
            >"$evidence/$name.json" 2>"$evidence/$name.err" || status=$?
    else
        vm_ssh sudo /usr/local/bin/issue51-forward-probe dropped \
            "$seam3_published_address" "$source" "$port" \
            >"$evidence/$name.json" 2>"$evidence/$name.err" || status=$?
    fi
    [[ "$status" == 0 ]] || die "the published port $port from $source is not $mode: $name"
}

# Before any ManyFW policy both publications answer every source.
oa_docker_controls() {
    local name=$1
    oa_publication_probe reachable "$name-service-planned" "$seam3_planned_source" 18080
    oa_publication_probe reachable "$name-service-outside" "$seam3_outside_source" 18080
    oa_publication_probe reachable "$name-unlabelled-planned" "$seam3_planned_source" "$oa_unlabelled_port"
    oa_publication_probe reachable "$name-unlabelled-outside" "$seam3_outside_source" "$oa_unlabelled_port"
}

# The policy in force: the service for the planned source only, the
# unlabelled container's publication for nobody (the deny default), SSH kept.
oa_docker_probes() {
    local name=$1
    oa_publication_probe reachable "$name-service-planned" "$seam3_planned_source" 18080
    oa_publication_probe dropped "$name-service-outside" "$seam3_outside_source" 18080
    oa_publication_probe dropped "$name-unlabelled-planned" "$seam3_planned_source" "$oa_unlabelled_port"
    oa_publication_probe dropped "$name-unlabelled-outside" "$seam3_outside_source" "$oa_unlabelled_port"
    oa_assert_ssh "$name"
}

observed_apply_docker_scenario() {
    local mode=$1 name="observed-apply-docker-$1" network="obs-$1"
    local policy output transaction_id token unlabelled labels
    current_stage="observed_apply_docker_published_allow_$mode"
    seam3_begin "observed_apply_docker_published_allow_$mode" "$name"
    oa_remove_owned_table "$name"
    oa_ensure_docker "$mode" "$name"
    issue51_setup_client_namespace
    # The labelled service the rule names, and an UNLABELLED container (no
    # ManyFW label, no Compose service) publishing a port of its own.
    observed_containers_started=yes
    seam3_start_container "$network" 172.31.70.0/24 172.31.70.10 "$name"
    vm_ssh sudo docker run --detach --restart=no --name observed-unlabelled \
        --network "$network" --ip 172.31.70.11 \
        --publish "$seam3_published_address:$oa_unlabelled_port:8080" python:3.12-alpine \
        python3 -u -c "$seam3_container_program" >"$evidence/$name-unlabelled-id.txt"
    unlabelled=$(vm_ssh sudo docker inspect --format '{{.Id}}' observed-unlabelled)
    [[ "$unlabelled" =~ ^[0-9a-f]{12,64}$ ]] || die "the unlabelled container has no ID: $name ($unlabelled)"
    labels=$(vm_ssh sudo docker inspect --format '{{json .Config.Labels}}' observed-unlabelled)
    printf '%s\n' "$labels" >"$evidence/$name-unlabelled-labels.json"
    [[ "$labels" != *com.manyfw* && "$labels" != *com.docker.compose* ]] \
        || die "the container that must be unlabelled carries an identity label: $name ($labels)"
    oa_docker_controls "$name-before"
    policy=$(oa_stage_policy "$name" docker)
    # The plan alone first (read-only).
    vm_ssh sudo manyfw plan -f "$policy" --observe --experimental \
        >"$evidence/$name-plan.json" 2>"$evidence/$name-plan.stderr" \
        || die "plan --observe failed with Docker in $mode mode: $name ($(tr '\n' ' ' <"$evidence/$name-plan.stderr"))"
    oa_expect "$name: the Docker plan is not the expected one" docker-plan \
        "$evidence/$name-plan.json" "$unlabelled"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-before.json"
    issue51_snapshot_iptables "$name" before
    output=$(vm_ssh sudo manyfw apply -f "$policy" --experimental --timeout 60 \
        2>"$evidence/$name-apply.stderr") \
        || die "apply -f POLICY failed with Docker in $mode mode: $name"
    save_apply "$name-apply" "$output"
    oa_expect "$name: Apply's report is not the expected one" apply-report \
        "$evidence/$name-apply.json" docker "$unlabelled"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    oa_assert_review "$name" "$token" docker
    oa_docker_probes "$name-pending"
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    oa_docker_probes "$name-confirmed"
    seam3_owned_table_snapshot "$evidence/$name-confirmed.json"
    oa_expect "$name: the owned table lacks the forward layout" owned-layout \
        "$evidence/$name-confirmed.json" docker
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-after.json"
    assert_foreign_rules_preserved "$evidence/$name-ruleset-before.json" \
        "$evidence/$name-ruleset-after.json" \
        || die "Apply changed foreign nftables state: $name"
    issue51_snapshot_iptables "$name" after
    issue51_assert_iptables_unchanged "$name"
    vm_ssh sudo docker rm --force observed-unlabelled >/dev/null
    seam3_remove_container "$network"
    observed_containers_started=no
    # Back to the suite's confirmed v1 baseline plan: later stages plan
    # against it.
    output=$(apply_plan /tmp/issue24-plan-v4.json 60)
    save_apply "$name-baseline-apply" "$output"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-baseline-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    issue51_clear_owned_forward_drops
    seam3_end
}
