# shellcheck shell=bash
# Docker FORWARD recovery scenarios (nftables-by-default spec, Seam 3) for
# production-recovery.sh. Sourced after lib/docker-forward.sh; relies on the
# suite's globals (evidence, KVM_DIR, current_stage, ...) and helpers (vm_ssh,
# mark, apply_plan, bind_plan, confirm_apply, wait_state, reboot_guest, ...),
# resolved when these functions run. Every mutation happens in the disposable
# guest; container addresses use test-only subnets in 172.31.60.0/22.

seam3_published_address=198.18.51.1
seam3_planned_source=198.18.51.2
seam3_outside_source=198.18.51.3
seam3_container_program='import socket
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("0.0.0.0",8080))
s.listen()
while True:
 c,_=s.accept()
 with c:
  pending=bytearray()
  while True:
   data=c.recv(1024)
   if not data: break
   pending.extend(data)
   while b"\n" in pending:
    _, _, pending = pending.partition(b"\n")
    c.sendall(b"reply\n")'

seam3_begin() {
    current_stage=$1
    set -E
    issue51_diagnostic_name=$2
}
seam3_end() {
    issue51_diagnostic_name=""
    issue51_capture_log=""
    issue51_capture_pid=""
    set +E
}
seam3_json_field() {
    APPLY_OUTPUT="$1" python3 -c 'import json,os,sys; print(json.loads(os.environ["APPLY_OUTPUT"])[sys.argv[1]])' "$2"
}
# Write the ManyFW-owned table as JSON, or an explicit absent marker. Any other
# nft failure is fatal rather than mistaken for absence.
seam3_owned_table_snapshot() {
    vm_ssh sudo bash -c 'output=$(nft --json list table inet manyfw 2>&1); status=$?; if [[ $status -eq 0 ]]; then printf "%s\n" "$output"; elif [[ $status -eq 1 && "$output" == *"No such file or directory"* ]]; then printf "{\"manyfw_owned_table\": \"absent\"}\n"; else printf "%s\n" "$output" >&2; exit 2; fi' \
        >"$1"
}
seam3_owned_table_mentions() {
    python3 - "$1" "$2" <<'PY'
import json, sys
text = json.dumps(json.load(open(sys.argv[1], encoding="utf-8")))
raise SystemExit(0 if sys.argv[2] in text else 1)
PY
}
seam3_owned_table_has_forward_chain() {
    python3 - "$1" <<'PY'
import json, sys
entries = json.load(open(sys.argv[1], encoding="utf-8")).get("nftables", [])
chains = [e["chain"] for e in entries if isinstance(e, dict) and "chain" in e]
raise SystemExit(0 if any(c.get("table") == "manyfw" and c.get("family") == "inet"
                          and c.get("hook") == "forward" for c in chains) else 1)
PY
}
seam3_assert_owned_tables_differ() {
    if assert_same_json_ignoring_counters "$1" "$2" 2>/dev/null; then
        die "$3"
    fi
}
seam3_probe() {
    local name=$1 mode=$2 source=$3 status=0
    if [[ "$mode" == reachable ]]; then
        vm_ssh sudo /usr/local/bin/issue51-forward-probe reachable \
            "$seam3_published_address" "$source" "$(scaled 30)" \
            >"$evidence/$name.json" 2>"$evidence/$name.err" || status=$?
    else
        vm_ssh sudo /usr/local/bin/issue51-forward-probe dropped \
            "$seam3_published_address" "$source" \
            >"$evidence/$name.json" 2>"$evidence/$name.err" || status=$?
    fi
    return "$status"
}
# Observation only: record the verdict without asserting it.
seam3_observe_probe() {
    local name=$1 source=$2 status=0
    vm_ssh sudo /usr/local/bin/issue51-forward-probe dropped \
        "$seam3_published_address" "$source" \
        >"$evidence/$name.json" 2>"$evidence/$name.err" || status=$?
    printf 'observation_only=true\ndropped_probe_status=%s\n' "$status" \
        >"$evidence/$name.status.txt"
}
seam3_run_container() {
    local network=$1 address=$2 name=$3
    vm_ssh sudo docker run --detach --restart=no --name issue51-forward \
        --label com.manyfw.service-id=issue51-web --network "$network" --ip "$address" \
        --publish "$seam3_published_address:18080:8080" python:3.12-alpine \
        python3 -u -c "$seam3_container_program" >"$evidence/$name-container-id.txt"
    seam3_wait_container_address "$network" "$address" "$name"
}
seam3_wait_container_address() {
    local network=$1 address=$2 name=$3 observed=""
    for _ in $(seq 1 "$(scaled 20)"); do
        observed=$(vm_ssh sudo docker inspect --format \
            "{{if .State.Running}}{{(index .NetworkSettings.Networks \"$network\").IPAddress}}{{end}}" \
            issue51-forward 2>/dev/null || true)
        [[ "$observed" == "$address" ]] && break
        sleep 1
    done
    printf '%s\n' "$observed" >"$evidence/$name-container-address.txt"
    [[ "$observed" == "$address" ]] \
        || die "container is not running at its planned address $address: $name (observed '$observed')"
}
seam3_start_container() {
    local network=$1 subnet=$2 address=$3 name=$4
    vm_ssh sudo docker network create --subnet "$subnet" "$network" \
        >"$evidence/$name-network-id.txt"
    seam3_run_container "$network" "$address" "$name"
}
seam3_remove_container() {
    vm_ssh sudo docker rm --force issue51-forward >/dev/null
    vm_ssh sudo docker network rm "$@" >/dev/null
}
seam3_assert_forward_notice() {
    APPLY_OUTPUT="$2" python3 -c 'import json,os; w=json.loads(os.environ["APPLY_OUTPUT"]).get("warnings",[]); raise SystemExit(0 if any("manyfw forward-check" in x and "re-plan, bind, and Apply" in x for x in w) else 1)' \
        || die "FORWARD Apply output omitted the address-bound drop notice: $1"
}
seam3_transaction_state() {
    vm_ssh sudo python3 -c 'import glob,json,sys
for p in glob.glob("/var/lib/manyfw/transactions/*.json"):
    try: r=json.load(open(p))
    except (OSError, ValueError): continue
    if isinstance(r, dict) and r.get("plan",{}).get("transaction_id")==sys.argv[1]:
        print(str(r.get("state","")).lower()); break
else: print("missing")' "$1"
}
# Save the durable record without its token hash for evidence.
seam3_capture_record() {
    vm_ssh sudo python3 -c 'import glob,json,sys
for p in glob.glob("/var/lib/manyfw/transactions/*.json"):
    try: r=json.load(open(p))
    except (OSError, ValueError): continue
    if isinstance(r, dict) and r.get("plan",{}).get("transaction_id")==sys.argv[1]:
        r.pop("confirmation_token_hash", None)
        print(json.dumps({"state": r.get("state"), "diagnostics": r.get("diagnostics"),
                          "progress": r.get("progress"),
                          "confirmed_deadline": r.get("confirmed_deadline"),
                          "transaction_id": sys.argv[1]}, indent=2)); break
else: raise SystemExit("transaction record missing")' "$1" >"$2"
}
seam3_start_timeliness_watch() {
    local name=$1 transaction_id=$2 deadline=$3
    vm_ssh sudo bash -c 'rm -f "$2"; nohup /usr/local/sbin/issue24-rollback-timeliness watch "$1" "$2" "$3" >"$2.log" 2>&1 </dev/null &' \
        _ "$transaction_id" "/run/manyfw-issue24/$name-timeliness.json" \
        "$((deadline + $(scaled 90)))"
}
seam3_collect_timeliness() {
    local name=$1 remote="/run/manyfw-issue24/$1-timeliness.json"
    for _ in $(seq 1 "$(scaled 30)"); do
        vm_ssh sudo test -s "$remote" && break
        sleep 1
    done
    capture_remote_evidence "$remote" "$evidence/$name-timeliness-watch.json" \
        || die "rollback timeliness watcher produced no guest-side record: $name"
    python3 "$KVM_DIR/lib/rollback-timeliness.py" check \
        "$evidence/$name-timeliness-watch.json" >"$evidence/$name-rollback-timeliness.json" \
        || die "rollback was not timely (see $name-rollback-timeliness.json): $name"
}
seam3_forward_check() {
    local name=$1 expected_status=$2 expected_rc=$3 rc=0 output
    output=$(vm_ssh sudo manyfw forward-check 2>"$evidence/$name.err") || rc=$?
    printf '%s\n' "$output" >"$evidence/$name.json"
    printf '%s\n' "$rc" >"$evidence/$name.exit-status.txt"
    python3 - "$evidence/$name.json" "$expected_status" <<'PY' \
        || die "forward-check reported an unexpected status (expected $expected_status): $name"
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
if report.get("status") != sys.argv[2] or not isinstance(report.get("details"), list):
    raise SystemExit(f"forward-check status {report.get('status')!r}")
PY
    [[ "$rc" == "$expected_rc" ]] \
        || die "forward-check exit status $rc (expected $expected_rc): $name"
}
seam3_reapply_native_forward_baseline() {
    [[ "$docker_native_forward_policy_saved" == yes ]] || return 0
    # The temporary test baseline is runtime state, lost on reboot; restore
    # it for native-mode packet scenarios. Cleanup still restores the saved
    # original policies.
    vm_ssh sudo iptables -P FORWARD ACCEPT
    vm_ssh sudo ip6tables -P FORWARD ACCEPT
    printf 'reapplied_temporary_test_policy_after_reboot=ACCEPT\n' \
        >>"$evidence/docker-native-forward-test-baseline.txt"
}

# 1/8. An unconfirmed bound FORWARD drop must roll back to the checkpoint at
# its deadline (measured guest-side, unscaled margin) and the published port
# becomes reachable again for the planned source.
seam3_forward_timeout_rollback() {
    local mode=$1 name="docker-forward-timeout-rollback-$1"
    local network="seam3-timeout-$1" address=172.31.60.10 deadline=45 output transaction_id
    seam3_begin "docker_forward_timeout_rollback_$mode" "$name"
    issue51_setup_client_namespace
    seam3_start_container "$network" 172.31.60.0/24 "$address" "$name"
    seam3_probe "$name-before-reachable" reachable "$seam3_planned_source" \
        || die "published port unreachable before Apply: $name"
    issue51_plan_from_live_docker "$mode" "$name"
    seam3_owned_table_snapshot "$evidence/$name-checkpoint-before.json"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-before.json"
    issue51_snapshot_iptables "$name" before
    output=$(apply_plan "/tmp/issue51-plan-$name.json" "$deadline")
    save_apply "$name-apply" "$output"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    seam3_start_timeliness_watch "$name" "$transaction_id" "$deadline"
    seam3_assert_forward_notice "$name" "$output"
    seam3_owned_table_snapshot "$evidence/$name-applied.json"
    seam3_owned_table_mentions "$evidence/$name-applied.json" 18080 \
        || die "pending FORWARD drop does not target the planned publication: $name"
    seam3_probe "$name-pending-dropped" dropped "$seam3_planned_source" \
        || die "pending FORWARD drop was not effective before its deadline: $name"
    wait_state rolled_back "$((deadline + 30))" "$transaction_id" >/dev/null
    seam3_collect_timeliness "$name"
    seam3_owned_table_snapshot "$evidence/$name-checkpoint-after.json"
    assert_same_json_ignoring_counters "$evidence/$name-checkpoint-before.json" \
        "$evidence/$name-checkpoint-after.json" \
        || die "timeout rollback did not restore the owned checkpoint: $name"
    seam3_probe "$name-after-reachable" reachable "$seam3_planned_source" \
        || die "published port not reachable for the planned source after rollback: $name"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-after.json"
    assert_foreign_rules_preserved "$evidence/$name-ruleset-before.json" \
        "$evidence/$name-ruleset-after.json" \
        || die "FORWARD timeout rollback changed foreign nftables state: $name"
    issue51_snapshot_iptables "$name" after
    issue51_assert_iptables_unchanged "$name"
    seam3_remove_container "$network"
    mark "docker_forward_timeout_rollback_$mode" Passed
    seam3_end
}

# 2. Kill the CLI after the FORWARD batch reaches nft (delay-apply shim);
# the independent worker must restore the checkpoint.
seam3_forward_cli_kill_rollback() {
    local mode=$1 name="docker-forward-cli-kill-$1"
    local network="seam3-kill-$1" address=172.31.61.10 bound kill_id committed=no
    seam3_begin "docker_forward_cli_kill_rollback_$mode" "$name"
    issue51_setup_client_namespace
    seam3_start_container "$network" 172.31.61.0/24 "$address" "$name"
    seam3_probe "$name-before-reachable" reachable "$seam3_planned_source" \
        || die "published port unreachable before Apply: $name"
    issue51_plan_from_live_docker "$mode" "$name"
    seam3_owned_table_snapshot "$evidence/$name-checkpoint-before.json"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-before.json"
    issue51_snapshot_iptables "$name" before
    bound=$(bind_plan "/tmp/issue51-plan-$name.json")
    vm_ssh sudo touch /run/manyfw-issue24/delay-apply
    vm_ssh sudo bash -c 'nohup env PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin manyfw apply --experimental --timeout 24 --file "$1" >"$2.log" 2>&1 </dev/null & echo $! >"$2.pid"' \
        _ "$bound" "/tmp/$name-cli"
    kill_id=$(wait_state applying 20)
    sleep 1
    vm_ssh sudo kill -KILL "$(vm_ssh sudo cat "/tmp/$name-cli.pid")"
    save_status "$name-transaction-id" "$kill_id"
    # The surviving delayed nft child commits the FORWARD batch.
    for _ in $(seq 1 "$(scaled 20)"); do
        seam3_owned_table_snapshot "$evidence/$name-applied-state.json"
        if seam3_owned_table_mentions "$evidence/$name-applied-state.json" 18080; then
            committed=yes
            break
        fi
        sleep 1
    done
    vm_ssh sudo rm -f /run/manyfw-issue24/delay-apply
    [[ "$committed" == yes ]] \
        || die "killed CLI's FORWARD batch never committed; scenario precondition not met: $name"
    wait_state rolled_back 35 "$kill_id" >/dev/null
    seam3_capture_record "$kill_id" "$evidence/$name-record.json"
    seam3_owned_table_snapshot "$evidence/$name-checkpoint-after.json"
    assert_same_json_ignoring_counters "$evidence/$name-checkpoint-before.json" \
        "$evidence/$name-checkpoint-after.json" \
        || die "recovery did not restore the owned checkpoint after CLI SIGKILL: $name"
    seam3_probe "$name-after-reachable" reachable "$seam3_planned_source" \
        || die "published port not reachable after CLI-kill recovery: $name"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-after.json"
    assert_foreign_rules_preserved "$evidence/$name-ruleset-before.json" \
        "$evidence/$name-ruleset-after.json" \
        || die "CLI-kill recovery changed foreign nftables state: $name"
    issue51_snapshot_iptables "$name" after
    issue51_assert_iptables_unchanged "$name"
    seam3_remove_container "$network"
    mark "docker_forward_cli_kill_rollback_$mode" Passed
    seam3_end
}

seam3_capture_docker_diagnostics() {
    vm_ssh sudo systemctl status --no-pager docker \
        >"$evidence/$1-docker-status-after-reboot.txt" 2>&1 || true
    vm_ssh sudo journalctl -b --no-pager -u docker -u containerd \
        >"$evidence/$1-docker-journal-after-reboot.txt" 2>&1 || true
    vm_ssh sudo docker network ls --no-trunc \
        >"$evidence/$1-docker-networks-after-reboot.txt" 2>&1 || true
}

# 3. A confirmed FORWARD drop is the checkpoint; a further pending Apply is
# interrupted by reboot. Recovery restores exactly the checkpoint (including
# the forward chain) and the drop is effective again once the container runs.
seam3_forward_reboot_restore() {
    local mode=$1 name="docker-forward-reboot-restore-$1"
    local network="seam3-reboot-$1" address=172.31.62.10 output transaction_id token
    local pending_id old_boot new_boot
    seam3_begin "docker_forward_reboot_restore_$mode" "$name"
    issue51_setup_client_namespace
    seam3_start_container "$network" 172.31.62.0/24 "$address" "$name"
    issue51_plan_from_live_docker "$mode" "$name"
    output=$(apply_plan "/tmp/issue51-plan-$name.json" 60)
    save_apply "$name-forward-apply" "$output"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-forward-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    seam3_probe "$name-confirmed-dropped" dropped "$seam3_planned_source" \
        || die "confirmed FORWARD drop was not effective: $name"
    seam3_owned_table_snapshot "$evidence/$name-checkpoint.json"
    seam3_owned_table_has_forward_chain "$evidence/$name-checkpoint.json" \
        || die "checkpoint lacks the ManyFW forward chain: $name"
    seam3_owned_table_mentions "$evidence/$name-checkpoint.json" 18080 \
        || die "checkpoint lacks the planned publication: $name"
    # Longest deadline Apply accepts (1-300 s): only the boot change should
    # expire this transaction.
    output=$(apply_plan /tmp/issue24-plan-v4.json 300)
    save_apply "$name-pending-apply" "$output"
    pending_id=$(seam3_json_field "$output" transaction_id)
    wait_state confirmation 10 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-pending.json"
    seam3_assert_owned_tables_differ "$evidence/$name-checkpoint.json" \
        "$evidence/$name-pending.json" \
        "pending Apply did not change the owned table; reboot restore would be vacuous: $name"
    old_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
    reboot_guest
    new_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
    [[ "$old_boot" != "$new_boot" ]] || die "FORWARD reboot restore did not change boot ID: $name"
    printf '%s\n%s\n' "$old_boot" "$new_boot" >"$evidence/$name-boot-ids.txt"
    wait_state rolled_back 60 "$pending_id" >/dev/null
    seam3_capture_record "$pending_id" "$evidence/$name-record.json"
    seam3_owned_table_snapshot "$evidence/$name-after-reboot.json"
    assert_same_json_ignoring_counters "$evidence/$name-checkpoint.json" \
        "$evidence/$name-after-reboot.json" \
        || die "reboot recovery did not exactly restore the FORWARD checkpoint: $name"
    # Network fixtures are runtime state; recreate them, then start the same
    # container at its planned address to prove the restored drop is live.
    issue51_setup_client_namespace
    seam3_reapply_native_forward_baseline
    # Docker's native nftables backend refuses to start with forwarding
    # disabled and, when it fails at boot, loses its user-defined networks.
    # The suite persists the forwarding sysctls before entering native mode,
    # so dockerd must come up on its own; wait for it (observer patience only).
    [[ "$(vm_ssh sudo sysctl -n net.ipv4.ip_forward)" == 1 ]] \
        || die "persisted IPv4 forwarding was not restored at boot: $name"
    local docker_ready=no
    for _ in $(seq 1 "$(scaled 60)"); do
        if vm_ssh sudo docker info >/dev/null 2>&1; then docker_ready=yes; break; fi
        sleep 1
    done
    if [[ "$docker_ready" != yes ]]; then
        seam3_capture_docker_diagnostics "$name"
        die "Docker daemon did not become ready after reboot: $name"
    fi
    if ! vm_ssh sudo docker start issue51-forward \
        >"$evidence/$name-docker-start-after-reboot.txt" 2>&1; then
        seam3_capture_docker_diagnostics "$name"
        die "Docker could not restart the planned container after reboot: $name"
    fi
    seam3_wait_container_address "$network" "$address" "$name-after-reboot"
    seam3_probe "$name-after-reboot-dropped" dropped "$seam3_planned_source" \
        || die "restored FORWARD drop was not effective after reboot: $name"
    seam3_probe "$name-after-reboot-outside-reachable" reachable "$seam3_outside_source" \
        || die "restored FORWARD drop broadened beyond the planned source: $name"
    seam3_remove_container "$network"
    mark "docker_forward_reboot_restore_$mode" Passed
    seam3_end
}

# 4. Recreate the container on another address during an unconfirmed FORWARD
# transaction. Expected (review finding N1): whole-ruleset divergence makes
# the deadline rollback a retained rollback_failure. The operator path is to
# remediate the divergence and retry with `manyfw recover --rollback <id>`.
seam3_forward_container_churn() {
    local mode=$1 name="docker-forward-container-churn-$1"
    local network="seam3-churn-$1" address=172.31.63.10 churn_address=172.31.63.11
    local output transaction_id state="" recover_output recover_rc=0
    seam3_begin "docker_forward_container_churn_$mode" "$name"
    issue51_setup_client_namespace
    seam3_start_container "$network" 172.31.63.0/24 "$address" "$name"
    issue51_plan_from_live_docker "$mode" "$name"
    seam3_owned_table_snapshot "$evidence/$name-checkpoint-before.json"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-before.json"
    issue51_snapshot_iptables "$name" before
    output=$(apply_plan "/tmp/issue51-plan-$name.json" 45)
    save_apply "$name-apply" "$output"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    wait_state confirmation 10 "$transaction_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-post-apply.json"
    seam3_probe "$name-pending-dropped" dropped "$seam3_planned_source" \
        || die "pending FORWARD drop was not effective before churn: $name"
    vm_ssh sudo docker rm --force issue51-forward >/dev/null
    seam3_run_container "$network" "$churn_address" "$name-churned"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-after-churn.json"
    # Address-bound drops no longer match the recreated container; record only.
    seam3_observe_probe "$name-after-churn-observed" "$seam3_planned_source"
    for _ in $(seq 1 "$(scaled 90)"); do
        state=$(seam3_transaction_state "$transaction_id")
        [[ "$state" == rolled_back || "$state" == rollback_failure ]] && break
        sleep 1
    done
    seam3_capture_record "$transaction_id" "$evidence/$name-record-after-deadline.json"
    printf 'observed_state=%s\nexpected_state=rollback_failure\nreason=whole-ruleset divergence (review N1)\n' \
        "$state" >"$evidence/$name-observed-state.txt"
    [[ "$state" == rollback_failure ]] \
        || die "container churn: expected rollback_failure (review N1), observed '$state'; see $name-record-after-deadline.json"
    seam3_owned_table_snapshot "$evidence/$name-at-rollback-failure.json"
    assert_same_json_ignoring_counters "$evidence/$name-post-apply.json" \
        "$evidence/$name-at-rollback-failure.json" \
        || die "refused rollback still changed the owned table: $name"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-at-rollback-failure.json"
    assert_foreign_rules_preserved "$evidence/$name-ruleset-after-churn.json" \
        "$evidence/$name-ruleset-at-rollback-failure.json" \
        || die "refused rollback changed foreign Docker state: $name"
    # Operator path, with the supervisor stopped so only the explicit retry acts.
    vm_ssh sudo systemctl stop manyfw-recovery.service
    recover_output=$(vm_ssh sudo manyfw recover --rollback "$transaction_id" 2>&1) || recover_rc=$?
    save_status "$name-recover-while-diverged" "exit_status=$recover_rc
$recover_output"
    state=$(seam3_transaction_state "$transaction_id")
    [[ "$recover_rc" -ne 0 && "$state" == rollback_failure ]] \
        || die "manual retry while Docker state diverged: exit=$recover_rc state=$state (expected refusal); $name"
    seam3_owned_table_snapshot "$evidence/$name-after-refused-retry.json"
    assert_same_json_ignoring_counters "$evidence/$name-post-apply.json" \
        "$evidence/$name-after-refused-retry.json" \
        || die "refused manual retry changed the owned table: $name"
    # Remediate: return the container to its planned address so foreign state
    # matches the reviewed post-apply state, then retry.
    vm_ssh sudo docker rm --force issue51-forward >/dev/null
    seam3_run_container "$network" "$address" "$name-remediated"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-after-remediation.json"
    assert_foreign_rules_preserved "$evidence/$name-ruleset-before.json" \
        "$evidence/$name-ruleset-after-remediation.json" \
        || die "Docker did not reproduce the pre-churn foreign ruleset; operator retry cannot be validated: $name"
    vm_ssh sudo manyfw recover --rollback "$transaction_id" \
        >"$evidence/$name-recover-after-remediation.json"
    wait_state rolled_back 10 "$transaction_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-checkpoint-after.json"
    assert_same_json_ignoring_counters "$evidence/$name-checkpoint-before.json" \
        "$evidence/$name-checkpoint-after.json" \
        || die "operator retry did not restore the owned checkpoint: $name"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-after-recovery.json"
    assert_foreign_rules_preserved "$evidence/$name-ruleset-after-remediation.json" \
        "$evidence/$name-ruleset-after-recovery.json" \
        || die "operator retry changed foreign Docker state: $name"
    issue51_snapshot_iptables "$name" after
    issue51_assert_iptables_unchanged "$name"
    vm_ssh sudo systemctl start manyfw-recovery.service
    vm_ssh sudo systemctl is-active --quiet manyfw-recovery.service
    seam3_probe "$name-after-recovery-reachable" reachable "$seam3_planned_source" \
        || die "published port not reachable after operator recovery: $name"
    seam3_remove_container "$network"
    mark "docker_forward_container_churn_$mode" Passed
    seam3_end
}

# 5. forward-check and container churn: a confirmed drop matches the
# publication, so it keeps dropping, and forward-check stays in_sync, after the
# container moves to another network and address without re-plan. Removing
# the publication is drift (non-zero); publishing it again restores in_sync.
seam3_forward_check_drift() {
    local mode=$1 name="forward-check-drift-$1"
    local network_a="seam3-fc-a-$1" network_b="seam3-fc-b-$1"
    local address_a=172.31.64.10 address_b=172.31.65.10 output transaction_id token
    seam3_begin "forward_check_detects_drift_$mode" "$name"
    issue51_setup_client_namespace
    vm_ssh sudo docker network create --subnet 172.31.65.0/24 "$network_b" \
        >"$evidence/$name-network-b-id.txt"
    seam3_start_container "$network_a" 172.31.64.0/24 "$address_a" "$name"
    issue51_plan_from_live_docker "$mode" "$name-before"
    output=$(apply_plan "/tmp/issue51-plan-$name-before.json" 60)
    save_apply "$name-apply" "$output"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    seam3_probe "$name-confirmed-dropped" dropped "$seam3_planned_source" \
        || die "confirmed FORWARD drop was not effective: $name"
    seam3_forward_check "$name-in-sync" in_sync 0
    seam3_owned_table_snapshot "$evidence/$name-owned-before-move.json"
    vm_ssh sudo docker network disconnect "$network_a" issue51-forward
    vm_ssh sudo docker network connect --ip "$address_b" "$network_b" issue51-forward
    seam3_wait_container_address "$network_b" "$address_b" "$name-moved"
    seam3_probe "$name-after-move-dropped" dropped "$seam3_planned_source" \
        || die "FORWARD drop stopped matching after the container moved: $name"
    seam3_probe "$name-after-move-outside-reachable" reachable "$seam3_outside_source" \
        || die "FORWARD drop broadened beyond the planned source after the move: $name"
    seam3_forward_check "$name-moved-in-sync" in_sync 0
    seam3_owned_table_snapshot "$evidence/$name-owned-after-move.json"
    assert_same_json_ignoring_counters "$evidence/$name-owned-before-move.json" \
        "$evidence/$name-owned-after-move.json" \
        || die "the owned table changed when the container moved: $name"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-before-unpublish.json"
    issue51_snapshot_iptables "$name" before
    vm_ssh sudo docker rm --force issue51-forward >/dev/null
    seam3_forward_check "$name-unpublished" drifted 1
    seam3_run_container "$network_b" "$address_b" "$name-republished"
    seam3_forward_check "$name-republished-in-sync" in_sync 0
    seam3_probe "$name-republished-dropped" dropped "$seam3_planned_source" \
        || die "FORWARD drop did not cover the recreated container: $name"
    vm_ssh sudo nft --json list table inet manyfw >"$evidence/$name-owned-final.json"
    python3 - "$evidence/$name-owned-final.json" "$address_a" "$address_b" <<'PY'
import json, sys
text = json.dumps(json.load(open(sys.argv[1], encoding="utf-8")))
if sys.argv[2] in text or sys.argv[3] in text:
    raise SystemExit("owned FORWARD state names a container address")
PY
    seam3_remove_container "$network_a" "$network_b"
    mark "forward_check_detects_drift_$mode" Passed
    seam3_end
}
