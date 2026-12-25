#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
BOOTSTRAP_VM_ROOT=${MANYFW_VM_ROOT:-${XDG_CACHE_HOME:-"$HOME/.cache"}/manyfw-integration}
BOOTSTRAP_EVIDENCE_ROOT="$BOOTSTRAP_VM_ROOT/evidence"
mkdir -m 0700 -p -- "$BOOTSTRAP_EVIDENCE_ROOT"
evidence="$BOOTSTRAP_EVIDENCE_ROOT/preflight-$(date -u +%Y%m%dT%H%M%SZ)-$$"
mkdir -m 0700 -- "$evidence"
: >"$evidence/status.tsv"
exec > >(tee -a "$evidence/harness.log") 2>&1
current_stage=bootstrap
last_completed_stage=none
failure_status=0
failure_line=0
failure_command=unknown
record_failure() {
    local status=$1 failure_stage
    if [[ "$current_stage" == cleanup && "$failure_line" -gt 0 ]]; then
        failure_stage="cleanup-command-line-$failure_line"
    elif [[ "$failure_line" -gt 0 ]]; then
        failure_stage="command-line-$failure_line"
    else
        failure_stage=${current_stage:-unknown}
    fi
    {
        printf 'stage=%s\n' "$failure_stage"
        printf 'last_completed_stage=%s\n' "${last_completed_stage:-none}"
        printf 'status=%s\n' "$status"
        printf 'line=%s\n' "$failure_line"
        printf 'command=%s\n' "$failure_command"
    } >"$evidence/failure-stage.txt"
}
on_error() {
    local command_status=$?
    # Expected nonzero commands run under `set +e` and are checked explicitly
    # by their scenario. Do not turn those expected results into harness
    # failures or disable the ERR trap for later fatal commands.
    [[ "$-" == *e* ]] || return "$command_status"
    failure_status=$command_status
    failure_line=${BASH_LINENO[0]:-$LINENO}
    failure_command=$BASH_COMMAND
    trap - ERR
    if [[ -n "${issue51_diagnostic_name:-}" ]]; then
        issue51_collect_failure_diagnostics "$issue51_diagnostic_name" || true
    fi
    record_failure "$failure_status"
    return "$failure_status"
}
trap on_error ERR
# shellcheck source=vm-lib.sh
source "$SCRIPT_DIR/../lib/vm-lib.sh"
# shellcheck source=ssh-probe.sh
source "$KVM_DIR/lib/ssh-probe.sh"
current_stage=preflight
die() {
    trap - ERR
    failure_status=1
    failure_line=${BASH_LINENO[0]:-0}
    failure_command="die: $*"
    printf 'error: %s\n' "$*" >&2
    if [[ -n "${issue51_diagnostic_name:-}" ]]; then
        issue51_collect_failure_diagnostics "$issue51_diagnostic_name" || true
    fi
    record_failure "$failure_status"
    exit 1
}
check_host_prerequisites
require_command timeout
require_command flock
# The suite is one ordered sequence of stages (the `stage_selected` guards
# below). CI runs it as parallel shards, each on its own fresh guest: a shard
# runs a subset of the stages in this order and owns the marks they emit. The
# plan (lib/production_recovery_shards.py) is shared with the workflow matrix
# and the acceptance gate. Unset, the shard is `all`: every stage in one guest.
recovery_shard=${MANYFW_RECOVERY_SHARD:-all}
recovery_shard_plan="$KVM_DIR/lib/production_recovery_shards.py"
recovery_shard_stages=$(python3 -B "$recovery_shard_plan" stages "$recovery_shard") \
    || die "unknown production recovery shard: $recovery_shard"
recovery_shard_scenarios=$(python3 -B "$recovery_shard_plan" scenarios "$recovery_shard") \
    || die "unknown production recovery shard: $recovery_shard"
stage_selected() { grep -Fxq -- "$1" <<<"$recovery_shard_stages"; }
shard_owns() { grep -Fxq -- "$1" <<<"$recovery_shard_scenarios"; }
printf 'production recovery shard: %s (stages: %s)\n' \
    "$recovery_shard" "$(tr '\n' ' ' <<<"$recovery_shard_stages")"
mkdir -p -- "$VM_ROOT/tmp"
export MANYFW_VM_SSH_CONNECT_TIMEOUT=${MANYFW_VM_SSH_CONNECT_TIMEOUT:-$(scaled 1)}
[[ -f "$CURRENT_DIR/.manyfw-owned" && -f "$CURRENT_DIR/run-id" ]] \
    || die 'start a disposable guest with vm-up.sh first'
[[ -S "$CURRENT_DIR/qmp.sock" ]] || die 'start the guest with MANYFW_VM_QMP=1 for reboot validation'
pid=$(cat "$CURRENT_DIR/qemu.pid")
vm_pid_matches "$pid" || die 'refusing to target a non-harness QEMU process'
run_id=$(cat "$CURRENT_DIR/run-id")
mkdir -m 0700 -p -- "$VM_ROOT/locks"
lock_path="$VM_ROOT/locks/issue24-production-$run_id.lock"
exec {harness_lock_fd}>"$lock_path"
flock -n "$harness_lock_fd" || die "an integration harness is already running for guest $run_id"
ssh_apply_result="/run/manyfw-issue24/ssh-apply-$run_id-result.json"
ssh_apply_log="/run/manyfw-issue24/ssh-apply-$run_id.log"
[[ "$(vm_ssh systemd-detect-virt)" == kvm ]] || die 'SSH target is not a KVM guest'
[[ "$(vm_ssh sudo cat /etc/manyfw-disposable-vm)" == "$run_id" ]] \
    || die 'guest identity marker mismatch'
vm_ssh sudo docker info --format '{{.ID}}' | grep -q . \
    || die 'real Docker Engine is unavailable in the guest'
vm_ssh sudo bash -c 'command -v tcpdump >/dev/null && command -v conntrack >/dev/null' \
    || die 'native Docker packet diagnostics require tcpdump and conntrack in the disposable guest'

evidence="$EVIDENCE_ROOT/issue24-production-$run_id"
[[ ! -e "$evidence" ]] || die "evidence already exists for guest run $run_id"
mv -- "$EVIDENCE_ROOT"/preflight-*-"$$" "$evidence"
: >"$evidence/status.tsv"
candidate_commit=$(git -C "$REPO_ROOT" rev-parse HEAD)
candidate_worktree_digest=$(python3 - "$REPO_ROOT" "$evidence/source-manifest.json" <<'PY'
import hashlib, json, pathlib, subprocess, sys
root = pathlib.Path(sys.argv[1])
tracked = subprocess.check_output(["git", "-C", str(root), "diff", "--name-only", "HEAD", "--"], text=True).splitlines()
untracked = subprocess.check_output(["git", "-C", str(root), "ls-files", "--others", "--exclude-standard"], text=True).splitlines()
paths = sorted({p for p in tracked + untracked if p and not p.startswith("graphify-out/")})
h = hashlib.sha256()
for name in paths:
    path = root / name
    if path.is_file():
        h.update(name.encode()); h.update(b"\0"); h.update(path.read_bytes()); h.update(b"\0")
names = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"]).split(b"\0")
entries = []
for name in sorted(set(filter(None, names))):
    relative = name.decode()
    path = root / relative
    if path.is_file():
        entries.append({"path": relative, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
pathlib.Path(sys.argv[2]).write_text(json.dumps({"contract_version": "issue24-linux-packets-v4", "sources": entries}, indent=2) + "\n")
print(h.hexdigest())
PY
)
verify_candidate_sources() {
    python3 - "$REPO_ROOT" "$evidence/source-manifest.json" <<'PY'
import hashlib, json, pathlib, subprocess, sys
root = pathlib.Path(sys.argv[1])
manifest = json.loads(pathlib.Path(sys.argv[2]).read_text())
for entry in manifest["sources"]:
    path = root / entry["path"]
    if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
        raise SystemExit(f"candidate source changed during the run: {entry['path']}")
names = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"]).split(b"\0")
current = {name.decode() for name in names if name and (root / name.decode()).is_file()}
if current != {entry["path"] for entry in manifest["sources"]}:
    raise SystemExit("candidate source inventory changed during the run")
PY
}
write_release_gate() {
    python3 - "$evidence/status.tsv" "$evidence/issue24-release-gate.json" "${1:-incomplete}" "${guest_teardown:-pending}" \
        "$recovery_shard" "$recovery_shard_scenarios" <<'PY'
import json, pathlib, sys
CONTRACT = "issue24-linux-packets-v4"
source, target = map(pathlib.Path, sys.argv[1:3])
shard, owned = sys.argv[5], set(sys.argv[6].split())
statuses = {}
for row in source.read_text(encoding="utf-8").splitlines():
    if row:
        name, status = row.split("\t", 1)
        statuses[name] = status
critical = [
    "partial_apply", "ambiguous_apply_commit_recovered", "cli_kill_after_batch",
    "cli_kill_before_commit_kills_submitter", "ssh_loss_and_recovery",
    "successful_confirmation",
    "rollback_failure_and_retry", "ambiguous_rollback_commit_retry",
    "corrupt_checkpoint_refusal_and_retry", "supervisor_loss_and_restart",
    "recovery_arm_mismatch_fails_closed", "recovery_arm_missing_fails_closed",
    "orphaned_arm_blocks_new_apply", "corrupt_transaction_store_blocks_apply",
    "reboot_before_apply",
    "wrong_token_refused", "expired_token_refused", "reboot_during_applying",
    "reboot_during_verifying", "reboot_during_confirmation",
    "reboot_restores_nonempty_checkpoint",
    "timeout_automatic_recovery", "wall_clock_rollback_monotonic_recovery", "reboot_pending_apply",
    "concurrent_manyfw_transaction", "ipv4_real_loopback", "ipv6_real_loopback",
    "docker_iptables", "docker_forward_drop_iptables",
    "docker_container_ip_change", "docker_forward_ip_change",
    "docker_forward_ip_change_iptables", "docker_forward_ip_change_nftables",
    "docker_native_nftables", "docker_forward_drop_native_nftables",
    "ufw_coexistence", "firewalld_coexistence",
    "concurrent_external_manager_divergence", "no_global_or_table_flush",
    # nftables-by-default Seam 3 recovery scenarios.
    "docker_forward_timeout_rollback", "docker_forward_timeout_rollback_nftables",
    "docker_forward_timeout_rollback_iptables", "rollback_timeliness",
    "docker_forward_cli_kill_rollback", "docker_forward_cli_kill_rollback_nftables",
    "docker_forward_reboot_restore", "docker_forward_reboot_restore_nftables",
    "docker_forward_container_churn", "docker_forward_container_churn_nftables",
    "forward_check_detects_drift", "forward_check_detects_drift_nftables",
    "forward_check_detects_drift_iptables",
    "ufw_reload_preserves_manyfw", "firewalld_reload_preserves_manyfw",
    "legacy_readable_nonconflicting_apply",
    # Issue #55 conflict-analysis scenarios.
    "issue55_docker_published_allow_applies", "issue55_docker_published_port_allow_refused",
    "issue55_foreign_drop_refuses_allow", "issue55_ufw_permitted_allow_applies",
    "issue55_ufw_dropped_allow_refused", "issue55_firewalld_permitted_allow_applies",
    "issue55_firewalld_dropped_allow_refused",
    # Schema v2 FORWARD scenarios (#65 stage 2), in both Docker modes.
    "v2_forward_default_docker_allow_nftables", "v2_forward_default_docker_allow_iptables",
    "v2_forward_default_rollback_nftables", "v2_forward_default_rollback_iptables",
    "v2_forward_default_reboot_restore_nftables", "v2_forward_default_reboot_restore_iptables",
    # A wildcard publication's v2 allow excludes its DNAT's ingress bridge.
    "v2_wildcard_docker_allow_nftables", "v2_wildcard_docker_allow_iptables",
    # Schema v2 OUTPUT (#65 stage 3): the deny with its warning, the timeout
    # rollback of the output chain, and the exact restoration of a confirmed
    # checkpoint that holds it.
    "v2_output_deny_with_warning", "v2_output_timeout_rollback",
    "v2_output_checkpoint_rollback",
    # Schema v2 NAT (#65 stage 4): refusal on collision with a Docker
    # publish and with a foreign nft dnat (before any change), the timeout
    # rollback of the nat chains, dnat/redirect/masquerade in force, the
    # first NAT mapping at -110 winning over a later -100 one, and the exact
    # restoration of a confirmed checkpoint that holds the nat chains.
    "v2_nat_refuses_docker_publish_collision", "v2_nat_refuses_foreign_dnat_collision",
    "v2_nat_timeout_rollback", "v2_nat_dnat_redirect_masquerade",
    "v2_nat_first_mapping_wins", "v2_nat_checkpoint_rollback",
    # Schema v2 docker: sources (#65 stage 5, chains-v11): the owned set
    # pair's timeout rollback, the right container allowed to a host service
    # and a cidr: destination while another on the same network is denied, a
    # recreated and readdressed container synced (and an address reuse
    # denied), the pair expiring on its own when the Docker daemon stops,
    # when the service stops (SIGTERM) and when it is killed (measured
    # against the lease sampled once the writer is gone), a healthy watcher
    # keeping the allowed container admitted without a gap for more than a
    # minute, nothing ever deleting an element, and the pair declarations
    # restored from a checkpoint.
    "v2_docker_source_timeout_rollback", "v2_docker_source_allow_and_deny",
    "v2_docker_source_recreate_readdress_reuse", "v2_docker_source_daemon_stop_expires",
    "v2_docker_source_service_stop_expires", "v2_docker_source_service_kill_expires",
    "v2_docker_source_healthy_watcher_continuous", "v2_docker_source_never_deletes",
    "v2_docker_source_namespace_chain_withheld",
    "v2_docker_source_checkpoint_rollback",
    # Observed Apply (#65 stage 6): the product observes the host itself.
    # `plan -f POLICY --observe` on a bare host plans INPUT, OUTPUT, NAT and
    # the forward default with the hooks proved free of foreign base chains
    # and changes nothing; `apply -f POLICY` on that host is in force, is
    # confirmed, and a second Apply left unconfirmed rolls back; `--dry-run`
    # is read-only; a `docker run -p` published service is allowed under the
    # forward default next to an UNLABELLED publishing container the default
    # closes (`container:<id>`), in both Docker modes.
    "observed_plan_bare_host_hooks_absent", "observed_apply_bare_host_confirm_and_rollback",
    "observed_apply_docker_published_allow_iptables",
    "observed_apply_docker_published_allow_nftables", "observed_plan_dry_run_is_read_only",
]
# A shard reports exactly the marks it owns (the whole list when unsharded);
# the plan and this list must agree, or the gate could not be complete.
if owned - set(critical):
    raise SystemExit(f"shard {shard!r} owns marks that are not critical: {sorted(owned - set(critical))}")
reported = {scenario: statuses.get(scenario, "NotRun") for scenario in critical if scenario in owned}
completed = len(sys.argv) > 3 and sys.argv[3] == "complete"
reported["harness_completion"] = "Passed" if completed else "NotRun"
blocked = [scenario for scenario, status in reported.items() if status != "Passed"]
target.write_text(json.dumps({"contract_version": CONTRACT, "shard": shard,
                              "teardown": sys.argv[4], "suite_type": "production_recovery",
                              "critical_scenarios": reported, "recovery_eligible": not blocked,
                              "release_eligible": False,
                              "release_blockers": ["mandatory_generic_linux_packet_aggregate_not_evaluated"],
                              "compatibility_scenarios": {"tailscale_interoperability": {
                                  "status": "NotApplicable",
                                  "reason": "Specialized interoperability deferred; not generic Linux recovery acceptance",
                                  "deferred_contract": "docs/specs/issue-24-linux-enforcement.md"}},
                              "blocking_scenarios": blocked}, indent=2) + "\n", encoding="utf-8")
PY
}
docker_config_existed=no
docker_native_config_touched=no
docker_restart_required=no
docker_native_forwarding_persisted=no
docker_native_forward_policy_saved=no
docker_native_forward_policy_v4=""
docker_native_forward_policy_v6=""
guest_clock_skewed=no
firewall_manager_test_started=no
legacy_rule_inserted=no
issue55_container_started=no
issue55_foreign_table_added=no
issue55_listener_started=no
issue55_hostfwd_added=no
observed_docker_disabled=no
observed_containers_started=no
issue55_forward_port=""
ssh_loss_observed=0
issue51_diagnostic_name=""
issue51_capture_log=""
issue51_capture_pid=""
harness_body_completed=no
harness_completed=no
guest_teardown=pending
record_cleanup_failure() {
    local line=${BASH_LINENO[0]:-0}
    cleanup_failed=yes
    printf 'line=%s operation=%s\n' "$line" "$1" >>"$evidence/cleanup-failures.txt"
    if [[ "$failure_status" -eq 0 ]]; then
        current_stage=cleanup
        failure_status=1
        failure_line=$line
        failure_command="cleanup: $1"
        record_failure 1
    fi
}
cleanup() {
    local status=$?
    local cleanup_failed=no
    trap - EXIT
    if [[ "$status" -ne 0 ]]; then record_failure "$status"; fi
    if [[ -f "$CURRENT_DIR/.manyfw-owned" ]]; then
        if [[ "$ssh_loss_observed" == 1 ]]; then
            if [[ ! -e "$evidence/ssh-loss-apply-result.json" ]] \
                && ! capture_remote_evidence "$ssh_apply_result" \
                    "$evidence/ssh-loss-apply-result.json" 2>/dev/null; then
                rm -f "$evidence/ssh-loss-apply-result.json"
            fi
            if [[ ! -e "$evidence/ssh-loss-apply-run.log" ]] \
                && ! capture_remote_evidence "$ssh_apply_log" \
                    "$evidence/ssh-loss-apply-run.log" 2>/dev/null; then
                rm -f "$evidence/ssh-loss-apply-run.log"
            fi
        fi
        if [[ "$guest_clock_skewed" == yes ]]; then
            vm_ssh sudo date -u --set="@$(date +%s)" >/dev/null 2>&1 \
                || record_cleanup_failure 'restore guest wall clock'
            vm_ssh sudo timedatectl set-ntp true >/dev/null 2>&1 \
                || record_cleanup_failure 'restore guest NTP synchronization'
        fi
        if [[ "$docker_native_config_touched" == yes ]]; then
            if [[ "$docker_config_existed" == yes ]]; then
                vm_ssh sudo cp -p /tmp/issue24-daemon.json.saved /etc/docker/daemon.json >/dev/null 2>&1 \
                    || record_cleanup_failure 'restore Docker daemon configuration'
            else
                vm_ssh sudo rm -f /etc/docker/daemon.json >/dev/null 2>&1 \
                    || record_cleanup_failure 'remove temporary Docker daemon configuration'
            fi
            if [[ "$docker_restart_required" == yes ]]; then
                vm_ssh sudo systemctl restart docker >/dev/null 2>&1 \
                    || record_cleanup_failure 'restart Docker after restoring configuration'
            fi
        fi
        if [[ "$docker_native_forwarding_persisted" == yes ]]; then
            vm_ssh sudo rm -f /etc/sysctl.d/99-manyfw-issue51-forwarding.conf >/dev/null 2>&1 \
                || record_cleanup_failure 'remove temporary persisted forwarding sysctls'
        fi
        if [[ "$docker_native_forward_policy_saved" == yes ]]; then
            issue51_restore_native_docker_forward_baseline \
                || record_cleanup_failure 'restore and verify original FORWARD policies'
        fi
        if [[ "$firewall_manager_test_started" == yes ]]; then
            # Only these test-owned managers may be stopped. Package/config state
            # is intentionally retained for diagnostics until the guest is destroyed.
            vm_ssh sudo bash -c 'set -e; if command -v ufw >/dev/null; then ufw --force disable; fi; if systemctl cat firewalld.service >/dev/null 2>&1; then systemctl disable --now firewalld.service; fi' \
                >/dev/null 2>&1 || record_cleanup_failure 'disable test-owned UFW/firewalld manager'
        fi
        if [[ "$issue55_container_started" == yes ]]; then
            vm_ssh sudo docker rm --force issue55-published >/dev/null 2>&1 \
                || record_cleanup_failure 'remove the issue #55 published container'
        fi
        if [[ "$issue55_hostfwd_added" == yes ]]; then
            issue55_hostfwd remove "$issue55_forward_port" >/dev/null 2>&1 \
                || record_cleanup_failure 'remove the issue #55 QEMU host forward'
        fi
        if [[ "$issue55_listener_started" == yes ]]; then
            vm_ssh sudo systemctl stop mfw-issue55-listener.service >/dev/null 2>&1 \
                || record_cleanup_failure 'stop the issue #55 guest listener'
        fi
        if [[ "$issue55_foreign_table_added" == yes ]]; then
            vm_ssh sudo /usr/sbin/nft delete table inet issue55_foreign >/dev/null 2>&1 \
                || record_cleanup_failure 'remove the issue #55 foreign drop table'
        fi
        if [[ "$observed_containers_started" == yes ]]; then
            vm_ssh sudo docker rm --force issue51-forward observed-unlabelled >/dev/null 2>&1 \
                || record_cleanup_failure 'remove the observed-apply containers'
        fi
        v2_nat_stop_listener issue65-obs-allowed >/dev/null 2>&1 \
            || record_cleanup_failure 'stop the observed-apply allowed-port listener'
        v2_nat_stop_listener issue65-obs-denied >/dev/null 2>&1 \
            || record_cleanup_failure 'stop the observed-apply denied-port listener'
        if [[ "$observed_docker_disabled" == yes ]]; then
            vm_ssh sudo systemctl enable --now docker.socket docker.service >/dev/null 2>&1 \
                || record_cleanup_failure 'enable Docker again after the observed-apply bare-host scenarios'
        fi
        if vm_ssh sudo test -f /etc/systemd/system/manyfw-docker-sync.service; then
            v2_src_allow_restart >/dev/null 2>&1 \
                || record_cleanup_failure 'remove the docker-sync no-restart drop-in'
            vm_ssh sudo systemctl stop manyfw-docker-sync.service >/dev/null 2>&1 \
                || record_cleanup_failure 'stop the ManyFW docker-sync service'
        fi
        if [[ "${v2_src_daemon_touched:-no}" == yes ]]; then
            v2_src_restore_daemon >/dev/null 2>&1 \
                || record_cleanup_failure 'restore the Docker daemon configuration of the docker: source scenario'
        fi
        if [[ "$legacy_rule_inserted" == yes ]]; then
            vm_ssh sudo iptables-legacy -w -D INPUT -p tcp --dport 65499 -j DROP >/dev/null 2>&1 \
                || record_cleanup_failure 'remove test-owned iptables-legacy rule'
        fi
        vm_ssh sudo systemctl stop mfw-issue24-v4-listener.service mfw-issue24-v6-listener.service \
            mfw-issue24-reload-listener.service >/dev/null 2>&1 || true
        if vm_ssh sudo test -f /etc/systemd/system/manyfw-recovery.service; then
            vm_ssh sudo systemctl stop manyfw-recovery.service >/dev/null 2>&1 \
                || record_cleanup_failure 'stop ManyFW recovery supervisor'
            vm_ssh sudo systemctl disable manyfw-recovery.service >/dev/null 2>&1 \
                || record_cleanup_failure 'disable ManyFW recovery supervisor'
        fi
    fi
    if [[ "${MANYFW_KEEP_VM:-0}" != 1 && "$status" -eq 0 ]]; then
        if "$KVM_DIR/vm-down.sh" >"$evidence/vm-down.log" 2>&1; then
            guest_teardown=destroyed
        else
            guest_teardown=failed
            record_cleanup_failure 'destroy disposable guest'
        fi
    else
        guest_teardown=diagnostic-retained
        if [[ "$status" -ne 0 ]]; then
            record_cleanup_failure 'retain disposable guest after failed run for diagnosis'
        else
            record_cleanup_failure 'guest retained by MANYFW_KEEP_VM=1'
        fi
    fi
    if ! verify_candidate_sources; then
        printf 'candidate source manifest changed during runtime validation\n' \
            >"$evidence/candidate-source-changed.txt"
        record_cleanup_failure 'candidate sources changed during runtime validation'
        status=1
    fi
    if [[ "$status" -eq 0 && "$cleanup_failed" == no && "$harness_body_completed" == yes ]]; then
        harness_completed=yes
    else
        harness_completed=no
        [[ "$status" -ne 0 ]] || status=1
    fi
    if [[ "$harness_completed" == yes ]]; then
        write_release_gate complete \
            || { record_cleanup_failure 'write final release gate'; status=1; }
    else
        write_release_gate \
            || record_cleanup_failure 'write incomplete release gate'
    fi
    if [[ "$status" -eq 0 && "$cleanup_failed" == yes ]]; then
        status=1
    fi
    if [[ "$status" -ne 0 && "$failure_status" -eq 0 ]]; then
        current_stage=cleanup
        failure_status=$status
        failure_command=$(paste -sd '; ' "$evidence/cleanup-failures.txt" 2>/dev/null || true)
        [[ -n "$failure_command" ]] || failure_command='cleanup failed without a recorded operation'
        record_failure "$status"
    fi
    exit "$status"
}
trap cleanup EXIT
# Require the pinned image baseline before guest mutation. Ubuntu ships UFW
# installed with an active oneshot service, but its firewall is disabled.
vm_ssh sudo bash -c '
set -euo pipefail
[[ "$(ufw status)" == "Status: inactive" ]]
grep -qx ENABLED=no /etc/ufw/ufw.conf
[[ "$(systemctl is-enabled firewalld 2>/dev/null || true)" == not-found ]]
! command -v firewall-cmd >/dev/null
[[ ! -e /etc/firewalld && ! -L /etc/firewalld ]]
[[ ! -e /var/lib/manyfw && ! -e /usr/bin/manyfw ]]
' || die 'fresh disposable guest required: UFW firewall disabled, firewalld and ManyFW absent'
# The default build is the candidate: FORWARD drops need no opt-in feature.
TMPDIR="$VM_ROOT/tmp" cargo build --locked --quiet --release -p manyfw
TMPDIR="$VM_ROOT/tmp" cargo build --locked --quiet --release -p manyfw-test-harness --bin docker-forward-bundle
TMPDIR="$VM_ROOT/tmp" cargo build --locked --quiet --release -p manyfw-test-harness --bin output-deny-bundle
TMPDIR="$VM_ROOT/tmp" cargo build --locked --quiet --release -p manyfw-test-harness --bin nat-bundle
TMPDIR="$VM_ROOT/tmp" cargo build --locked --quiet --release -p manyfw-test-harness --bin docker-source-bundle
built_binary="$REPO_ROOT/target/release/manyfw"
docker_forward_bundle_binary="$REPO_ROOT/target/release/docker-forward-bundle"
output_deny_bundle_binary="$REPO_ROOT/target/release/output-deny-bundle"
nat_bundle_binary="$REPO_ROOT/target/release/nat-bundle"
docker_source_bundle_binary="$REPO_ROOT/target/release/docker-source-bundle"
binary=${1:-$built_binary}
[[ -x "$binary" ]] || die "ManyFW executable missing: $binary"
binary_sha256=$(sha256sum "$binary" | awk '{print $1}')
[[ "$binary_sha256" == "$(sha256sum "$built_binary" | awk '{print $1}')" ]] \
    || die 'tested binary does not match the freshly built candidate binary'
verify_candidate_sources || die 'candidate sources changed while building the release binary'
guest_os=$(vm_ssh sudo bash -c '. /etc/os-release; printf "%s" "$PRETTY_NAME"')
{
    printf 'run_id=%s\n' "$run_id"
    printf 'recovery_shard=%s\n' "$recovery_shard"
    printf 'candidate_commit=%s\n' "$candidate_commit"
    printf 'candidate_worktree_sha256=%s\n' "$candidate_worktree_digest"
    printf 'binary_sha256=%s\n' "$binary_sha256"
    printf 'docker_forward_bundle_sha256=%s\n' "$(sha256sum "$docker_forward_bundle_binary" | awk '{print $1}')"
    printf 'output_deny_bundle_sha256=%s\n' "$(sha256sum "$output_deny_bundle_binary" | awk '{print $1}')"
    printf 'nat_bundle_sha256=%s\n' "$(sha256sum "$nat_bundle_binary" | awk '{print $1}')"
    printf 'docker_source_bundle_sha256=%s\n' "$(sha256sum "$docker_source_bundle_binary" | awk '{print $1}')"
    printf 'guest=%s\n' "$guest_os"
} >"$evidence/metadata.txt"
vm_scp_to "$binary" /tmp/manyfw-issue24
vm_scp_to "$docker_forward_bundle_binary" /tmp/docker-forward-bundle
vm_scp_to "$output_deny_bundle_binary" /tmp/output-deny-bundle
vm_scp_to "$nat_bundle_binary" /tmp/nat-bundle
vm_scp_to "$docker_source_bundle_binary" /tmp/docker-source-bundle
vm_scp_to "$KVM_DIR/guest/docker-forward-packet.py" /tmp/issue51-forward-packet.py
vm_scp_to "$KVM_DIR/guest/docker-forward-probe.py" /tmp/issue51-forward-probe.py
vm_scp_to "$KVM_DIR/lib/rollback-timeliness.py" /tmp/issue24-rollback-timeliness.py
vm_scp_to "$REPO_ROOT/packaging/systemd/manyfw-recovery.service" /tmp/manyfw-recovery.service
vm_scp_to "$KVM_DIR/lib/recovery-test-nft-path.conf" /tmp/manyfw-recovery-test-nft-path.conf
vm_scp_to "$REPO_ROOT/packaging/systemd/manyfw-docker-sync.service" /tmp/manyfw-docker-sync.service
vm_scp_to "$KVM_DIR/lib/docker-sync-test-nft-path.conf" /tmp/manyfw-docker-sync-test-nft-path.conf
vm_scp_to "$KVM_DIR/lib/nft-test-shim.sh" /tmp/issue24-nft-test-shim
vm_scp_to "$KVM_DIR/lib/wait-transaction.py" /tmp/issue24-wait-transaction.py
vm_scp_to "$KVM_DIR/lib/redacted-apply.py" /tmp/issue24-redacted-apply.py
vm_ssh sudo install -m 0755 /tmp/manyfw-issue24 /usr/bin/manyfw
vm_ssh sudo install -m 0755 /tmp/docker-forward-bundle /usr/local/bin/docker-forward-bundle
vm_ssh sudo install -m 0755 /tmp/output-deny-bundle /usr/local/bin/output-deny-bundle
vm_ssh sudo install -m 0755 /tmp/nat-bundle /usr/local/bin/nat-bundle
vm_ssh sudo install -m 0755 /tmp/docker-source-bundle /usr/local/bin/docker-source-bundle
vm_ssh sudo install -m 0755 /tmp/issue51-forward-packet.py /usr/local/bin/issue51-forward-packet
vm_ssh sudo install -m 0755 /tmp/issue51-forward-probe.py /usr/local/bin/issue51-forward-probe
vm_ssh sudo install -m 0755 /tmp/issue24-rollback-timeliness.py /usr/local/sbin/issue24-rollback-timeliness
installed_binary_sha256=$(vm_ssh sudo sha256sum /usr/bin/manyfw | awk '{print $1}')
[[ "$installed_binary_sha256" == "$binary_sha256" ]] || die 'guest binary hash mismatch'
printf '%s  /usr/bin/manyfw\n' "$installed_binary_sha256" >"$evidence/installed-binary.sha256"
vm_ssh sudo install -m 0644 /tmp/manyfw-recovery.service /etc/systemd/system/manyfw-recovery.service
# Test hook: route the supervisor's nft through the harness shim (see the file).
vm_ssh sudo install -d -m 0755 /etc/systemd/system/manyfw-recovery.service.d
vm_ssh sudo install -m 0644 /tmp/manyfw-recovery-test-nft-path.conf \
    /etc/systemd/system/manyfw-recovery.service.d/test-nft-path.conf
vm_ssh sudo install -m 0755 /tmp/issue24-nft-test-shim /usr/local/sbin/nft
# The docker-sync service (#65 stage 5) is installed by the harness until
# `manyfw enable` installs it (#65 stage 8); its scenario starts and stops
# it. Its batches go through the same shim, so they are recorded and
# validated with the rest.
vm_ssh sudo install -m 0644 /tmp/manyfw-docker-sync.service /etc/systemd/system/manyfw-docker-sync.service
vm_ssh sudo install -d -m 0755 /etc/systemd/system/manyfw-docker-sync.service.d
vm_ssh sudo install -m 0644 /tmp/manyfw-docker-sync-test-nft-path.conf \
    /etc/systemd/system/manyfw-docker-sync.service.d/test-nft-path.conf
vm_ssh sudo install -m 0755 /tmp/issue24-wait-transaction.py /usr/local/sbin/issue24-wait-transaction
vm_ssh sudo install -m 0755 /tmp/issue24-redacted-apply.py /usr/local/sbin/issue24-redacted-apply
vm_ssh sudo install -d -m 0700 /run/manyfw-issue24
vm_ssh sudo install -m 0600 /dev/null /run/manyfw-issue24/batches.log
vm_ssh sudo install -m 0600 /dev/null /run/manyfw-issue24/manyfw-batches.log
vm_ssh sudo systemctl daemon-reload
vm_ssh sudo systemctl enable --now manyfw-recovery.service
vm_ssh sudo systemctl is-active --quiet manyfw-recovery.service

TMPDIR="$VM_ROOT/tmp" cargo run --locked --quiet -p manyfw-test-harness --bin input-apply-bundle \
    >"$evidence/bundle-v4.json"
TMPDIR="$VM_ROOT/tmp" cargo run --locked --quiet -p manyfw-test-harness --bin input-apply-bundle -- ipv6 \
    >"$evidence/bundle-v6.json"
ssh_source=$(vm_ssh bash -c 'printf "%s\n" "$SSH_CONNECTION"' | awk 'NR == 1 {print $1}')
python3 - "$ssh_source" <<'PY'
import ipaddress, sys
address = ipaddress.ip_address(sys.argv[1])
if address.version != 4 or address.is_unspecified or address.is_multicast:
    raise SystemExit("SSH test requires the actual non-wildcard IPv4 peer address")
PY
TMPDIR="$VM_ROOT/tmp" cargo run --locked --quiet -p manyfw-test-harness --bin input-apply-bundle -- ssh "$ssh_source" \
    >"$evidence/bundle-ssh.json"
runtime_nft_version=$(vm_ssh sudo /usr/sbin/nft --version)
runtime_kernel_version=$(vm_ssh sudo uname -r)
vm_ssh sudo /usr/sbin/nft --json list ruleset \
    >"$evidence/nft-runtime-ruleset.json"
python3 - "$evidence/nft-runtime-capability.json" "$runtime_nft_version" \
    "$runtime_kernel_version" <<'PY'
import json, pathlib, sys
target = pathlib.Path(sys.argv[1])
target.write_text(json.dumps({
    "nf_tables": "supported",
    "nft_binary": "supported",
    "nft_version": sys.argv[2],
    "kernel_version": sys.argv[3],
}, indent=2) + "\n", encoding="utf-8")
PY
python3 - "$evidence/nft-runtime-capability.json" \
    "$evidence/bundle-v4.json" "$evidence/bundle-v6.json" "$evidence/bundle-ssh.json" <<'PY'
import json, pathlib, sys
runtime = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
for name in sys.argv[2:]:
    path = pathlib.Path(name)
    bundle = json.loads(path.read_text(encoding="utf-8"))
    bundle["input"]["backend"]["nft_runtime"] = runtime
    path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
PY
python3 - "$evidence/bundle-v4.json" "$evidence/plan-input-v4.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as source:
    bundle = json.load(source)
with open(sys.argv[2], "w", encoding="utf-8") as target:
    json.dump(bundle["input"], target, indent=2)
    target.write("\n")
PY
python3 - "$evidence/bundle-v6.json" "$evidence/plan-input-v6.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as source:
    bundle = json.load(source)
with open(sys.argv[2], "w", encoding="utf-8") as target:
    json.dump(bundle["input"], target, indent=2)
    target.write("\n")
PY
python3 - "$evidence/bundle-ssh.json" "$evidence/plan-input-ssh.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as source:
    bundle = json.load(source)
with open(sys.argv[2], "w", encoding="utf-8") as target:
    json.dump(bundle["input"], target, indent=2)
    target.write("\n")
PY
vm_scp_to "$evidence/plan-input-v4.json" /tmp/issue24-plan-input-v4.json
vm_scp_to "$evidence/plan-input-v6.json" /tmp/issue24-plan-input-v6.json
vm_scp_to "$evidence/plan-input-ssh.json" /tmp/issue24-plan-input-ssh.json
vm_ssh sudo manyfw plan --diagnostic-input /tmp/issue24-plan-input-v4.json \
    >"$evidence/plan-v4.json"
vm_ssh sudo manyfw plan --diagnostic-input /tmp/issue24-plan-input-v6.json \
    >"$evidence/plan-v6.json"
vm_ssh sudo manyfw plan --diagnostic-input /tmp/issue24-plan-input-ssh.json \
    >"$evidence/plan-ssh.json"
python3 - "$evidence/bundle-v4.json" "$evidence/bundle-v6.json" \
    "$evidence/bundle-ssh.json" "$evidence/plan-v4.json" \
    "$evidence/plan-v6.json" "$evidence/plan-ssh.json" <<'PY'
import json, pathlib, sys
bundles = [pathlib.Path(p) for p in sys.argv[1:4]]
plans = [pathlib.Path(p) for p in sys.argv[4:7]]
for bundle_path, plan_path in zip(bundles, plans):
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    plan = json.loads(plan_path.read_text(encoding="utf-8"))["plan"]
    if plan.get("applicability") != "Applicable":
        raise SystemExit(f"isolated guest produced a blocked input plan: {plan_path.name}")
    bundle["plan"] = plan
    bundle_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
PY
vm_scp_to "$evidence/bundle-v4.json" /tmp/issue24-plan-v4.json
vm_scp_to "$evidence/bundle-v6.json" /tmp/issue24-plan-v6.json
vm_scp_to "$evidence/bundle-ssh.json" /tmp/issue24-plan-ssh.json

save_status() {
    local name=$1 output=$2
    printf '%s\n' "$output" >"$evidence/$name.txt"
}
assert_same_json_ignoring_counters() {
    python3 - "$1" "$2" <<'PY'
import json, sys
def normalized(path):
    def clean(value):
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items() if k not in {"handle", "packets", "bytes"}}
        if isinstance(value, list):
            return [clean(v) for v in value]
        return value
    return clean(json.load(open(path, encoding="utf-8")))
assert normalized(sys.argv[1]) == normalized(sys.argv[2]), "ManyFW owned state changed during refusal"
PY
}
save_apply() {
    local name=$1 output=$2
    APPLY_OUTPUT="$output" python3 -c 'import json,os; d=json.loads(os.environ["APPLY_OUTPUT"]); d.pop("confirmation_token",None); print(json.dumps(d,indent=2))' \
        >"$evidence/$name.json"
}
assert_foreign_rules_preserved() {
    python3 - "$1" "$2" <<'PY'
import json, sys
def normalized(path):
    def clean(value):
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items() if k not in {"handle", "packets", "bytes"}}
        if isinstance(value, list):
            return [clean(v) for v in value]
        return value
    rules = json.load(open(path, encoding="utf-8"))["nftables"]
    foreign = []
    for entry in rules:
        if "metainfo" in entry:
            continue
        # Exclude only the exact owned table and its objects, not similarly
        # named foreign tables or objects in other families.
        owned = any(isinstance(obj, dict) and obj.get("family") == "inet"
                    and (obj.get("table") == "manyfw"
                         or (kind == "table" and obj.get("name") == "manyfw"))
                    for kind, obj in entry.items())
        if not owned:
            foreign.append(clean(entry))
    return foreign
assert normalized(sys.argv[1]) == normalized(sys.argv[2]), "ManyFW changed foreign nftables state"
PY
}
manager_coexistence() {
    local name=$1 output transaction_id token
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-before.json"
    output=$(apply_plan /tmp/issue24-plan-v4.json 60)
    save_apply "$name-coexistence-apply" "$output"
    transaction_id=$(APPLY_OUTPUT="$output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
    token=$(APPLY_OUTPUT="$output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["confirmation_token"])')
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-coexistence-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-after.json"
    assert_foreign_rules_preserved "$evidence/$name-ruleset-before.json" \
        "$evidence/$name-ruleset-after.json"
}
# Apply requires a bundle bound to the current ManyFW-owned table. Scenarios
# deliberately reuse plans across rollbacks, so bind the unbound plan right
# before each Apply; a stale binding is otherwise refused under the lock.
bind_plan() {
    local plan=$1 bound=${1%.json}-bound.json
    vm_ssh sudo manyfw bind --file "$plan" --output "$bound" >&2 || return
    printf '%s\n' "$bound"
}
apply_plan() {
    local plan=$1 timeout=$2 bound
    bound=$(bind_plan "$plan") || return
    vm_ssh sudo manyfw apply --experimental --timeout "$timeout" --file "$bound"
}
vm_ssh_probe() {
    local hard_timeout=${1:-45} output rc=0
    [[ "$hard_timeout" =~ ^[1-9][0-9]*$ ]] || return 2
    MANYFW_VM_SSH_CONNECT_TIMEOUT=3 ssh_options
    # Keep this probe's connect timeout explicit even if shared SSH defaults
    # change, and capture the effective OpenSSH value in the run evidence.
    SSH_OPTIONS+=(-o ConnectTimeout=3)
    if [[ ! -e "$evidence/ssh-probe-effective-connect-timeout.txt" ]]; then
        local effective_connect_timeout
        effective_connect_timeout=$(ssh -G "${SSH_OPTIONS[@]}" \
            "$GUEST_USER@127.0.0.1" 2>/dev/null \
            | awk '$1 == "connecttimeout" {print $2; exit}')
        printf '%s\n' "$effective_connect_timeout" \
            >"$evidence/ssh-probe-effective-connect-timeout.txt"
        [[ "$effective_connect_timeout" == 3 ]] \
            || return 2
    fi
    # Prior KVM probes hit the outer bound before ssh returned despite emitting
    # its banner-timeout diagnostic. Keep the hard ceiling for hangs; an outer
    # timeout (124) remains a failed probe, never evidence of SSH loss.
    output=$(LC_ALL=C timeout --kill-after=2s "${hard_timeout}s" \
        ssh "${SSH_OPTIONS[@]}" "$GUEST_USER@127.0.0.1" true 2>&1) || rc=$?
    printf 'SSH_PROBE_STATUS=%s\n' "$rc" >&2
    [[ -z "$output" ]] || printf '%s\n' "$output" >&2
    return "$rc"
}
capture_remote_evidence() {
    local remote_path=$1 evidence_path=$2 temporary_path
    temporary_path=$(mktemp "${evidence_path}.tmp.XXXXXX")
    if vm_ssh sudo cat "$remote_path" >"$temporary_path"; then
        if mv -f -- "$temporary_path" "$evidence_path"; then
            return 0
        fi
        rm -f -- "$temporary_path"
        return 1
    else
        rm -f -- "$temporary_path"
        return 1
    fi
}
# Issue #55: real captures of exactly what the conflict analysis consumes, with
# stable names, so they can later be committed as fixtures
# (crates/manyfw-cli/src/nft_apply/fixtures/conflicts/README.md): the nft
# listing, the iptables-nft frontend dumps and their variant, readable
# iptables-legacy dumps when legacy tables are active, and the host addresses.
issue55_capture() {
    local prefix="$evidence/issue55-capture-$1"
    vm_ssh sudo nft --json list ruleset >"$prefix-ruleset.json"
    vm_ssh sudo bash -c 'iptables-save --version; ip6tables-save --version' \
        >"$prefix-save-versions.txt"
    vm_ssh sudo iptables-save -c >"$prefix-iptables-save-v4.txt"
    vm_ssh sudo ip6tables-save -c >"$prefix-ip6tables-save-v6.txt"
    vm_ssh sudo bash -c 'cat /proc/net/ip_tables_names 2>/dev/null || true' \
        >"$prefix-legacy-tables-v4.txt"
    vm_ssh sudo bash -c 'cat /proc/net/ip6_tables_names 2>/dev/null || true' \
        >"$prefix-legacy-tables-v6.txt"
    if [[ -s "$prefix-legacy-tables-v4.txt" ]]; then
        vm_ssh sudo iptables-legacy-save -c >"$prefix-iptables-legacy-save-v4.txt"
    fi
    if [[ -s "$prefix-legacy-tables-v6.txt" ]]; then
        vm_ssh sudo ip6tables-legacy-save -c >"$prefix-ip6tables-legacy-save-v6.txt"
    fi
    vm_ssh ip -j address show >"$prefix-addresses.json"
}
source "$KVM_DIR/lib/docker-forward.sh"
# shellcheck source=../lib/docker-forward-recovery.sh
source "$KVM_DIR/lib/docker-forward-recovery.sh"
# shellcheck source=../lib/v2-forward.sh
source "$KVM_DIR/lib/v2-forward.sh"
# shellcheck source=../lib/v2-output.sh
source "$KVM_DIR/lib/v2-output.sh"
# shellcheck source=../lib/v2-nat.sh
source "$KVM_DIR/lib/v2-nat.sh"
# shellcheck source=../lib/v2-docker-source.sh
source "$KVM_DIR/lib/v2-docker-source.sh"
# shellcheck source=../lib/observed-apply.sh
source "$KVM_DIR/lib/observed-apply.sh"
confirm_apply() {
    local transaction_id=$1 token=$2
    printf '%s\n' "$token" | vm_ssh sudo manyfw confirm "$transaction_id"
}
wait_state() {
    if [[ -n "${3:-}" ]]; then
        vm_ssh sudo issue24-wait-transaction "$1" "$(scaled "$2")" "$3"
    else
        vm_ssh sudo issue24-wait-transaction "$1" "$(scaled "$2")"
    fi
}
# Markers the nft shim writes for a designated (delayed) apply batch.
clear_submission_markers() {
    vm_ssh sudo rm -f /run/manyfw-issue24/apply-batch-committed \
        /run/manyfw-issue24/apply-batch-handed-off /run/manyfw-issue24/apply-batch-shim \
        /run/manyfw-issue24/delay-apply /run/manyfw-issue24/delay-apply-inline
}
# Wait (bounded, scaled seconds) for a non-empty guest file.
wait_guest_file() {
    local path=$1 timeout=$2
    for _ in $(seq 1 "$(scaled "$timeout")"); do
        vm_ssh sudo test -s "$path" && return 0
        sleep 1
    done
    return 1
}
# A PID recorded by the shim, validated as a number.
guest_marker_pid() {
    local pid
    pid=$(vm_ssh sudo cat "/run/manyfw-issue24/$1")
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] || die "shim marker $1 holds no PID: '$pid'"
    printf '%s\n' "$pid"
}
# True while the guest PID runs (a zombie counts as gone).
guest_pid_alive() {
    vm_ssh sudo bash -c 'state=$(ps -o stat= -p "$1" 2>/dev/null || true); [[ -n "$state" && "$state" != Z* ]]' _ "$1"
}
# The CLI's direct nft child (the shim) must die with the CLI
# (PR_SET_PDEATHSIG): assert it is gone within a few seconds of the kill.
assert_submitter_died() {
    local name=$1 shim_pid=$2
    for _ in $(seq 1 "$(scaled 10)"); do
        if ! guest_pid_alive "$shim_pid"; then
            printf 'shim_pid=%s\nshim_alive_after_cli_kill=no\n' "$shim_pid" \
                >>"$evidence/$name-submitter.txt"
            return 0
        fi
        sleep 1
    done
    vm_ssh sudo ps -o pid,ppid,stat,args -e >"$evidence/$name-ps-on-failure.txt" 2>&1 || true
    die "the CLI's direct nft child (shim PID $shim_pid) outlived the killed CLI: $name"
}
# Kill the CLI once the shim handed its delayed batch to the surviving
# subshell; then the shim must die with the CLI while the subshell lives on
# (or has already committed).
kill_cli_after_handoff() {
    local name=$1 cli_pid_file=$2 shim_pid handoff_pid
    wait_guest_file /run/manyfw-issue24/apply-batch-handed-off 30 \
        || die "the delayed batch was never handed off; cannot kill the CLI at that point: $name"
    shim_pid=$(guest_marker_pid apply-batch-shim)
    handoff_pid=$(guest_marker_pid apply-batch-handed-off)
    vm_ssh sudo kill -KILL "$(vm_ssh sudo cat "$cli_pid_file")"
    printf 'handoff_pid=%s\n' "$handoff_pid" >"$evidence/$name-submitter.txt"
    assert_submitter_died "$name" "$shim_pid"
    if guest_pid_alive "$handoff_pid"; then
        printf 'handoff_alive_after_cli_kill=yes\n' >>"$evidence/$name-submitter.txt"
    elif vm_ssh sudo test -e /run/manyfw-issue24/apply-batch-committed; then
        printf 'handoff_alive_after_cli_kill=no\nhandoff_committed=yes\n' \
            >>"$evidence/$name-submitter.txt"
    else
        die "the hand-off subshell (PID $handoff_pid) died with the CLI without committing: $name"
    fi
}
wait_table_absent() {
    local attempt result
    for attempt in $(seq 1 "$(scaled "$2")"); do
        if ! result=$(vm_ssh sudo bash -c 'output=$(nft list table inet manyfw 2>&1); status=$?; if [[ $status -eq 0 ]]; then printf PRESENT; elif [[ $status -eq 1 && "$output" == *"No such file or directory"* ]]; then printf ABSENT; else printf "%s\\n" "$output" >&2; exit 2; fi'); then
            printf 'could not verify ManyFW table state: %s\n' "$result" >&2
            return 1
        fi
        if [[ "$result" == ABSENT ]]; then
            return 0
        fi
        sleep 1
    done
    return 1
}
reset_remote_batch_logs() {
    MANYFW_VM_SSH_CONNECT_TIMEOUT=2 ssh_retry_status_255 "$(scaled 12)" \
        vm_ssh sudo bash -c '
            install -d -m 0700 /run/manyfw-issue24
            install -m 0600 /dev/null /run/manyfw-issue24/batches.log
            install -m 0600 /dev/null /run/manyfw-issue24/manyfw-batches.log
        '
    MANYFW_VM_SSH_CONNECT_TIMEOUT=2 ssh_retry_status_255 "$(scaled 12)" \
        vm_scp_to "$evidence/bundle-v4.json" /tmp/issue24-plan-v4.json
    MANYFW_VM_SSH_CONNECT_TIMEOUT=2 ssh_retry_status_255 "$(scaled 12)" \
        vm_scp_to "$evidence/bundle-v6.json" /tmp/issue24-plan-v6.json
    MANYFW_VM_SSH_CONNECT_TIMEOUT=2 ssh_retry_status_255 "$(scaled 12)" \
        vm_scp_to "$evidence/bundle-ssh.json" /tmp/issue24-plan-ssh.json
}
reboot_guest() {
    local old_boot new_boot
    # QMP reset models sudden power loss; flush prior guest filesystem writes
    # so installed binaries and service state are part of the reboot baseline.
    vm_ssh sudo sync
    old_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
    python3 - "$CURRENT_DIR/qmp.sock" <<'PY'
import json, socket, sys
s=socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(sys.argv[1]); f=s.makefile("rwb", buffering=0)
json.loads(f.readline()); f.write(b'{"execute":"qmp_capabilities"}\r\n'); json.loads(f.readline())
f.write(b'{"execute":"system_reset"}\r\n')
while True:
    response=json.loads(f.readline())
    if "return" in response: break
    if "error" in response: raise SystemExit(response["error"])
PY
    new_boot=$old_boot
    for _ in $(seq 1 "$(scaled 120)"); do
        new_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)
        if [[ -n "$new_boot" && "$new_boot" != "$old_boot" ]]; then break; fi
        sleep 1
    done
    [[ -n "$new_boot" && "$new_boot" != "$old_boot" ]] \
        || die 'QEMU guest did not complete a boot-ID change after system_reset'
    # A reboot can restore the boot ID before SSH transport is stable. Retry
    # only idempotent log setup and fixture copies on transport status 255.
    reset_remote_batch_logs
}
mark() {
    last_completed_stage=$1
    printf '%s\t%s\n' "$1" "$2" >>"$evidence/status.tsv"
}
# Defined here, not in its stage: later stages of other shards use it too.
compare_iptables_policy() {
    python3 - "$1" "$2" <<'PY'
import pathlib, re, sys
def policy(path):
    return [re.sub(r'^(:\S+\s+\S+\s+)\[\d+:\d+\]$', r'\1[COUNTERS]', line)
            for line in pathlib.Path(path).read_text().splitlines()
            if not line.startswith('# Generated by ') and not line.startswith('# Completed on ')]
if policy(sys.argv[1]) != policy(sys.argv[2]):
    raise SystemExit(1)
PY
}

# Every shard that does not start with the `baseline` stage first applies and
# confirms the suite's v1 baseline plan: the earlier scenarios of the
# monolithic run leave that confirmed table in place, and the later ones
# plan against it (the FORWARD planner needs an observed owned table) or
# restore it ("the confirmed v1 baseline"). It is the same Apply, confirmation
# and foreign-state check the coexistence scenarios use.
if stage_selected shard-baseline; then
    current_stage=shard_baseline
    manager_coexistence shard-baseline
fi

if stage_selected baseline; then
# Restart the guest with no pending transaction. The independent service must
# come up cleanly and must not invent an owned table or transaction state.
before_apply_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
reboot_guest
after_apply_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
[[ "$before_apply_boot" != "$after_apply_boot" ]] \
    || die 'pre-apply reboot did not change boot ID'
vm_ssh sudo systemctl is-active --quiet manyfw-recovery.service
wait_table_absent before-apply 2 \
    || die 'pre-apply reboot created a ManyFW table without a transaction'
no_preapply_records=$(vm_ssh sudo python3 -c 'import glob,json; print(sum(json.load(open(p))["state"] not in ("confirmed","rolled_back","abort","failure","rollback_failure") for p in glob.glob("/var/lib/manyfw/transactions/*.json")))')
[[ "$no_preapply_records" == 0 ]] || die 'pre-apply reboot created pending transaction records'
mark reboot_before_apply Passed
# Test inputs are staged under /tmp, which is volatile across this reboot.
vm_scp_to "$evidence/bundle-v4.json" /tmp/issue24-plan-v4.json
vm_scp_to "$evidence/bundle-v6.json" /tmp/issue24-plan-v6.json
vm_scp_to "$evidence/bundle-ssh.json" /tmp/issue24-plan-ssh.json

# Deliver only half of the real nft transaction input. nftables must reject the
# incomplete atomic batch without installing even its complete prefix.
vm_ssh sudo touch /run/manyfw-issue24/truncate-apply
set +e
partial_output=$(apply_plan /tmp/issue24-plan-v4.json 20 2>&1)
partial_status=$?
set -e
if [[ "$partial_status" -ne 0 ]]; then
    save_status partial-apply-error "$partial_output"
else
    printf 'apply unexpectedly returned success; confirmation output redacted\n' \
        >"$evidence/partial-apply-unexpected-success.txt"
fi
vm_ssh sudo rm -f /run/manyfw-issue24/truncate-apply
[[ $partial_status -ne 0 ]] || die 'truncated nft transaction input was reported as success'
partial_id=$(wait_state rolled_back 30)
wait_table_absent "$partial_id" 5 || die 'truncated nft transaction mutated the owned table'
mark partial_apply Passed

# The nft batch commits atomically, then the adapter receives an injected
# ambiguous error. Production recovery must prove the exact plan and restore.
vm_ssh sudo touch /run/manyfw-issue24/fail-after-commit
set +e
ambiguous_apply_output=$(apply_plan /tmp/issue24-plan-v4.json 20 2>&1)
ambiguous_apply_status=$?
set -e
vm_ssh sudo rm -f /run/manyfw-issue24/fail-after-commit
[[ $ambiguous_apply_status -ne 0 ]] || die 'ambiguous post-commit failure was reported as success'
save_status ambiguous-apply-error "$ambiguous_apply_output"
ambiguous_apply_id=$(wait_state rolled_back 30)
wait_table_absent "$ambiguous_apply_id" 5 || die 'ambiguous nft commit was not rolled back'
mark ambiguous_apply_commit_recovered Passed

# Kill the actual CLI after its durable Applying state and before the delayed
# real nft batch commits. The surviving nft child commits; the independent
# worker must prove the complete plan and restore its checkpoint after timeout.
killed_cli_plan=$(bind_plan /tmp/issue24-plan-v4.json)
clear_submission_markers
vm_ssh sudo touch /run/manyfw-issue24/delay-apply
vm_ssh sudo bash -c 'nohup env PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin manyfw apply --experimental --timeout 24 --file "$1" --allow-management-change >/tmp/issue24-killed-cli.log 2>&1 </dev/null & echo $! >/tmp/issue24-killed-cli.pid' \
    _ "$killed_cli_plan"
kill_id=$(wait_state applying 20)
kill_cli_after_handoff cli-kill /tmp/issue24-killed-cli.pid
save_status cli-kill-transaction-id "$kill_id"
# The shim marks the delayed batch's commit at its boundary.
cli_kill_committed=no
for _ in $(seq 1 "$(scaled 30)"); do
    if vm_ssh sudo test -e /run/manyfw-issue24/apply-batch-committed; then
        cli_kill_committed=yes
        break
    fi
    sleep 1
done
[[ "$cli_kill_committed" == yes ]] \
    || die "killed CLI's batch never committed; scenario precondition not met"
vm_ssh sudo nft list table inet manyfw >"$evidence/cli-kill-applied-state.txt"
vm_ssh sudo rm -f /run/manyfw-issue24/delay-apply
wait_state rolled_back 35 "$kill_id" >/dev/null
wait_table_absent "$kill_id" 5 || die 'recovery did not restore state after CLI SIGKILL'
mark cli_kill_after_batch Passed

# The CLI's direct submitter dies with it (PR_SET_PDEATHSIG). Kill the CLI
# while the shim holds the batch in-process, with no hand-off: the shim must
# die, the batch must never commit, the owned table must stay at the
# checkpoint, and the worker must roll back soon after the deadline, because
# nothing holds the transaction lock any more.
clear_submission_markers
seam3_owned_table_snapshot "$evidence/inline-kill-checkpoint-before.json"
vm_ssh sudo touch /run/manyfw-issue24/apply-commits.log
inline_commits_before=$(vm_ssh sudo wc -l </dev/null /run/manyfw-issue24/apply-commits.log | awk '{print $1}')
inline_kill_plan=$(bind_plan /tmp/issue24-plan-v4.json)
vm_ssh sudo bash -c 'printf "%s\n" "$1" >/run/manyfw-issue24/delay-apply-inline' _ "$(scaled 120)"
vm_ssh sudo bash -c 'nohup env PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin manyfw apply --experimental --timeout 24 --file "$1" --allow-management-change >/tmp/issue24-inline-kill-cli.log 2>&1 </dev/null & echo $! >/tmp/issue24-inline-kill-cli.pid' \
    _ "$inline_kill_plan"
inline_kill_id=$(wait_state applying 20)
wait_guest_file /run/manyfw-issue24/apply-batch-shim 30 \
    || die 'the shim never received the inline-delayed batch'
inline_shim_pid=$(guest_marker_pid apply-batch-shim)
vm_ssh sudo kill -KILL "$(vm_ssh sudo cat /tmp/issue24-inline-kill-cli.pid)"
save_status inline-kill-transaction-id "$inline_kill_id"
assert_submitter_died inline-kill "$inline_shim_pid"
wait_state rolled_back 40 "$inline_kill_id" >/dev/null \
    || die 'killed submitter: the transaction was not rolled back soon after its deadline'
seam3_capture_record "$inline_kill_id" "$evidence/inline-kill-record.json"
vm_ssh sudo test ! -e /run/manyfw-issue24/apply-batch-committed \
    || die 'the killed submitter batch committed'
vm_ssh sudo cat /run/manyfw-issue24/apply-commits.log >"$evidence/inline-kill-apply-commits.log"
[[ "$(wc -l <"$evidence/inline-kill-apply-commits.log")" == "$inline_commits_before" ]] \
    && ! grep -Fx "shim=$inline_shim_pid committed" "$evidence/inline-kill-apply-commits.log" >/dev/null \
    || die 'the commit log shows a commit by the killed submitter'
seam3_owned_table_snapshot "$evidence/inline-kill-checkpoint-after.json"
assert_same_json_ignoring_counters "$evidence/inline-kill-checkpoint-before.json" \
    "$evidence/inline-kill-checkpoint-after.json" \
    || die 'the owned table left the checkpoint although the batch never committed'
clear_submission_markers
mark cli_kill_before_commit_kills_submitter Passed

# Apply a narrowly scoped drop for the actual SSH peer address and port. The
# harness observes the firewall-induced SSH loss externally; the armed worker
# restores the prior state after timeout, with no SSH service restart.
vm_ssh sudo rm -f "$ssh_apply_result" "$ssh_apply_log"
vm_ssh sudo install -m 0600 /dev/null "$ssh_apply_log"
vm_ssh sudo bash -c \
    'nohup /usr/local/sbin/issue24-redacted-apply --allow-management-change /tmp/issue24-plan-ssh.json 180 "$1" >>"$2" 2>&1 </dev/null &' \
    _ "$ssh_apply_result" "$ssh_apply_log"
for attempt in $(seq 1 "$(scaled 15)"); do
    probe_status=0
    probe_output=$(vm_ssh_probe 8 2>&1) || probe_status=$?
    if [[ $probe_status == 0 ]]; then
        :
    elif ssh_probe_is_expected_timeout "$probe_output"; then
        ssh_loss_observed=1
        break
    elif ssh_probe_is_outer_timeout "$probe_status" "$probe_output"; then
        # An outer timeout is inconclusive, never SSH-loss evidence.
        # Retain it and make another bounded attempt while the worker's
        # longer armed deadline keeps recovery independent of this observer.
        printf 'process_status=%s\n%s\n' "$probe_status" "$probe_output" \
            >"$evidence/ssh-probe-inconclusive-$attempt.txt"
    else
        die "SSH loss probe failed (process status $probe_status): $probe_output"
    fi
    # Each probe is bounded; only ssh status 255 plus its anchored timeout
    # diagnostic above is acceptance evidence. Status 124 only retries.
    [[ "$attempt" == "$(scaled 15)" ]] || sleep 0.25
done
if [[ $ssh_loss_observed != 1 ]]; then
    vm_ssh sudo bash -c '
        for file in "$1" "$2"; do
            if [[ -f "$file" ]]; then
                printf "\n--- %s ---\n" "$file"
                cat "$file"
            else
                printf "\n--- %s (missing) ---\n" "$file"
            fi
        done
        printf "\n--- transaction states ---\n"
        python3 - <<'"'"'PY'"'"'
import glob, json
for path in glob.glob("/var/lib/manyfw/transactions/*.json"):
    try:
        record = json.load(open(path, encoding="utf-8"))
        print(record.get("plan", {}).get("transaction_id"), record.get("state"))
    except (OSError, ValueError) as error:
        print(path, "unreadable", error)
PY
        printf "\n--- recovery supervisor ---\n"
        systemctl status manyfw-recovery.service --no-pager || true
        printf "\n--- ManyFW nft table ---\n"
        nft list table inet manyfw 2>&1 || true
    ' _ "$ssh_apply_log" "$ssh_apply_result" >"$evidence/ssh-loss-not-observed-diagnostics.txt"
    die 'SSH connection loss was not observed externally'
fi
printf 'Firewall-induced SSH loss observed; peer=%s port=22\n' "$ssh_source" \
    >"$evidence/ssh-loss-observed.txt"
ssh_reconnected=0
reconnect_deadline=$((SECONDS + $(scaled 210)))
reconnect_attempt=0
while (( SECONDS < reconnect_deadline )); do
    reconnect_attempt=$((reconnect_attempt + 1))
    remaining=$((reconnect_deadline - SECONDS))
    # Keep each probe short and bounded within the recovery observation window;
    # reserve margin for timeout's two-second kill grace.
    (( remaining > 12 )) || break
    probe_status=0
    probe_output=$(vm_ssh_probe 8 2>&1) || probe_status=$?
    if [[ $probe_status == 0 ]]; then
        ssh_reconnected=1
        break
    else
        if ssh_probe_is_expected_timeout "$probe_output"; then
            :
        elif ssh_probe_is_outer_timeout "$probe_status" "$probe_output"; then
            printf '%s\n' "$probe_output" \
                >"$evidence/ssh-reconnect-inconclusive-$reconnect_attempt.txt"
        else
            die "SSH recovery probe failed (process status $probe_status): $probe_output"
        fi
    fi
    # Observe for up to 210 seconds after SSH loss, including the 180s rollback
    # deadline and recovery margin. Status 124 is recorded and retried, never
    # mistaken for recovery or SSH-loss evidence.
    sleep 0.5
done
[[ $ssh_reconnected == 1 ]] || die 'ManyFW rollback did not restore the SSH control channel'
vm_ssh sudo bash -c '
    for ((attempt = 0; attempt < 50; attempt++)); do
        [[ -s "$1" ]] && exit 0
        sleep 0.1
    done
    exit 1
' _ "$ssh_apply_result" || die 'SSH apply result was not persisted after recovery'
capture_remote_evidence "$ssh_apply_result" "$evidence/ssh-loss-apply.json" \
    || die 'SSH apply result could not be captured'
cp "$evidence/ssh-loss-apply.json" "$evidence/ssh-loss-apply-result.json"
if ! capture_remote_evidence "$ssh_apply_log" "$evidence/ssh-loss-apply-run.log"; then
    die 'SSH apply log could not be captured'
fi
ssh_id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["transaction_id"])' \
    "$evidence/ssh-loss-apply.json")
wait_state rolled_back 20 "$ssh_id" >/dev/null
wait_table_absent "$ssh_id" 5 || die 'independent recovery failed during observed SSH loss'
vm_ssh sudo rm -f "$ssh_apply_result" "$ssh_apply_log"
mark ssh_loss_and_recovery Passed

# Inject one real rollback failure, confirm the durable RollbackFailure record,
# then let the independent systemd recovery supervisor retry it without CLI aid.
partial_rollback_output=$(apply_plan /tmp/issue24-plan-v4.json 8)
save_apply partial-rollback-apply "$partial_rollback_output"
partial_rollback_id=$(APPLY_OUTPUT="$partial_rollback_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
vm_ssh sudo touch /run/manyfw-issue24/fail-rollback
for _ in $(seq 1 "$(scaled 20)"); do
    state=$(vm_ssh sudo python3 -c 'import glob,json; r=[json.load(open(p)) for p in glob.glob("/var/lib/manyfw/transactions/*.json")]; print(next((x["state"] for x in r if x.get("plan",{}).get("transaction_id")=="'"$partial_rollback_id"'"),"missing"))')
    [[ "$state" == rollback_failure ]] && break
    sleep 1
done
[[ "$state" == rollback_failure ]] || die "rollback failure was not persisted: $state"
vm_ssh sudo nft list table inet manyfw >"$evidence/rollback-failure-state.txt"
vm_ssh sudo rm -f /run/manyfw-issue24/fail-rollback
wait_table_absent "$partial_rollback_id" 15 || die 'independent supervisor retry did not restore the checkpoint'
wait_state rolled_back 10 "$partial_rollback_id" >/dev/null
vm_ssh sudo journalctl -u manyfw-recovery.service --no-pager \
    >"$evidence/rollback-retry-worker.log"
grep -F "independent recovery supervisor completed rollback retry for transaction $partial_rollback_id" \
    "$evidence/rollback-retry-worker.log" \
    || die 'independent supervisor retry was not recorded in service evidence'
vm_ssh sudo test ! -e "/var/lib/manyfw/arm/$partial_rollback_id.json" \
    || die 'successful supervisor rollback retry left a recovery arm behind'
mark rollback_failure_and_retry Passed

# nft applies rollback atomically, so a partial in-kernel table restore is not
# representable. Exercise the ambiguous boundary where the real atomic delete
# committed but the command reports failure; supervisor retry must recognize
# the already-restored checkpoint and persist terminal recovery safely.
ambiguous_rollback_output=$(apply_plan /tmp/issue24-plan-v4.json 8)
save_apply ambiguous-rollback-apply "$ambiguous_rollback_output"
ambiguous_rollback_id=$(APPLY_OUTPUT="$ambiguous_rollback_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
vm_ssh sudo touch /run/manyfw-issue24/fail-after-rollback-commit
wait_table_absent "$ambiguous_rollback_id" 15 \
    || die 'atomic rollback commit did not restore the original state'
wait_state rolled_back 15 "$ambiguous_rollback_id" >/dev/null
vm_ssh sudo rm -f /run/manyfw-issue24/fail-after-rollback-commit
vm_ssh sudo journalctl -u manyfw-recovery.service --no-pager \
    >"$evidence/ambiguous-rollback-retry-worker.log"
grep -F "independent recovery supervisor completed rollback retry for transaction $ambiguous_rollback_id" \
    "$evidence/ambiguous-rollback-retry-worker.log" \
    || die 'ambiguous rollback was not completed by the independent supervisor'
mark ambiguous_rollback_commit_retry Passed

# Corrupt only the persisted checkpoint digest during the confirmation window.
# At expiry, the independent worker must record critical failure without
# restoring untrusted checkpoint data. Repair the test-owned record from its
# exact backup, then use the explicit retry path.
corrupt_output=$(apply_plan /tmp/issue24-plan-v4.json 8)
save_apply corrupt-checkpoint-apply "$corrupt_output"
corrupt_id=$(APPLY_OUTPUT="$corrupt_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
wait_state confirmation 10 "$corrupt_id" >/dev/null
vm_ssh sudo nft --json list table inet manyfw >"$evidence/corrupt-checkpoint-before.json"
corrupt_record_path=$(vm_ssh sudo python3 -c 'import glob,json,sys; print(next(p for p in glob.glob("/var/lib/manyfw/transactions/*.json") if json.load(open(p)).get("plan",{}).get("transaction_id")==sys.argv[1]))' "$corrupt_id")
vm_ssh sudo cp "$corrupt_record_path" "/tmp/$corrupt_id.record-backup"
vm_ssh sudo python3 -c 'import json,sys; p=sys.argv[1]; r=json.load(open(p)); r["checkpoint"]["owner_fingerprint"]="tampered"; json.dump(r,open(p,"w"))' \
    "$corrupt_record_path"
corrupt_state=
for _ in $(seq 1 "$(scaled 25)"); do
    corrupt_state=$(vm_ssh sudo python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["state"])' "$corrupt_record_path")
    [[ "$corrupt_state" == rollback_failure ]] && break
    sleep 1
done
[[ "$corrupt_state" == rollback_failure ]] || die "corrupt checkpoint was not retained as critical: $corrupt_state"
vm_ssh sudo nft --json list table inet manyfw >"$evidence/corrupt-checkpoint-after-refusal.json"
assert_same_json_ignoring_counters "$evidence/corrupt-checkpoint-before.json" \
    "$evidence/corrupt-checkpoint-after-refusal.json"
vm_ssh sudo systemctl stop manyfw-recovery.service
vm_ssh sudo python3 -c 'import json,sys; current=json.load(open(sys.argv[1])); backup=json.load(open(sys.argv[2])); current["checkpoint"]["owner_fingerprint"]=backup["checkpoint"]["owner_fingerprint"]; json.dump(current,open(sys.argv[1],"w"))' \
    "$corrupt_record_path" "/tmp/$corrupt_id.record-backup"
vm_ssh sudo manyfw recover --rollback "$corrupt_id" \
    >"$evidence/corrupt-checkpoint-repair-retry.json"
wait_state rolled_back 10 "$corrupt_id" >/dev/null
wait_table_absent "$corrupt_id" 5 || die 'repaired checkpoint retry did not restore prior state'
vm_ssh sudo rm -f "/tmp/$corrupt_id.record-backup"
vm_ssh sudo systemctl start manyfw-recovery.service
vm_ssh sudo systemctl is-active --quiet manyfw-recovery.service
mark corrupt_checkpoint_refusal_and_retry Passed

# Tamper with the transaction identity in the arm file for an otherwise intact
# active record. The filename must still let the worker find the persisted row.
# The worker must fail closed through the transaction rollback path rather than
# silently skipping the invalid request and leaving a live pending mutation.
arm_mismatch_output=$(apply_plan /tmp/issue24-plan-v4.json 30)
save_apply arm-mismatch-apply "$arm_mismatch_output"
arm_mismatch_id=$(APPLY_OUTPUT="$arm_mismatch_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
wait_state confirmation 10 "$arm_mismatch_id" >/dev/null
vm_ssh sudo python3 -c 'import json,sys; p=sys.argv[1]; r=json.load(open(p)); r["transaction_id"]="tampered"; json.dump(r,open(p,"w"))' \
    "/var/lib/manyfw/arm/$arm_mismatch_id.json"
wait_state rolled_back 15 "$arm_mismatch_id" >/dev/null \
    || die 'mismatched recovery arm was silently skipped instead of safely rolling back'
wait_table_absent "$arm_mismatch_id" 5 \
    || die 'mismatched recovery arm did not restore the empty ManyFW checkpoint'
mark recovery_arm_mismatch_fails_closed Passed

# Deleting the arm request for a live durable confirmation must not leave the
# transaction invisible to the worker; scanning the transaction store should
# restore the scoped checkpoint even when no arm JSON remains.
missing_arm_output=$(apply_plan /tmp/issue24-plan-v4.json 30)
save_apply missing-arm-apply "$missing_arm_output"
missing_arm_id=$(APPLY_OUTPUT="$missing_arm_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
wait_state confirmation 10 "$missing_arm_id" >/dev/null
vm_ssh sudo rm "/var/lib/manyfw/arm/$missing_arm_id.json"
wait_state rolled_back 15 "$missing_arm_id" >/dev/null \
    || die 'worker did not recover a pending transaction whose arm request was missing'
wait_table_absent "$missing_arm_id" 5 \
    || die 'missing-arm recovery did not restore the empty checkpoint'
mark recovery_arm_missing_fails_closed Passed

# An arm file with no durable transaction row is unrecoverable without guessing.
# It must remain visibly critical and block every new apply until operator repair.
vm_ssh sudo python3 -c 'import json; json.dump({"transaction_id":"mfw-orphan","ownership_domain":"nft:inet:input","checkpoint_digest":"unknown"}, open("/var/lib/manyfw/arm/mfw-orphan.json","w"))'
set +e
orphan_apply_output=$(apply_plan /tmp/issue24-plan-v4.json 20 2>&1)
orphan_apply_status=$?
set -e
[[ $orphan_apply_status -ne 0 && "$orphan_apply_output" == *"orphaned recovery arm"* ]] \
    || die "orphaned recovery arm did not block new applies: $orphan_apply_output"
wait_table_absent orphaned-arm 2 \
    || die 'orphaned recovery arm refusal changed ManyFW firewall state'
vm_ssh sudo rm /var/lib/manyfw/arm/mfw-orphan.json
mark orphaned_arm_blocks_new_apply Passed

# An unreadable durable transaction record cannot be safely interpreted. The
# worker must emit a critical store error and the CLI must refuse new mutations.
vm_ssh sudo bash -c 'printf "{malformed" > /var/lib/manyfw/transactions/issue24-corrupt.json'
set +e
corrupt_store_output=$(apply_plan /tmp/issue24-plan-v4.json 20 2>&1)
corrupt_store_status=$?
set -e
[[ $corrupt_store_status -ne 0 ]] \
    || die 'apply proceeded with an unreadable transaction store'
wait_table_absent corrupt-store 2 \
    || die 'unreadable transaction store refusal changed ManyFW firewall state'
vm_ssh sudo journalctl -u manyfw-recovery.service --since '-2 minutes' --no-pager \
    >"$evidence/corrupt-transaction-store-worker-log.txt"
grep -q 'CRITICAL: recovery transaction store is unreadable' \
    "$evidence/corrupt-transaction-store-worker-log.txt" \
    || die 'worker did not make the unreadable recovery store visible as critical'
vm_ssh sudo rm /var/lib/manyfw/transactions/issue24-corrupt.json
vm_ssh sudo systemctl restart manyfw-recovery.service
vm_ssh sudo systemctl is-active --quiet manyfw-recovery.service
save_status corrupt-transaction-store-refusal "$corrupt_store_output"
mark corrupt_transaction_store_blocks_apply Passed

# A transaction-bound token mismatch must not confirm or disarm the request;
# the independently supervised deadline must still roll it back.
# Apply's wall time (bind and SSH included, so an upper bound of the
# deadline window it needs) sizes the expired-token deadline below.
wrong_token_started_ns=$(date +%s%N)
wrong_token_output=$(apply_plan /tmp/issue24-plan-v4.json 8)
wrong_token_apply_ms=$(( ($(date +%s%N) - wrong_token_started_ns) / 1000000 ))
printf 'wrong_token_apply_ms=%s\n' "$wrong_token_apply_ms" >"$evidence/apply-duration.txt"
save_apply wrong-token-apply "$wrong_token_output"
wrong_token_id=$(APPLY_OUTPUT="$wrong_token_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
set +e
wrong_token_response=$(printf '%064d\n' 0 | vm_ssh sudo manyfw confirm "$wrong_token_id" 2>&1)
wrong_token_rc=$?
set -e
[[ $wrong_token_rc -ne 0 ]] || die 'wrong transaction token was accepted'
wait_state confirmation 10 "$wrong_token_id" >/dev/null
vm_ssh sudo test -f "/var/lib/manyfw/arm/$wrong_token_id.json"
save_status wrong-token-refusal "$wrong_token_response"
wait_state rolled_back 15 "$wrong_token_id" >/dev/null
wait_table_absent "$wrong_token_id" 5 || die 'wrong-token refusal path failed to restore expired transaction'
mark wrong_token_refused Passed

# An expired confirmation token must be rejected after the independent worker
# has restored the scoped checkpoint. The deadline is the smallest that
# reliably covers Apply on this runner: Apply's measured wall time, rounded
# up, plus a scaled margin, and never under the scaled floor (KVM run
# 47407740598: a fixed 2 s expired inside Apply itself on the hosted runner).
expired_deadline=$(( (wrong_token_apply_ms + 999) / 1000 + $(scaled 2) ))
(( expired_deadline >= $(scaled 3) )) || expired_deadline=$(scaled 3)
printf 'expired_token_deadline_s=%s\n' "$expired_deadline" >>"$evidence/apply-duration.txt"
expired_started_ns=$(date +%s%N)
expired_output=$(apply_plan /tmp/issue24-plan-v4.json "$expired_deadline")
printf 'expired_token_apply_ms=%s\n' "$(( ($(date +%s%N) - expired_started_ns) / 1000000 ))" \
    >>"$evidence/apply-duration.txt"
save_apply expired-token-apply "$expired_output"
expired_id=$(APPLY_OUTPUT="$expired_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
expired_token=$(APPLY_OUTPUT="$expired_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["confirmation_token"])')
wait_state rolled_back $(( expired_deadline + 10 )) "$expired_id" >/dev/null
wait_table_absent "$expired_id" 5 || die 'expired confirmation did not restore the checkpoint'
set +e
expired_response=$(printf '%s\n' "$expired_token" | vm_ssh sudo manyfw confirm "$expired_id" 2>&1)
expired_rc=$?
set -e
[[ $expired_rc -ne 0 ]] || die 'expired transaction token was accepted'
save_status expired-token-refusal "$expired_response"
mark expired_token_refused Passed

# Stop only the independent supervisor past the deadline. State must remain
# armed while it is unavailable, then recover after the service is restored.
supervisor_output=$(apply_plan /tmp/issue24-plan-v4.json 8)
save_apply supervisor-loss-apply "$supervisor_output"
supervisor_id=$(APPLY_OUTPUT="$supervisor_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
vm_ssh sudo systemctl stop manyfw-recovery.service
sleep 10
vm_ssh sudo test -f "/var/lib/manyfw/arm/$supervisor_id.json"
vm_ssh sudo nft list table inet manyfw >"$evidence/supervisor-offline-state.txt"
vm_ssh sudo systemctl start manyfw-recovery.service
vm_ssh sudo systemctl is-active --quiet manyfw-recovery.service
wait_state rolled_back 20 "$supervisor_id" >/dev/null
wait_table_absent "$supervisor_id" 5 || die 'supervisor restart did not recover expired transaction'
mark supervisor_loss_and_restart Passed
mark timeout_automatic_recovery Passed

# Roll the guest wall clock backwards while a transaction is pending. The
# independent worker must use the persisted boot-scoped monotonic deadline,
# not postpone recovery because wall time moved backwards.
clock_output=$(apply_plan /tmp/issue24-plan-v4.json 15)
save_apply wall_clock_rollback-apply "$clock_output"
clock_id=$(APPLY_OUTPUT="$clock_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
wait_state confirmation 10 "$clock_id" >/dev/null
clock_before=$(vm_ssh date +%s)
guest_clock_skewed=yes
vm_ssh sudo timedatectl set-ntp false
clock_skewed=$((clock_before - 60))
vm_ssh sudo date -u --set="@$clock_skewed" >/dev/null
printf 'before=%s\nskewed=%s\n' "$clock_before" "$clock_skewed" \
    >"$evidence/wall-clock-skew.txt"
wait_state rolled_back 25 "$clock_id" >/dev/null \
    || die 'monotonic recovery deadline was postponed by guest wall-clock rollback'
wait_table_absent "$clock_id" 5 || die 'wall-clock rollback did not restore ManyFW state'
clock_restored=$(date +%s)
vm_ssh sudo date -u --set="@$clock_restored" >/dev/null
vm_ssh sudo timedatectl set-ntp true || true
guest_clock_skewed=no
printf 'restored=%s\n' "$clock_restored" >>"$evidence/wall-clock-skew.txt"
mark wall_clock_rollback_monotonic_recovery Passed

# A QEMU reset while the transaction is durably Applying kills the CLI and
# forces the independent worker to recover the potentially changed table.
vm_ssh sudo touch /run/manyfw-issue24/delay-apply
vm_ssh sudo bash -c 'nohup /usr/local/sbin/issue24-redacted-apply --allow-management-change /tmp/issue24-plan-v4.json 120 /tmp/issue24-reboot-applying.json >/tmp/issue24-reboot-applying.log 2>&1 </dev/null &'
applying_id=$(wait_state applying 20)
applying_old_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
reboot_guest
applying_new_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
[[ "$applying_old_boot" != "$applying_new_boot" ]] || die 'Applying reboot did not change boot ID'
wait_state rolled_back 20 "$applying_id" >/dev/null
wait_table_absent "$applying_id" 5 || die 'reboot during Applying did not restore checkpoint'
printf '%s\n%s\n' "$applying_old_boot" "$applying_new_boot" >"$evidence/reboot-applying-boot-ids.txt"
mark reboot_during_applying Passed
reset_remote_batch_logs

# Pause the real nft list used by verification only after the post-apply
# fingerprint has completed, leaving the durable record in Verifying.
vm_ssh sudo touch /run/manyfw-issue24/pause-verification
vm_ssh sudo bash -c 'nohup /usr/local/sbin/issue24-redacted-apply --allow-management-change /tmp/issue24-plan-v4.json 120 /tmp/issue24-reboot-verifying.json >/tmp/issue24-reboot-verifying.log 2>&1 </dev/null &'
verifying_id=$(wait_state verifying 20)
verifying_old_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
reboot_guest
verifying_new_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
[[ "$verifying_old_boot" != "$verifying_new_boot" ]] || die 'Verifying reboot did not change boot ID'
wait_state rolled_back 20 "$verifying_id" >/dev/null
wait_table_absent "$verifying_id" 5 || die 'reboot during Verifying did not restore checkpoint'
printf '%s\n%s\n' "$verifying_old_boot" "$verifying_new_boot" >"$evidence/reboot-verifying-boot-ids.txt"
mark reboot_during_verifying Passed
reset_remote_batch_logs

# A guest reboot during confirmation expires the persisted request by boot ID.
reboot_output=$(apply_plan /tmp/issue24-plan-v4.json 120)
save_apply reboot-apply "$reboot_output"
reboot_id=$(APPLY_OUTPUT="$reboot_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
old_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
vm_ssh sudo cat "/var/lib/manyfw/arm/$reboot_id.json" >"$evidence/reboot-arm-request.json"
reboot_guest
new_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
[[ "$old_boot" != "$new_boot" ]] || die 'QEMU reset did not change boot ID'
wait_state rolled_back 20 "$reboot_id" >/dev/null
wait_table_absent "$reboot_id" 5 || die 'boot change did not trigger owned-state rollback'
printf '%s\n%s\n' "$old_boot" "$new_boot" >"$evidence/reboot-boot-ids.txt"
mark reboot_pending_apply Passed
mark reboot_during_confirmation Passed
# The test-only shim's log/fault directory is volatile, unlike ManyFW recovery
# state. Recreate it after reboot before subsequent matrix scenarios.
vm_ssh sudo install -d -m 0700 /run/manyfw-issue24
vm_ssh sudo install -m 0600 /dev/null /run/manyfw-issue24/batches.log
vm_ssh sudo install -m 0600 /dev/null /run/manyfw-issue24/manyfw-batches.log
vm_scp_to "$evidence/bundle-v4.json" /tmp/issue24-plan-v4.json
vm_scp_to "$evidence/bundle-v6.json" /tmp/issue24-plan-v6.json
vm_scp_to "$evidence/bundle-ssh.json" /tmp/issue24-plan-ssh.json

# A second simultaneous apply must be refused while the first domain is owned.
concurrent_output=$(apply_plan /tmp/issue24-plan-v4.json 60)
save_apply concurrent-owner "$concurrent_output"
concurrent_id=$(APPLY_OUTPUT="$concurrent_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
concurrent_token=$(APPLY_OUTPUT="$concurrent_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["confirmation_token"])')
set +e
second_output=$(apply_plan /tmp/issue24-plan-v4.json 20 2>&1)
second_status=$?
set -e
[[ $second_status -ne 0 ]] || die 'concurrent ManyFW transaction was accepted'
[[ "$second_output" == *"transaction is already owned"* ]] \
    || die "concurrent transaction failed for an unexpected reason: $second_output"
save_status concurrent-refusal "$second_output"
confirm_apply "$concurrent_id" "$concurrent_token" >"$evidence/concurrent-confirm.json"
mark successful_confirmation Passed
mark concurrent_manyfw_transaction Passed

# IPv6 applies through the real inet backend and is verified with a real IPv6
# loopback listener. No IPv6 claim is inferred from an IPv4-only test.
vm_ssh sudo systemd-run --unit=mfw-issue24-v6-listener --property=Restart=no \
    /usr/bin/python3 -m http.server 65435 --bind ::1 --directory /tmp
for _ in $(seq 1 "$(scaled 20)"); do
    if vm_ssh sudo curl --ipv6 --fail --silent --max-time 2 'http://[::1]:65435/' \
        >"$evidence/ipv6-before.html" 2>/dev/null; then break; fi
    sleep 1
done
[[ -s "$evidence/ipv6-before.html" ]] || die 'IPv6 test listener did not become ready'
ipv6_output=$(apply_plan /tmp/issue24-plan-v6.json 60)
save_apply ipv6-apply "$ipv6_output"
set +e
vm_ssh sudo curl --ipv6 --fail --silent --max-time 2 'http://[::1]:65435/' \
    >"$evidence/ipv6-after.html" 2>&1
ipv6_blocked=$?
set -e
[[ $ipv6_blocked -ne 0 ]] || die 'ManyFW IPv6 operation did not block the real connection'
ipv6_id=$(APPLY_OUTPUT="$ipv6_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
ipv6_token=$(APPLY_OUTPUT="$ipv6_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["confirmation_token"])')
confirm_apply "$ipv6_id" "$ipv6_token" >"$evidence/ipv6-confirm.json"
vm_ssh sudo systemctl stop mfw-issue24-v6-listener.service || true
mark ipv6_real_loopback Passed

# Docker's active legacy-compatible iptables mode preserves unrelated state and
# remains live through a real ManyFW transaction.
vm_ssh sudo systemd-run --unit=mfw-issue24-v4-listener --property=Restart=no \
    /usr/bin/python3 -m http.server 65434 --bind 127.0.0.1 --directory /tmp
for _ in $(seq 1 "$(scaled 20)"); do
    if vm_ssh sudo curl --fail --silent --max-time 2 http://127.0.0.1:65434/ \
        >"$evidence/ipv4-before.html" 2>/dev/null; then break; fi
    sleep 1
done
[[ -s "$evidence/ipv4-before.html" ]] || die 'IPv4 test listener did not become ready'
ipv4_output=$(apply_plan /tmp/issue24-plan-v4.json 60)
save_apply ipv4-apply "$ipv4_output"
set +e
vm_ssh sudo curl --fail --silent --max-time 2 http://127.0.0.1:65434/ \
    >"$evidence/ipv4-after.html" 2>&1
ipv4_blocked=$?
set -e
[[ $ipv4_blocked -ne 0 ]] || die 'ManyFW IPv4 operation did not block the real connection'
ipv4_id=$(APPLY_OUTPUT="$ipv4_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
ipv4_token=$(APPLY_OUTPUT="$ipv4_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["confirmation_token"])')
confirm_apply "$ipv4_id" "$ipv4_token" >"$evidence/ipv4-confirm.json"
vm_ssh sudo systemctl stop mfw-issue24-v4-listener.service || true
mark ipv4_real_loopback Passed
fi

if stage_selected docker-iptables; then
vm_ssh sudo docker info --format 'Server={{.ServerVersion}} Driver={{.Driver}}' \
    >"$evidence/docker-iptables-info.txt"
vm_ssh sudo iptables-save >"$evidence/docker-iptables-before-v4.rules"
vm_ssh sudo ip6tables-save >"$evidence/docker-iptables-before-v6.rules"
docker_iptables_output=$(apply_plan /tmp/issue24-plan-v4.json 60)
save_apply docker-iptables-apply "$docker_iptables_output"
docker_iptables_id=$(APPLY_OUTPUT="$docker_iptables_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
docker_iptables_token=$(APPLY_OUTPUT="$docker_iptables_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["confirmation_token"])')
confirm_apply "$docker_iptables_id" "$docker_iptables_token" >"$evidence/docker-iptables-confirm.json"
vm_ssh sudo iptables-save >"$evidence/docker-iptables-after-v4.rules"
vm_ssh sudo ip6tables-save >"$evidence/docker-iptables-after-v6.rules"
compare_iptables_policy "$evidence/docker-iptables-before-v4.rules" "$evidence/docker-iptables-after-v4.rules" \
    || die 'ManyFW transaction changed Docker/foreign IPv4 iptables state'
compare_iptables_policy "$evidence/docker-iptables-before-v6.rules" "$evidence/docker-iptables-after-v6.rules" \
    || die 'ManyFW transaction changed Docker/foreign IPv6 iptables state'
vm_ssh sudo systemctl is-active --quiet docker
current_stage=docker_forward_drop_iptables
issue51_run_docker_packet_scenario iptables docker-forward-drop-iptables issue51-forward-iptables
issue51_run_docker_packet_scenario iptables docker-forward-drop-iptables-v6 issue51-forward-iptables-v6 ipv6
mark docker_forward_drop_iptables Passed
mark docker_iptables Passed
fi

if stage_selected nonempty-reboot; then
# Roll a live non-empty ManyFW policy across a reboot. Exact normalized
# ManyFW-owned state must return to the saved pre-apply checkpoint.
vm_ssh sudo nft --json list table inet manyfw \
    >"$evidence/nonempty-checkpoint-before.json"
nonempty_reboot_output=$(apply_plan /tmp/issue24-plan-v6.json 120)
save_apply nonempty-checkpoint-reboot-apply "$nonempty_reboot_output"
nonempty_reboot_id=$(APPLY_OUTPUT="$nonempty_reboot_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
nonempty_old_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
wait_state confirmation 10 "$nonempty_reboot_id" >/dev/null
reboot_guest
nonempty_new_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
[[ "$nonempty_old_boot" != "$nonempty_new_boot" ]] \
    || die 'non-empty checkpoint reboot did not change boot ID'
wait_state rolled_back 20 "$nonempty_reboot_id" >/dev/null
vm_ssh sudo nft --json list table inet manyfw \
    >"$evidence/nonempty-checkpoint-after.json"
assert_same_json_ignoring_counters "$evidence/nonempty-checkpoint-before.json" \
    "$evidence/nonempty-checkpoint-after.json" \
    || die 'reboot recovery did not exactly restore the non-empty ManyFW checkpoint'
printf '%s\n%s\n' "$nonempty_old_boot" "$nonempty_new_boot" \
    >"$evidence/nonempty-checkpoint-boot-ids.txt"
mark reboot_restores_nonempty_checkpoint Passed
vm_ssh sudo install -d -m 0700 /run/manyfw-issue24
vm_ssh sudo install -m 0600 /dev/null /run/manyfw-issue24/batches.log
vm_ssh sudo install -m 0600 /dev/null /run/manyfw-issue24/manyfw-batches.log
fi

# Attempt Docker's native nftables daemon mode. An unsupported daemon mode is
# recorded explicitly; when it starts, supported ManyFW operations must apply
# and confirm while preserving foreign state (not a packet compatibility claim).
docker_native_status=Passed
# `native-mode` brackets the native stages: it switches the guest's Docker to
# the native nftables backend (and persists its prerequisites) before them and
# restores the iptables backend after them. A shard that runs any `native-*`
# stage runs this bracket; each shard has its own guest, so each switches and
# restores its own Docker.
if stage_selected native-mode; then
current_stage=docker_forward_drop_native_nftables
if vm_ssh sudo test -e /etc/docker/daemon.json; then
    docker_config_existed=yes
    vm_ssh sudo cp -p /etc/docker/daemon.json /tmp/issue24-daemon.json.saved
    vm_ssh sudo test -f /tmp/issue24-daemon.json.saved
    vm_ssh sudo cmp -s /etc/docker/daemon.json /tmp/issue24-daemon.json.saved \
        || die 'Docker daemon config backup does not match the original'
fi
docker_native_config_touched=yes
vm_ssh sudo bash -c 'printf "%s\n" "{\"firewall-backend\":\"nftables\"}" >/etc/docker/daemon.json'
# Host prerequisite of Docker's native nftables backend: it never enables IP
# forwarding and refuses to start without it. A dockerd that fails at boot for
# this reason also drops the bridge driver state of user-defined networks
# (observed with Docker 29.10.1), so a runtime sysctl after a reboot is too
# late. Persist the sysctls for the native-mode scenarios, as an operator must.
docker_native_forwarding_persisted=yes
vm_ssh sudo bash -c 'printf "%s\n" net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.default.forwarding=1 >/etc/sysctl.d/99-manyfw-issue51-forwarding.conf'
vm_ssh sudo sysctl -p /etc/sysctl.d/99-manyfw-issue51-forwarding.conf \
    >"$evidence/docker-native-forwarding-sysctls.txt"
docker_restart_required=yes
if ! vm_ssh sudo systemctl restart docker; then
    vm_ssh sudo systemctl status --no-pager docker >"$evidence/docker-native-start-failure.txt" 2>&1 || true
    die 'Docker native nftables mode is unavailable; required for Issue #51 acceptance'
else
    docker_firewall_backend=$(vm_ssh sudo docker info --format '{{.FirewallBackend.Driver}}')
    printf 'Server=%s FirewallBackend=%s\n' \
        "$(vm_ssh sudo docker info --format '{{.ServerVersion}}')" \
        "$docker_firewall_backend" >"$evidence/docker-native-info.txt"
    [[ "$docker_firewall_backend" == nftables ]] \
        || die "Docker did not report native nftables firewall mode: $docker_firewall_backend"
    manager_coexistence docker-native
    # Issue #55 capture: native nftables mode with a published port.
    issue55_container_started=yes
    vm_ssh sudo docker run --detach --restart=no --name issue55-published \
        --publish 18081:8080 python:3.12-alpine python3 -m http.server 8080 \
        >"$evidence/issue55-native-container-id.txt"
    issue55_capture docker-nftables-published
    vm_ssh sudo docker rm --force issue55-published >/dev/null
    issue55_container_started=no
    # Switching this already-running test guest from Docker's iptables backend
    # leaves its prior FORWARD policy behind. Native Docker deliberately does
    # not manage iptables; temporarily use an accepting baseline so the test
    # proves ManyFW's FORWARD behavior rather than that stale policy.
    issue51_prepare_native_docker_forward_baseline
    if stage_selected native-packets; then
        issue51_run_docker_packet_scenario nftables docker-forward-drop-native-nftables issue51-forward-native
        issue51_run_docker_packet_scenario nftables docker-forward-drop-native-nftables-v6 \
            issue51-forward-native-v6 ipv6
        issue51_run_ip_change_scenario nftables docker-forward-ip-change-nftables
        mark docker_forward_drop_native_nftables Passed
    fi
    # Seam 3 FORWARD recovery in native nftables mode. The reboot scenario
    # runs last because it resets runtime fixtures in the guest. A shard runs
    # a subset of the stages below and keeps their order.
    if stage_selected native-timeout; then
        seam3_forward_timeout_rollback nftables
    fi
    if stage_selected native-cli-kill; then
        seam3_forward_cli_kill_rollback nftables
        mark docker_forward_cli_kill_rollback Passed
    fi
    if stage_selected native-churn; then
        seam3_forward_container_churn nftables
        mark docker_forward_container_churn Passed
    fi
    if stage_selected native-drift; then
        seam3_forward_check_drift nftables
    fi
    if stage_selected native-reboot-restore; then
        seam3_forward_reboot_restore nftables
        mark docker_forward_reboot_restore Passed
    fi
    # Schema v2 (#65 stage 2): a Docker-published allow under the v2 forward
    # default deny; it also reboots the guest, so it runs after the Seam 3
    # reboot scenario.
    if stage_selected native-v2-forward; then
        v2_forward_default_scenario nftables
        v2_wildcard_allow_scenario nftables
    fi
    # Observed Apply (#65 stage 6) in native nftables mode: a policy file, the
    # published service allowed, an unlabelled container closed. It sits in
    # this bracket, which switches the guest's Docker to the native backend
    # and restores it, so its guard is here and not with `observed-apply`.
    if stage_selected native-observed-apply; then
        observed_apply_docker_scenario nftables
        mark observed_apply_docker_published_allow_nftables Passed
    fi
    current_stage=docker_native_nftables
    vm_ssh sudo systemctl is-active --quiet docker
fi
if [[ "$docker_config_existed" == yes ]]; then
    vm_ssh sudo cp -p /tmp/issue24-daemon.json.saved /etc/docker/daemon.json
else
    vm_ssh sudo rm -f /etc/docker/daemon.json
fi
vm_ssh sudo systemctl restart docker
vm_ssh sudo systemctl is-active --quiet docker
vm_ssh sudo rm -f /etc/sysctl.d/99-manyfw-issue51-forwarding.conf
docker_native_forwarding_persisted=no
issue51_restore_native_docker_forward_baseline \
    || die 'native Docker test baseline FORWARD policies were not restored exactly'
docker_native_config_touched=no
docker_restart_required=no
# Every native shard brackets its own stages, but the mark has one owner.
if shard_owns docker_native_nftables; then
    mark docker_native_nftables "$docker_native_status"
fi
fi

# Repeat stable-identity IP-change reconciliation after Docker has been
# restored to iptables mode; both firewall backends now have lifecycle evidence.
if stage_selected iptables-ip-change; then
issue51_run_ip_change_scenario iptables docker-forward-ip-change-iptables
mark docker_container_ip_change Passed
mark docker_forward_ip_change Passed
fi
if stage_selected iptables-timeout; then
seam3_forward_timeout_rollback iptables
mark docker_forward_timeout_rollback Passed
# Both timeout rollbacks passed the unscaled guest-clock bound. The nftables
# one runs in the same guest (the `native-timeout` stage): the plan keeps
# the two stages in one shard, so the mark never claims a run it lacks.
mark rollback_timeliness Passed
fi
if stage_selected iptables-drift; then
seam3_forward_check_drift iptables
mark forward_check_detects_drift Passed
fi
if stage_selected iptables-v2-forward; then
v2_forward_default_scenario iptables
v2_wildcard_allow_scenario iptables
fi
# Schema v2 OUTPUT (#65 stage 3): a deny of this host's own egress to one
# address and port set, with its DNS-cut warning, a timeout rollback that
# restores egress, and the confirmed deny; management SSH keeps working.
if stage_selected v2-output; then
v2_output_deny_scenario
fi
# Schema v2 NAT (#65 stage 4): dnat to a backend namespace, redirect to a
# local port, masquerade of a namespace subnet; refusals on collision with a
# Docker publish and a foreign nft dnat; rollback of the nat chains.
if stage_selected v2-nat; then
v2_nat_scenario
fi
# Schema v2 docker: sources (#65 stage 5): the right container allowed to a
# host service and a cidr: destination through its owned set, another on
# the same network denied; docker-sync following recreation, readdressing,
# address reuse, and a Docker daemon stop; rollback of the set declaration.
if stage_selected v2-docker-source; then
v2_docker_source_scenario
fi

# Issue #55: Apply analyses each planned allow along its packet path through
# the live foreign rules. The allows below come from SSH's own peer under a
# ManyFW default deny, so a fresh SSH connection after Apply proves the allow
# is effective; a refusal must leave the ManyFW table exactly as it was.
# The guest's own SSH address: the issue #55 Docker scenarios and the UFW and
# firewalld ones (the `managers` stage) allow exactly it.
issue55_guest_address=""
if stage_selected issue55-docker || stage_selected managers; then
issue55_guest_address=$(vm_ssh bash -c 'printf "%s\n" "$SSH_CONNECTION"' | awk 'NR == 1 {print $3}')
python3 - "$issue55_guest_address" <<'PY'
import ipaddress, sys
address = ipaddress.ip_address(sys.argv[1])
if address.version != 4 or address.is_unspecified or address.is_loopback:
    raise SystemExit("issue #55 scenarios require the guest's own IPv4 SSH address")
PY
fi
# The default action is deny only when the allowed ports (comma-separated)
# include SSH's own, whose allow keeps the harness connected; every other
# bundle keeps the default allow.
issue55_bundle() {
    local name=$1 port=$2 address=$3 interface=$4 default=allow
    [[ ",$port," == *,22,* ]] && default=deny
    MANYFW_TEST_NFT_VERSION="$runtime_nft_version" \
        MANYFW_TEST_KERNEL_VERSION="$runtime_kernel_version" \
        TMPDIR="$VM_ROOT/tmp" cargo run --locked --quiet -p manyfw-test-harness \
        --bin input-apply-bundle -- issue55-allow "$ssh_source/32" "$port" "$address" "$interface" "$default" \
        >"$evidence/$name-bundle.json"
    python3 - "$evidence/$name-bundle.json" "$evidence/$name-input.json" <<'PY'
import json, sys
bundle = json.load(open(sys.argv[1], encoding="utf-8"))
with open(sys.argv[2], "w", encoding="utf-8") as target:
    json.dump(bundle["input"], target, indent=2)
    target.write("\n")
PY
    vm_scp_to "$evidence/$name-input.json" "/tmp/issue55-$name-input.json"
    vm_ssh sudo manyfw plan --diagnostic-input "/tmp/issue55-$name-input.json" \
        >"$evidence/$name-plan.json"
    python3 - "$evidence/$name-bundle.json" "$evidence/$name-plan.json" <<'PY'
import json, sys
bundle = json.load(open(sys.argv[1], encoding="utf-8"))
plan = json.load(open(sys.argv[2], encoding="utf-8"))["plan"]
if plan.get("applicability") != "Applicable":
    raise SystemExit(f"issue #55 plan is not applicable: {plan.get('applicability')}")
rules = [op["EnsureRule"] for op in plan["operations"] if "EnsureRule" in op]
if len(rules) != 1 or rules[0].get("action") != "Allow":
    raise SystemExit("issue #55 plan must contain exactly one allow")
bundle["plan"] = plan
with open(sys.argv[1], "w", encoding="utf-8") as target:
    json.dump(bundle, target, indent=2)
    target.write("\n")
PY
    vm_scp_to "$evidence/$name-bundle.json" "/tmp/issue55-$name-bundle.json"
}
# Apply, then prove a new SSH connection reaches the guest before confirming.
# Under a default deny that proves the allow is effective. Without the
# confirmation the deadline restores the table.
issue55_apply_and_probe() {
    local name=$1 reach=${2:-no} output transaction_id token
    output=$(apply_plan "/tmp/issue55-$name-bundle.json" 60 2>"$evidence/$name-apply-error.txt") \
        || die "Apply refused the issue #55 allow $name (see $name-apply-error.txt)"
    save_apply "$name-apply" "$output"
    transaction_id=$(APPLY_OUTPUT="$output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
    token=$(APPLY_OUTPUT="$output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["confirmation_token"])')
    vm_ssh_probe 20 2>"$evidence/$name-ssh-probe.txt" \
        || die "a new SSH connection did not pass the applied issue #55 allow $name"
    # Optionally the tcp/65436 listener must be reached through the allow
    # before confirming (without the confirmation the deadline rolls back).
    if [[ "$reach" == yes ]]; then
        issue55_expect_reachable "$name"
    fi
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
}
# Every further argument must appear in the refusal.
issue55_expect_refusal() {
    local name=$1 status=0 expected
    shift
    seam3_owned_table_snapshot "$evidence/$name-owned-before.json"
    apply_plan "/tmp/issue55-$name-bundle.json" 60 >"$evidence/$name-refusal.txt" 2>&1 \
        || status=$?
    [[ "$status" -ne 0 ]] || die "Apply accepted the issue #55 allow $name that must be refused"
    for expected in "$@"; do
        grep -F -- "$expected" "$evidence/$name-refusal.txt" >/dev/null \
            || die "issue #55 refusal of $name does not name: $expected"
    done
    seam3_owned_table_snapshot "$evidence/$name-owned-after.json"
    assert_same_json_ignoring_counters "$evidence/$name-owned-before.json" \
        "$evidence/$name-owned-after.json" \
        || die "the refused issue #55 allow $name changed the ManyFW table"
}
# Add or remove a QEMU user-network host forward to guest tcp/65436 through
# the run's QMP socket.
issue55_hostfwd() {
    local action=$1 port=$2 command
    if [[ "$action" == add ]]; then
        command="hostfwd_add net0 tcp:127.0.0.1:$port-:65436"
    else
        command="hostfwd_remove net0 tcp:127.0.0.1:$port"
    fi
    python3 - "$CURRENT_DIR/qmp.sock" "$command" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(sys.argv[1])
f = s.makefile("rwb", buffering=0)
json.loads(f.readline())
f.write(b'{"execute":"qmp_capabilities"}\r\n'); json.loads(f.readline())
f.write(json.dumps({"execute": "human-monitor-command",
                    "arguments": {"command-line": sys.argv[2]}}).encode() + b"\r\n")
while True:
    response = json.loads(f.readline())
    if "error" in response:
        raise SystemExit(response["error"])
    if "return" in response:
        text = response["return"].strip()
        # hostfwd_add prints nothing on success; hostfwd_remove confirms
        # with "host forwarding rule for ... removed". Anything else failed.
        if text and not (sys.argv[2].startswith("hostfwd_remove ")
                         and text.startswith("host forwarding rule for ")
                         and text.endswith(" removed")):
            raise SystemExit(f"QEMU refused {sys.argv[2]!r}: {response['return']!r}")
        break
PY
}
# Whether an HTTP request from the host reaches the guest listener within the
# given number of seconds.
# firewalld's default zone and zone public's settings, for comparison across
# a restart (`-zones-`), without the header line, whose active flag follows
# runtime interface bindings. The full listing and the active zones (Docker
# binds docker0 at runtime) are kept as evidence only.
issue55_firewalld_zones() {
    vm_ssh sudo bash -c 'firewall-cmd --get-default-zone && firewall-cmd --zone=public --list-all' \
        >"$evidence/issue55-firewalld-list-all-$1.txt" \
        || die "could not read firewalld's zones ($1)"
    sed 2d "$evidence/issue55-firewalld-list-all-$1.txt" >"$evidence/issue55-firewalld-zones-$1.txt"
    vm_ssh sudo firewall-cmd --get-active-zones >"$evidence/issue55-firewalld-active-zones-$1.txt" 2>&1 \
        || true
}
# Every probe's outcome (label, curl exit code and error) is appended to
# issue55-reachability.log, so a negative probe shows how it failed.
issue55_reachable() {
    local port=$1 seconds=$2 label=${3:-probe} rc=0 error
    error=$(curl --fail --silent --show-error --max-time "$seconds" \
        "http://127.0.0.1:$port/" 2>&1 >/dev/null) || rc=$?
    printf '%s port=%s max_time=%s exit=%s error=%s\n' "$label" "$port" "$seconds" "$rc" \
        "${error//$'\n'/ }" >>"$evidence/issue55-reachability.log"
    return "$rc"
}
# A negative probe: only a refused connection (curl exit 7) or a timeout (28)
# counts as the port being blocked. Reachable (0) dies with the given
# message; any other outcome (an HTTP error, 22, or a probe setup error) is
# inconclusive and dies too, so a broken probe is never read as a block.
issue55_expect_blocked() {
    local label=$1 seconds=$2 reachable_message=$3 rc=0
    issue55_reachable "$issue55_forward_port" "$seconds" "$label" || rc=$?
    case "$rc" in
        # The probe goes through QEMU's user-network hostfwd, which accepts
        # the host-side connection before it connects to the guest. A guest
        # drop therefore times out (28) and a guest reject closes the
        # accepted connection with no HTTP reply (52 empty reply, 56 reset);
        # 7 is a plain refusal. An HTTP error (22) proves the listener
        # answered, so it never counts as blocked. The caller has already
        # confirmed the listener is listening.
        7 | 28 | 52 | 56) return 0 ;;
        0) die "$reachable_message" ;;
        *) die "the tcp/65436 probe $label is inconclusive: curl exit $rc (see issue55-reachability.log); only a refused (7), timed-out (28), or closed-without-reply (52, 56) connection counts as blocked" ;;
    esac
}
# Whether the guest's tcp/65436 listener is still listening (its unit active
# and a listening socket): an unreachable port is attributed to a firewall
# only when it is.
issue55_listener_listening() {
    local label=$1
    vm_ssh sudo bash -c 'systemctl is-active --quiet mfw-issue55-listener.service && ss -Hltn "sport = :65436" | grep -q .' \
        && return 0
    vm_ssh sudo systemctl status mfw-issue55-listener.service --no-pager \
        >"$evidence/issue55-listener-status-$label.txt" 2>&1 || true
    return 1
}
# A guest listener on tcp/65436, reached from the host through a temporary
# QEMU user-network forward: the guest sees the connection from the SSH peer
# address, the source the allows name.
issue55_listener_start() {
    local listening=no
    issue55_listener_started=yes
    vm_ssh sudo systemd-run --unit=mfw-issue55-listener --property=Restart=no \
        /usr/bin/python3 -m http.server 65436 --bind 0.0.0.0 --directory /tmp >/dev/null
    issue55_forward_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
    issue55_hostfwd add "$issue55_forward_port"
    issue55_hostfwd_added=yes
    # The listener starts asynchronously; wait until it listens before the
    # first reachability probe, and record the guest's view on failure.
    for _ in $(seq 1 "$(scaled 20)"); do
        if vm_ssh sudo ss -Hltn 'sport = :65436' | grep -q .; then
            listening=yes
            break
        fi
        sleep 1
    done
    [[ "$listening" == yes ]] || {
        vm_ssh sudo systemctl status mfw-issue55-listener.service --no-pager \
            >"$evidence/issue55-listener-status.txt" 2>&1 || true
        die 'the issue #55 listener on tcp/65436 did not start'
    }
}
issue55_listener_stop() {
    issue55_hostfwd remove "$issue55_forward_port"
    issue55_hostfwd_added=no
    vm_ssh sudo systemctl stop mfw-issue55-listener.service
    issue55_listener_started=no
}
# Require the listener to be reached from the host (a few attempts), keeping
# the guest's ruleset and the client's error on failure.
issue55_expect_reachable() {
    local label=$1
    for _ in $(seq 1 5); do
        if issue55_reachable "$issue55_forward_port" 5 "$label"; then
            return 0
        fi
        sleep 1
    done
    vm_ssh sudo nft --json list ruleset >"$evidence/issue55-unreachable-$label-ruleset.json" 2>&1 || true
    curl --silent --show-error --max-time 5 "http://127.0.0.1:$issue55_forward_port/" \
        >"$evidence/issue55-unreachable-$label-curl.txt" 2>&1 || true
    die "the issue #55 listener on tcp/65436 is not reachable ($label)"
}
issue55_docker_scenarios() {
    current_stage=issue55_docker_published_allow_applies
    vm_ssh sudo docker info --format '{{.FirewallBackend.Driver}}' \
        >"$evidence/issue55-docker-firewall-backend.txt"
    grep -qx iptables "$evidence/issue55-docker-firewall-backend.txt" \
        || die 'issue #55 Docker scenarios require Docker in iptables mode'
    issue55_container_started=yes
    vm_ssh sudo docker run --detach --restart=no --name issue55-published \
        --publish 18081:8080 python:3.12-alpine python3 -m http.server 8080 \
        >"$evidence/issue55-container-id.txt"
    vm_ssh sudo iptables-save -t nat >"$evidence/issue55-docker-nat.rules"
    grep -E -- '--dport 18081 -j DNAT --to-destination [0-9.]+:8080' \
        "$evidence/issue55-docker-nat.rules" >/dev/null \
        || die 'Docker did not publish the issue #55 port through a DNAT rule'
    vm_ssh sudo iptables-save -t raw >"$evidence/issue55-docker-raw.rules"
    issue55_capture docker-iptables-published
    vm_ssh sudo nft --json list ruleset >"$evidence/issue55-docker-ruleset-before.json"
    vm_ssh sudo iptables-save >"$evidence/issue55-docker-before-v4.rules"

    # (a) An allow on another port applies and is effective.
    issue55_bundle issue55-docker-ssh 22 "$issue55_guest_address" -
    issue55_apply_and_probe issue55-docker-ssh
    vm_ssh sudo nft --json list ruleset >"$evidence/issue55-docker-ruleset-after.json"
    assert_foreign_rules_preserved "$evidence/issue55-docker-ruleset-before.json" \
        "$evidence/issue55-docker-ruleset-after.json" \
        || die 'the issue #55 allow changed foreign nftables state'
    vm_ssh sudo iptables-save >"$evidence/issue55-docker-after-v4.rules"
    compare_iptables_policy "$evidence/issue55-docker-before-v4.rules" \
        "$evidence/issue55-docker-after-v4.rules" \
        || die 'the issue #55 allow changed Docker iptables state'
    manager_coexistence issue55-docker-baseline
    mark issue55_docker_published_allow_applies Passed

    # The published port itself is translated to the container, away from
    # this host's INPUT: an allow for it is refused before mutation.
    current_stage=issue55_docker_published_port_allow_refused
    issue55_bundle issue55-docker-published 18081 "$issue55_guest_address" -
    issue55_expect_refusal issue55-docker-published 'translates the allowed traffic to'
    mark issue55_docker_published_port_allow_refused Passed

    # (b) The same kind of allow is refused when a foreign rule really drops
    # it. Once that rule is gone the allow applies, and under a ManyFW
    # default deny (the bundle allows tcp/22 and tcp/65436 from the SSH peer,
    # so SSH stays allowed) the listener is reached through it: the allow
    # itself admits the traffic.
    current_stage=issue55_foreign_drop_refuses_allow
    issue55_bundle issue55-foreign-drop 22,65436 "$issue55_guest_address" -
    issue55_listener_start
    issue55_expect_reachable before-foreign-drop
    issue55_foreign_table_added=yes
    vm_ssh sudo /usr/sbin/nft -f - <<'NFT'
add table inet issue55_foreign
add chain inet issue55_foreign input { type filter hook input priority 0; policy accept; }
add rule inet issue55_foreign input tcp dport 65436 drop
NFT
    issue55_capture foreign-input-drop
    # The foreign rule really drops it (the listener still listening).
    issue55_listener_listening foreign-drop \
        || die 'the tcp/65436 listener is not listening; its unreachability would not be the foreign drop'
    issue55_expect_blocked foreign-drop-negative 3 \
        'tcp/65436 is still reachable through the foreign drop'
    issue55_expect_refusal issue55-foreign-drop \
        'conflicts with foreign rule table issue55_foreign chain input hook Input priority 0'
    vm_ssh sudo /usr/sbin/nft delete table inet issue55_foreign
    issue55_foreign_table_added=no
    issue55_apply_and_probe issue55-foreign-drop yes
    issue55_listener_stop
    manager_coexistence issue55-foreign-baseline
    mark issue55_foreign_drop_refuses_allow Passed

    vm_ssh sudo docker rm --force issue55-published >/dev/null
    issue55_container_started=no
}
if stage_selected issue55-docker; then
issue55_docker_scenarios
fi

if stage_selected concurrent-external; then
# External manager mutation during the confirmation window must be preserved,
# and must not stop the rollback: ManyFW restores only its own table. Only a
# change to the ManyFW table itself refuses; after it is undone, the operator
# retry restores the checkpoint.
vm_ssh sudo nft --json list table inet manyfw \
    >"$evidence/concurrent-manager-checkpoint-before.json"
concurrent_manager_output=$(apply_plan /tmp/issue24-plan-v4.json 8)
save_apply concurrent-manager-apply "$concurrent_manager_output"
manager_id=$(APPLY_OUTPUT="$concurrent_manager_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
vm_ssh sudo nft -f - <<'NFT'
add table inet issue24_external
add chain inet issue24_external input { type filter hook input priority -200; policy accept; }
NFT
vm_ssh sudo nft --json list table inet issue24_external \
    >"$evidence/concurrent-manager-foreign-before-rollback.json"
wait_state rolled_back "$(scaled 25)" "$manager_id" >/dev/null \
    || die 'a foreign change during the window stopped the owned-scope rollback'
vm_ssh sudo nft --json list table inet manyfw \
    >"$evidence/concurrent-manager-checkpoint-after.json"
assert_same_json_ignoring_counters \
    "$evidence/concurrent-manager-checkpoint-before.json" \
    "$evidence/concurrent-manager-checkpoint-after.json" \
    || die 'owned-scope rollback did not exactly restore the ManyFW checkpoint'
vm_ssh sudo nft --json list table inet issue24_external \
    >"$evidence/concurrent-manager-foreign-after-rollback.json"
assert_same_json_ignoring_counters \
    "$evidence/concurrent-manager-foreign-before-rollback.json" \
    "$evidence/concurrent-manager-foreign-after-rollback.json" \
    || die 'owned-scope rollback changed the external manager table'
vm_ssh sudo nft delete table inet issue24_external

# A change to the ManyFW table itself during the window refuses the rollback
# and leaves that table as found.
tamper_output=$(apply_plan /tmp/issue24-plan-v4.json 8)
save_apply owned-tamper-apply "$tamper_output"
tamper_id=$(APPLY_OUTPUT="$tamper_output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
vm_ssh sudo nft add rule inet manyfw input tcp dport 65111 drop comment issue24-owned-tamper
for _ in $(seq 1 "$(scaled 25)"); do
    tamper_state=$(seam3_transaction_state "$tamper_id")
    [[ "$tamper_state" == rollback_failure || "$tamper_state" == rolled_back ]] && break
    sleep 1
done
[[ "$tamper_state" == rollback_failure ]] \
    || die "a changed ManyFW table did not refuse the rollback: $tamper_state"
vm_ssh sudo nft --json list table inet manyfw >"$evidence/owned-tamper-at-refusal.json"
grep -F issue24-owned-tamper "$evidence/owned-tamper-at-refusal.json" >/dev/null \
    || die 'refused rollback changed the tampered ManyFW table'
tamper_handle=$(python3 - "$evidence/owned-tamper-at-refusal.json" <<'PY'
import json, sys
for entry in json.load(open(sys.argv[1], encoding="utf-8"))["nftables"]:
    rule = entry.get("rule")
    if rule and rule.get("comment") == "issue24-owned-tamper":
        print(rule["handle"])
        break
else:
    raise SystemExit("tamper rule not found")
PY
)
# Stop the worker first: its throttled retry would otherwise restore the
# table as soon as the change is undone, and the explicit retry below would
# only find the work done. With it stopped, success proves the operator path.
vm_ssh sudo systemctl stop manyfw-recovery.service
vm_ssh sudo nft delete rule inet manyfw input handle "$tamper_handle"
tamper_state=$(seam3_transaction_state "$tamper_id")
[[ "$tamper_state" == rollback_failure ]] \
    || die "the stopped worker resolved the tampered transaction before the operator retry: $tamper_state"
vm_ssh sudo manyfw recover --rollback "$tamper_id" >"$evidence/owned-tamper-recovery-retry.json"
wait_state rolled_back 10 "$tamper_id" >/dev/null
vm_ssh sudo systemctl start manyfw-recovery.service
vm_ssh sudo systemctl is-active --quiet manyfw-recovery.service \
    || die 'recovery worker did not restart after the operator retry'
vm_ssh sudo nft --json list table inet manyfw >"$evidence/owned-tamper-checkpoint-after.json"
assert_same_json_ignoring_counters \
    "$evidence/concurrent-manager-checkpoint-before.json" \
    "$evidence/owned-tamper-checkpoint-after.json" \
    || die 'operator retry after undoing the owned change did not restore the checkpoint'
mark concurrent_external_manager_divergence Passed
fi

# Readable iptables-legacy rules are foreign state that ManyFW analyses. A
# legacy drop on a disjoint port cannot conflict with an allow for 65434, so
# Apply must succeed and confirm without changing legacy state. Afterwards the
# test-owned rule and any legacy table it registered are removed again.
legacy_readable_nonconflicting_apply() {
    local name=legacy-readable-nonconflicting output status=0 transaction_id token
    local legacy_tables_before
    current_stage=legacy_readable_nonconflicting_apply
    vm_ssh sudo bash -c 'command -v iptables-legacy && command -v iptables-legacy-save && command -v modprobe' \
        >"$evidence/$name-tools.txt" \
        || die 'iptables-legacy tools are unavailable in the disposable guest'
    vm_ssh sudo bash -c 'cat /proc/net/ip_tables_names 2>/dev/null || true' \
        >"$evidence/$name-legacy-tables-before.txt"
    legacy_tables_before=$(cat "$evidence/$name-legacy-tables-before.txt")
    vm_ssh sudo iptables-legacy-save >"$evidence/$name-legacy-before.rules"
    legacy_rule_inserted=yes
    vm_ssh sudo iptables-legacy -w -I INPUT 1 -p tcp --dport 65499 -j DROP
    vm_ssh sudo iptables-legacy-save >"$evidence/$name-legacy-active.rules"
    issue55_capture legacy-active
    grep -Fx -- '-A INPUT -p tcp -m tcp --dport 65499 -j DROP' \
        "$evidence/$name-legacy-active.rules" >/dev/null \
        || die 'test-owned iptables-legacy rule is not readable through iptables-legacy-save'
    python3 - "$evidence/plan-input-v4.json" "$evidence/$name-input.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
rules = data["policy"]["rules"]
if len(rules) != 1 or rules[0]["action"] != "Deny":
    raise SystemExit("unexpected INPUT fixture shape")
rules[0]["action"] = "Allow"
with open(sys.argv[2], "w", encoding="utf-8") as target:
    json.dump(data, target, indent=2)
    target.write("\n")
PY
    vm_scp_to "$evidence/$name-input.json" "/tmp/issue24-$name-input.json"
    vm_ssh sudo manyfw plan --diagnostic-input "/tmp/issue24-$name-input.json" \
        >"$evidence/$name-plan.json"
    python3 - "$evidence/bundle-v4.json" "$evidence/$name-input.json" \
        "$evidence/$name-plan.json" "$evidence/$name-bundle.json" <<'PY'
import json, sys
bundle = json.load(open(sys.argv[1], encoding="utf-8"))
bundle["input"] = json.load(open(sys.argv[2], encoding="utf-8"))
plan = json.load(open(sys.argv[3], encoding="utf-8"))["plan"]
if plan.get("applicability") != "Applicable":
    raise SystemExit(f"legacy allow plan is not applicable: {plan.get('applicability')}")
rules = [op["EnsureRule"] for op in plan["operations"] if "EnsureRule" in op]
if len(rules) != 1 or rules[0].get("action") != "Allow":
    raise SystemExit("legacy scenario plan must contain exactly one allow rule")
bundle["plan"] = plan
with open(sys.argv[4], "w", encoding="utf-8") as target:
    json.dump(bundle, target, indent=2)
    target.write("\n")
PY
    vm_scp_to "$evidence/$name-bundle.json" "/tmp/issue24-$name-bundle.json"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-before.json"
    output=$(apply_plan "/tmp/issue24-$name-bundle.json" 60 2>"$evidence/$name-apply-error.txt") \
        || status=$?
    [[ "$status" -eq 0 ]] \
        || die "Apply refused with readable non-conflicting iptables-legacy rules (see $name-apply-error.txt)"
    save_apply "$name-apply" "$output"
    transaction_id=$(APPLY_OUTPUT="$output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["transaction_id"])')
    token=$(APPLY_OUTPUT="$output" python3 -c 'import json,os; print(json.loads(os.environ["APPLY_OUTPUT"])["confirmation_token"])')
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    vm_ssh sudo iptables-legacy-save >"$evidence/$name-legacy-after.rules"
    compare_iptables_policy "$evidence/$name-legacy-active.rules" "$evidence/$name-legacy-after.rules" \
        || die 'ManyFW Apply changed iptables-legacy state'
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-after.json"
    assert_foreign_rules_preserved "$evidence/$name-ruleset-before.json" \
        "$evidence/$name-ruleset-after.json" \
        || die 'Apply with readable legacy rules changed foreign nftables state'
    vm_ssh sudo iptables-legacy -w -D INPUT -p tcp --dport 65499 -j DROP
    legacy_rule_inserted=no
    # Unload only legacy tables absent before this scenario. A table that was
    # already registered must instead return to its exact earlier content.
    vm_ssh sudo bash -c '
        set -euo pipefail
        for table in $(cat /proc/net/ip_tables_names 2>/dev/null || true); do
            if grep -qx -- "$table" <<<"$1"; then continue; fi
            printf "unloading legacy table module iptable_%s\n" "$table"
            modprobe -r "iptable_$table"
        done
    ' _ "$legacy_tables_before" >"$evidence/$name-legacy-cleanup.txt" 2>&1 \
        || die "could not unload legacy tables registered by this scenario (see $name-legacy-cleanup.txt)"
    vm_ssh sudo bash -c 'cat /proc/net/ip_tables_names 2>/dev/null || true' \
        >"$evidence/$name-legacy-tables-after.txt"
    python3 - "$evidence/$name-legacy-tables-before.txt" "$evidence/$name-legacy-tables-after.txt" <<'PY' \
        || die 'kernel iptables-legacy tables were not returned to their pre-scenario set'
import pathlib, sys
before, after = (set(pathlib.Path(p).read_text().split()) for p in sys.argv[1:3])
raise SystemExit(0 if before == after else f"before={sorted(before)} after={sorted(after)}")
PY
    vm_ssh sudo iptables-legacy-save >"$evidence/$name-legacy-after-cleanup.rules"
    compare_iptables_policy "$evidence/$name-legacy-before.rules" \
        "$evidence/$name-legacy-after-cleanup.rules" \
        || die 'iptables-legacy state was not restored after removing the test rule'
    mark legacy_readable_nonconflicting_apply Passed
}
if stage_selected legacy-readable; then
legacy_readable_nonconflicting_apply
fi

# After a manager reload the ManyFW-owned table must be unchanged and its
# source-scoped deny must still decide: 127.0.0.1 is silently dropped while
# 127.0.0.2 (outside the deny, accepted by the manager on lo) reaches the same
# listener. curl exit 28 is the only accepted drop outcome.
loopback_verdicts() {
    local name=$1 planned_status=0 outside_status=0
    vm_ssh sudo curl --fail --silent --max-time 2 --interface 127.0.0.1 \
        http://127.0.0.1:65434/ >/dev/null 2>&1 || planned_status=$?
    vm_ssh sudo curl --fail --silent --max-time "$(scaled 5)" --interface 127.0.0.2 \
        http://127.0.0.1:65434/ >/dev/null 2>&1 || outside_status=$?
    printf 'planned_source=127.0.0.1 curl_status=%s expected=28\noutside_source=127.0.0.2 curl_status=%s expected=0\n' \
        "$planned_status" "$outside_status" >"$evidence/$name.txt"
    [[ "$planned_status" -eq 28 && "$outside_status" -eq 0 ]]
}
reload_listener_start() {
    vm_ssh sudo systemd-run --unit=mfw-issue24-reload-listener --property=Restart=no \
        /usr/bin/python3 -m http.server 65434 --bind 127.0.0.1 --directory /tmp
    for _ in $(seq 1 "$(scaled 20)"); do
        if vm_ssh sudo curl --fail --silent --max-time 2 --interface 127.0.0.2 \
            http://127.0.0.1:65434/ >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    return 1
}
manager_reload_preserves() {
    local name=$1
    shift
    current_stage="${name}_reload_preserves_manyfw"
    seam3_owned_table_snapshot "$evidence/$name-reload-owned-before.json"
    seam3_owned_table_mentions "$evidence/$name-reload-owned-before.json" 65434 \
        || die "confirmed ManyFW deny is missing before $name reload"
    loopback_verdicts "$name-verdicts-before-reload" \
        || die "ManyFW deny verdict did not hold before $name reload"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-reload-ruleset-before.json"
    vm_ssh sudo "$@" >"$evidence/$name-reload-output.txt" 2>&1
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-reload-ruleset-after.json"
    seam3_owned_table_snapshot "$evidence/$name-reload-owned-after.json"
    assert_same_json_ignoring_counters "$evidence/$name-reload-owned-before.json" \
        "$evidence/$name-reload-owned-after.json" \
        || die "$name reload changed the ManyFW-owned table"
    loopback_verdicts "$name-verdicts-after-reload" \
        || die "ManyFW deny verdict did not survive $name reload"
    mark "${name}_reload_preserves_manyfw" Passed
}

if stage_selected managers; then
# Real manager installations add foreign input-hook ownership. Supported rules
# must apply and confirm without changing foreign state. This checks ownership
# coexistence only, not vendor packet-path compatibility or reachability.
vm_apt update
# Set before installation: even a partial install may start a test-owned manager.
firewall_manager_test_started=yes
vm_apt install --no-upgrade -y ufw firewalld
# Installing firewalld starts it; stop it so the UFW phase (and its captured
# ruleset) has UFW alone. The firewalld phase below enables it again.
vm_ssh sudo systemctl disable --now firewalld
vm_ssh sudo nft list table inet firewalld >/dev/null 2>&1 \
    && die 'firewalld left its table behind after being stopped for the UFW phase'
vm_ssh sudo ufw allow 22/tcp
vm_ssh sudo ufw --force enable
# (c) Issue #55: UFW over iptables-nft owns INPUT with a drop policy. An allow
# UFW also permits (tcp/22) applies and is effective; one UFW drops is refused.
current_stage=issue55_ufw_permitted_allow_applies
vm_ssh sudo iptables-save >"$evidence/issue55-ufw-v4.rules"
issue55_capture ufw-with-docker-iptables
issue55_bundle issue55-ufw-ssh 22 "$issue55_guest_address" -
issue55_apply_and_probe issue55-ufw-ssh
mark issue55_ufw_permitted_allow_applies Passed
current_stage=issue55_ufw_dropped_allow_refused
issue55_bundle issue55-ufw-dropped 65436 "$issue55_guest_address" -
issue55_expect_refusal issue55-ufw-dropped \
    'conflicts with foreign drop policy table filter chain INPUT hook Input priority 0'
mark issue55_ufw_dropped_allow_refused Passed
manager_coexistence ufw
reload_listener_start || die 'reload test listener did not become ready'
manager_reload_preserves ufw ufw reload
vm_ssh sudo ufw --force disable
vm_ssh sudo firewall-offline-cmd --zone=public --add-service=ssh
vm_ssh sudo systemctl enable --now firewalld
# Issue #55: firewalld (nftables backend, zone public with ssh) owns INPUT
# with a final reject. An allow it rejects (tcp/65436) is refused before
# mutation; one it permits (tcp/22) applies and is effective.
issue55_capture firewalld-with-docker-iptables
# Issue #63: the reject is shown with a positive control in the same guest
# state. No issue #55 default-deny bundle is applied yet, so the ManyFW
# table holds the default-allow coexistence plan: with firewalld stopped
# tcp/65436 from the SSH peer is reachable, and once firewalld runs again
# only firewalld can block it. The refusal mutates nothing, so it is checked
# in that same state, before the permitted allow below applies.
current_stage=issue55_firewalld_dropped_allow_refused
issue55_listener_start
issue55_firewalld_zones before-stop
vm_ssh sudo systemctl stop firewalld
vm_ssh sudo nft list table inet firewalld >/dev/null 2>&1 \
    && die 'firewalld left its table behind after being stopped for the positive control'
issue55_expect_reachable firewalld-stopped
vm_ssh sudo systemctl start firewalld
firewalld_running=no
for _ in $(seq 1 "$(scaled 20)"); do
    if vm_ssh sudo firewall-cmd --state >/dev/null 2>&1 \
        && vm_ssh sudo nft list table inet firewalld >/dev/null 2>&1; then
        firewalld_running=yes
        break
    fi
    sleep 1
done
[[ "$firewalld_running" == yes ]] || die 'firewalld did not run again after the positive control'
# The restart reloads the permanent configuration the following scenarios
# use: the default zone and zone public (with ssh) must be unchanged.
issue55_firewalld_zones after-start
cmp -s "$evidence/issue55-firewalld-zones-before-stop.txt" \
    "$evidence/issue55-firewalld-zones-after-start.txt" \
    || die 'restarting firewalld changed its default zone or zone public'
grep -Eq '^[[:space:]]*services:.*(^|[[:space:]])ssh([[:space:]]|$)' \
    "$evidence/issue55-firewalld-zones-after-start.txt" \
    || die 'zone public lost the ssh service across the firewalld restart'
# The listener still listens after the restart, so an unreachable port is
# firewalld's doing.
issue55_listener_listening firewalld-started \
    || die 'the tcp/65436 listener stopped listening across the firewalld restart'
issue55_expect_blocked firewalld-started-negative 3 \
    'tcp/65436 is reachable although firewalld does not permit it'
issue55_bundle issue55-firewalld-dropped 65436 "$issue55_guest_address" -
# The refusal names the firewalld table on the input hook at firewalld's
# priority (filter + 10) as a possible conflict; the chain and handle vary
# with the firewalld version.
issue55_expect_refusal issue55-firewalld-dropped \
    'allow rule issue55-allow may conflict with foreign rule table firewalld chain ' \
    ' hook Input priority 10 handle ' \
    'the foreign rule cannot be fully analyzed, so resolve it in its owning tool before applying'
issue55_listener_stop
mark issue55_firewalld_dropped_allow_refused Passed
current_stage=issue55_firewalld_permitted_allow_applies
issue55_bundle issue55-firewalld-ssh 22 "$issue55_guest_address" -
issue55_apply_and_probe issue55-firewalld-ssh
mark issue55_firewalld_permitted_allow_applies Passed
manager_coexistence firewalld
manager_reload_preserves firewalld firewall-cmd --reload
vm_ssh sudo systemctl disable --now firewalld
vm_ssh sudo systemctl stop mfw-issue24-reload-listener.service
mark ufw_coexistence Passed
mark firewalld_coexistence Passed
fi

# Observed Apply (#65 stage 6): `plan -f POLICY --observe` and `apply -f POLICY`
# take a policy file and observe the host themselves. A bare host first (Docker
# disabled and the guest rebooted, so the ruleset is empty: each scenario
# establishes and asserts that), then the dry run on the policy that was
# confirmed there, then Docker in iptables mode (the native mode is the
# `native-observed-apply` stage of Docker's native bracket).
if stage_selected observed-apply; then
observed_plan_bare_host_scenario
mark observed_plan_bare_host_hooks_absent Passed
observed_apply_bare_host_scenario
mark observed_apply_bare_host_confirm_and_rollback Passed
observed_plan_dry_run_scenario
mark observed_plan_dry_run_is_read_only Passed
observed_apply_docker_scenario iptables
mark observed_apply_docker_published_allow_iptables Passed
fi

# Tailscale requires authorized tailnet credentials and peer access not present
# in this isolated guest. Never infer absence from observation; record the
# explicit compatibility skip separately from mandatory generic Linux recovery.
mark tailscale_interoperability NotApplicable
printf '%s\n' 'NotApplicable: specialized Tailscale interoperability deferred to docs/specs/issue-24-linux-enforcement.md; not a generic Linux recovery requirement.' \
    >"$evidence/tailscale-skip.txt"

# Capture exactly what the production adapter submitted to the real nft tool.
# The in-guest shim rejects global/table flushes before the real invocation.
vm_ssh sudo cat /var/log/manyfw-issue24/production-batches.log >"$evidence/production-nft-batches.txt"
[[ -s "$evidence/production-nft-batches.txt" ]] \
    || die 'production nft batch evidence is missing or empty'
python3 "$KVM_DIR/evidence/validate-production-nft-batches.py" \
    "$evidence/production-nft-batches.txt" \
    || die 'production nft batch evidence is malformed, contains a flush, or has no ManyFW transaction'
# A shard that observes the host archived the `nft --check` batches of the
# capability probe (CHECK-PROBE) and of the dry run's change (CHECK-OWNED), as
# the shim tagged them, and the validator accepted each against its grammar.
if shard_owns observed_plan_bare_host_hooks_absent; then
    for check_kind in probe owned; do
        check_batches=$(python3 -I "$KVM_DIR/lib/observed-plan.py" check-count "$check_kind" \
            "$evidence/production-nft-batches.txt") \
            || die "the nft batch archive could not be searched for $check_kind check-only batches"
        printf '%s\n' "$check_batches" >"$evidence/check-$check_kind-batches.count"
        [[ "$check_batches" =~ ^[1-9][0-9]*$ ]] \
            || die "the observed-apply evidence holds no CHECK-${check_kind^^} nft batch"
    done
fi
mark no_global_or_table_flush Passed

printf 'Issue #24 production recovery evidence: %s\n' "$evidence"
{
    printf 'run_id=%s\n' "$run_id"
    printf 'recovery_shard=%s\n' "$recovery_shard"
    printf 'candidate_commit=%s\n' "$candidate_commit"
    printf 'candidate_worktree_sha256=%s\n' "$candidate_worktree_digest"
    printf 'binary_sha256=%s\n' "$binary_sha256"
    printf 'guest=%s\n' "$guest_os"
} >"$evidence/metadata.txt"
cat >"$evidence/README.md" <<EOF
# Issue #24 Milestone B production recovery evidence

- Guest: ${guest_os}
- Harness run: ${run_id}
- Candidate commit: ${candidate_commit}
- Candidate worktree digest: ${candidate_worktree_digest}
- Release CLI SHA-256: ${binary_sha256}
- Scenario results: [status.tsv](status.tsv)
- Machine release gate: [issue24-release-gate.json](issue24-release-gate.json)

The harness verified its QEMU process, loopback-only SSH endpoint, KVM guest
identity, and run marker before installing the CLI. Firewall mutation and fault
injection occurred only in that disposable guest. Logs omit confirmation-token
values; the recovery arm and nft batch records are sanitized and contain no
credentials. The test-only nft wrapper forwards ordinary commands to the real
guest \`/usr/sbin/nft\`, and refuses any whole-table or ruleset flush.

Docker iptables, UFW/firewalld ownership coexistence, IPv4/IPv6 loopback, ManyFW concurrency,
external-manager divergence, interrupted CLI recovery, corrupt checkpoint,
arm identity/missing-arm recovery, orphan/corrupt-store refusal, wall-clock
rollback, wrong/expired-token refusal, reboot during Applying/Verifying/
confirmation and before apply, exact non-empty checkpoint restoration across
reboot, Docker-owned state preservation,
firewall-induced SSH loss, and rollback retry are
validated only for this guest image and recorded package
versions. Docker native nftables is marked per actual daemon support. Tailscale
is separately \`NotApplicable\`, with its specialized contract deferred to
\`docs/specs/issue-24-linux-enforcement.md\`. Manager state preservation does not
prove vendor packet-path compatibility or reachability. This recovery suite
reports \`recovery_eligible\` only; \`release_eligible\` remains false until the
separately mandatory generic Linux packet suite and aggregate acceptance gate
are evaluated. This evidence alone is **not enforcement release approval**.
No production host deployment or mutation was performed.

Seam 3 FORWARD recovery (nftables-by-default spec) adds, for a bound Docker
FORWARD drop: deadline rollback in native nftables and iptables Docker modes
with the published port reachable again; CLI SIGKILL after the batch; exact
reboot restoration of a checkpoint containing the forward chain; container
recreation during confirmation (expected retained rollback_failure from
whole-ruleset divergence, then remediation and \`manyfw recover --rollback\`);
and \`manyfw forward-check\` in_sync/drifted/in_sync in both modes. Rollback
timeliness is measured in the guest from /proc/uptime against the persisted
monotonic deadline with a fixed, unscaled 10-second margin
(\`lib/rollback-timeliness.py\`); MANYFW_KVM_TIME_SCALE never widens it. UFW
and firewalld reloads must leave the owned table and its deny verdict intact,
and readable non-conflicting iptables-legacy rules must not block Apply.

The nftables backend commits each supported batch atomically; a partial
in-kernel nftables transaction is not representable in this scope. The harness
tests a truncated transaction input (which must leave no partial kernel state),
an ambiguous post-commit apply failure with strict plan verification, and both
pre-commit and ambiguous post-commit rollback errors followed by retry. The
earlier fixture gate covers test-fixture partial rollback behavior, not
production backend partial execution.
EOF
harness_body_completed=yes
