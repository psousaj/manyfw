#!/usr/bin/env python3
"""Shard plan of the production recovery suite: the single source of truth.

`suites/production-recovery.sh` is one ordered sequence of *stages*. In CI it is
split into shards that run in parallel, each on its own fresh disposable guest.
A shard runs a subset of the stages, in the suite's own order, and owns the
scenario marks those stages emit. Three consumers read this file, so none of
them can drift from the others:

* the suite (`stages` / `scenarios`): which stages a guest runs and which marks
  its release gate reports;
* `compatibility.yml` (`matrix`): one CI job and one evidence artifact per shard;
* `evidence/issue24-acceptance.py`: the evidence of every shard is required, and
  the owned marks of all shards must add up to the complete recovery contract.

The stage names are the `stage_selected <name>` guards of the suite, in the
order the suite runs them. `shard-baseline` is not a scenario: every shard that
does not start with the suite's own `baseline` stage first applies and confirms
the same v1 baseline plan the earlier scenarios leave in place in the
monolithic run ("the confirmed v1 baseline" several scenarios restore).

Run with `python3 -B production_recovery_shards.py names|stages|scenarios|matrix`.
"""
import importlib.util
import json
import pathlib
import sys

ALL = "all"
SUITE = "production-recovery"

# Every stage of the suite, in the order the suite runs them. `all` (the
# unsharded run, the default for local runs) runs every stage but the
# per-shard baseline, which the `baseline` stage makes unnecessary.
STAGES = (
    "shard-baseline",
    "baseline",
    "docker-iptables",
    "nonempty-reboot",
    "native-mode",
    "native-packets",
    "native-timeout",
    "native-cli-kill",
    "native-churn",
    "native-drift",
    "native-reboot-restore",
    "native-v2-forward",
    "native-observed-apply",
    "iptables-ip-change",
    "iptables-timeout",
    "iptables-drift",
    "iptables-v2-forward",
    "v2-output",
    "v2-nat",
    "v2-docker-source",
    "issue55-docker",
    "concurrent-external",
    "legacy-readable",
    "managers",
    "observed-apply",
)

# `native-mode` brackets the stages of Docker's native nftables mode: it
# configures the daemon, the forwarding sysctls and the temporary FORWARD
# baseline before them and restores all of it after them. A shard that runs
# any other `native-*` stage must run the bracket.
NATIVE_MODE = "native-mode"
NATIVE_STAGES = frozenset(stage for stage in STAGES
                          if stage.startswith("native-") and stage != NATIVE_MODE)

# Scenario marks every shard emits itself: each guest's own nft batch log is
# validated, so the union requires it from every shard rather than from one.
COMMON = ("no_global_or_table_flush",)

# Balanced by the measured durations of KVM run 48314833973 (production-recovery
# 36.6 min as one job; per-shard scenario time in the comments is that run's).
SHARDS = {
    # ~7.2 min: issue #24 baseline recovery, reboots, SSH loss, wall clock.
    "core": {
        "stages": ("baseline", "nonempty-reboot"),
        "scenarios": (
            "reboot_before_apply", "partial_apply", "ambiguous_apply_commit_recovered",
            "cli_kill_after_batch", "cli_kill_before_commit_kills_submitter",
            "ssh_loss_and_recovery", "rollback_failure_and_retry",
            "ambiguous_rollback_commit_retry", "corrupt_checkpoint_refusal_and_retry",
            "recovery_arm_mismatch_fails_closed", "recovery_arm_missing_fails_closed",
            "orphaned_arm_blocks_new_apply", "corrupt_transaction_store_blocks_apply",
            "wrong_token_refused", "expired_token_refused", "supervisor_loss_and_restart",
            "timeout_automatic_recovery", "wall_clock_rollback_monotonic_recovery",
            "reboot_during_applying", "reboot_during_verifying", "reboot_pending_apply",
            "reboot_during_confirmation", "successful_confirmation",
            "concurrent_manyfw_transaction", "ipv6_real_loopback", "ipv4_real_loopback",
            "reboot_restores_nonempty_checkpoint",
        ),
    },
    # ~7.4 min: native-mode packets and IP change, the nftables timeout
    # rollback and CLI kill, then the iptables timeout rollback. Both timeout
    # rollbacks run here because `rollback_timeliness` states that both
    # passed the guest-clock bound.
    "docker-forward-rollback": {
        "stages": (
            "shard-baseline", "native-mode", "native-packets", "native-timeout",
            "native-cli-kill", "iptables-timeout",
        ),
        "scenarios": (
            "docker_forward_drop_native_nftables", "docker_forward_ip_change_nftables",
            "docker_forward_timeout_rollback_nftables",
            "docker_forward_cli_kill_rollback_nftables", "docker_forward_cli_kill_rollback",
            "docker_native_nftables", "docker_forward_timeout_rollback_iptables",
            "docker_forward_timeout_rollback", "rollback_timeliness",
        ),
    },
    # ~7.4 min: the Docker iptables baseline, then churn, drift, reboot restore
    # and the v2 FORWARD scenarios in both Docker modes.
    "docker-forward-recovery": {
        "stages": (
            "shard-baseline", "docker-iptables", "native-mode", "native-churn",
            "native-drift", "native-reboot-restore", "native-v2-forward",
            "iptables-ip-change", "iptables-drift", "iptables-v2-forward",
        ),
        "scenarios": (
            "docker_iptables", "docker_forward_drop_iptables",
            "docker_forward_container_churn_nftables", "docker_forward_container_churn",
            "forward_check_detects_drift_nftables", "docker_forward_reboot_restore_nftables",
            "docker_forward_reboot_restore", "v2_forward_default_docker_allow_nftables",
            "v2_forward_default_rollback_nftables",
            "v2_forward_default_reboot_restore_nftables", "v2_wildcard_docker_allow_nftables",
            "docker_forward_ip_change_iptables", "docker_container_ip_change",
            "docker_forward_ip_change", "forward_check_detects_drift_iptables",
            "forward_check_detects_drift", "v2_forward_default_docker_allow_iptables",
            "v2_forward_default_rollback_iptables",
            "v2_forward_default_reboot_restore_iptables", "v2_wildcard_docker_allow_iptables",
        ),
    },
    # ~6.3 min: schema v2 OUTPUT and NAT, issue #55 conflict analysis, manager
    # divergence, iptables-legacy, and UFW/firewalld coexistence.
    "v2-output-nat-coexistence": {
        "stages": (
            "shard-baseline", "v2-output", "v2-nat", "issue55-docker",
            "concurrent-external", "legacy-readable", "managers",
        ),
        "scenarios": (
            "v2_output_deny_with_warning", "v2_output_timeout_rollback",
            "v2_output_checkpoint_rollback", "v2_nat_refuses_docker_publish_collision",
            "v2_nat_refuses_foreign_dnat_collision", "v2_nat_timeout_rollback",
            "v2_nat_dnat_redirect_masquerade", "v2_nat_first_mapping_wins",
            "v2_nat_checkpoint_rollback", "issue55_docker_published_allow_applies",
            "issue55_docker_published_port_allow_refused", "issue55_foreign_drop_refuses_allow",
            "concurrent_external_manager_divergence", "legacy_readable_nonconflicting_apply",
            "issue55_ufw_permitted_allow_applies", "issue55_ufw_dropped_allow_refused",
            "ufw_reload_preserves_manyfw", "issue55_firewalld_dropped_allow_refused",
            "issue55_firewalld_permitted_allow_applies", "firewalld_reload_preserves_manyfw",
            "ufw_coexistence", "firewalld_coexistence",
        ),
    },
    # ~7.4 min: schema v2 docker: sources and docker-sync (daemon, service stop
    # and kill expiry waits, the minute-long healthy-watcher probe).
    "v2-docker-source": {
        "stages": ("shard-baseline", "v2-docker-source"),
        "scenarios": (
            "v2_docker_source_timeout_rollback", "v2_docker_source_allow_and_deny",
            "v2_docker_source_recreate_readdress_reuse",
            "v2_docker_source_daemon_stop_expires", "v2_docker_source_service_stop_expires",
            "v2_docker_source_service_kill_expires",
            "v2_docker_source_healthy_watcher_continuous", "v2_docker_source_never_deletes",
            "v2_docker_source_namespace_chain_withheld",
            "v2_docker_source_checkpoint_rollback",
        ),
    },
    # ~6 min: observed Apply (#65 stage 6), where the product observes the host
    # itself (`plan -f POLICY --observe`, `apply -f POLICY`). It starts from a
    # fresh guest with no baseline plan: the bare-host scenarios need an empty
    # ruleset, which they establish and assert themselves (Docker disabled and
    # the guest rebooted). Its nftables scenario is the `native-observed-apply`
    # stage of Docker's native bracket (`native-mode`), which runs first.
    "observed-apply": {
        "stages": ("native-mode", "native-observed-apply", "observed-apply"),
        "scenarios": (
            "observed_apply_docker_published_allow_nftables",
            "observed_plan_bare_host_hooks_absent",
            "observed_apply_bare_host_confirm_and_rollback",
            "observed_plan_dry_run_is_read_only",
            "observed_apply_docker_published_allow_iptables",
        ),
    },
}


def shard_names():
    return list(SHARDS)


def all_scenarios():
    """Every mark the complete contract requires, whichever shard owns it."""
    seen = []
    for plan in SHARDS.values():
        seen.extend(plan["scenarios"])
    seen.extend(COMMON)
    return seen


def stages(shard):
    if shard == ALL:
        return [stage for stage in STAGES if stage != "shard-baseline"]
    return list(SHARDS[shard]["stages"])


def scenarios(shard):
    """The marks a guest running `shard` owns, `COMMON` included."""
    if shard == ALL:
        return all_scenarios()
    return list(SHARDS[shard]["scenarios"]) + list(COMMON)


def vps_host_plan():
    """The shard plan of the VPS host suite (lib/vps_host_shards.py)."""
    path = pathlib.Path(__file__).resolve().with_name("vps_host_shards.py")
    spec = importlib.util.spec_from_file_location("vps_host_shards", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def matrix(requested):
    """The CI job matrix for the requested KVM suites: one entry per suite, but
    one per shard for the production recovery and VPS host suites."""
    vps = vps_host_plan()
    jobs = []
    for suite in sorted(set(requested)):
        if suite == SUITE:
            jobs.extend({"job": f"{SUITE}-{shard}", "suite": SUITE, "shard": shard}
                        for shard in sorted(SHARDS))
        elif suite == vps.SUITE:
            jobs.extend(vps.matrix_jobs())
        else:
            jobs.append({"job": suite, "suite": suite, "shard": ""})
    return sorted(jobs, key=lambda job: job["job"])


def main(argv):
    if not argv:
        raise SystemExit("usage: production_recovery_shards.py names|stages SHARD|scenarios SHARD|matrix SUITE...")
    command, arguments = argv[0], argv[1:]
    if command == "names" and not arguments:
        print("\n".join(shard_names()))
    elif command in ("stages", "scenarios") and len(arguments) == 1:
        shard = arguments[0]
        if shard != ALL and shard not in SHARDS:
            raise SystemExit(f"unknown production recovery shard: {shard}")
        print("\n".join((stages if command == "stages" else scenarios)(shard)))
    elif command == "matrix":
        print(json.dumps(matrix(arguments)))
    else:
        raise SystemExit(f"unknown command: {' '.join(argv)}")


if __name__ == "__main__":
    main(sys.argv[1:])
