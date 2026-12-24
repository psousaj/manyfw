#!/usr/bin/env python3
"""Shard plan of the VPS-like host suite (#69): the single source of truth.

`suites/vps-host.sh` runs one shard per fresh disposable guest. Three consumers
read this file, so none of them can drift from the others: the suite (which
guest to provision and which scenarios to run), `compatibility.yml` through
`production_recovery_shards.py matrix` (one CI job per shard) and
`evidence/issue69-acceptance.py` (every scenario of every shard is required).
Each scenario name is a `scenario_<name>` function of the suite's libraries.

Run with `python3 -B vps_host_shards.py names|platform|manager|target|scenarios|optional`.
"""
import json
import sys

SUITE = "vps-host"
CONTRACT = "issue69-vps-v1"

UBUNTU = "x86_64-unknown-linux-gnu"
ALPINE = "x86_64-unknown-linux-musl"


def _shard(platform, manager, scenarios):
    return {
        "platform": platform,
        "manager": manager,
        "target": ALPINE if platform == "alpine" else UBUNTU,
        "scenarios": tuple(scenarios),
    }


# The lifecycle every variant with a foreign manager repeats beside it.
MANAGER_SCENARIOS = (
    "boot_enable_is_read_only",
    "lockout_confirm_new_connection",
    "lockout_timeout_rollback_restores_ssh",
    "boot_restore_after_reboot",
    "boot_ordering_no_cycle",
    "boot_disable_removes_only_manyfw",
)

SHARDS = {
    # Ubuntu 24.04, no foreign manager: remote-management lockout (#67).
    # Named `core` so that the workflow saves the suite's build cache from it.
    "core": _shard("ubuntu", "none", (
        "lockout_confirm_new_connection",
        "lockout_management_detected_through_sudo",
        "lockout_confirm_same_session_refused",
        "lockout_confirm_controlmaster_refused",
        "lockout_confirm_tmux_refused",
        "lockout_confirm_local_hop_refused",
        "lockout_plan_cut_refused",
        "lockout_override_old_session_refused",
        "lockout_console_over_ssh_refused",
        "lockout_console_serial_confirm",
        "lockout_timeout_rollback_restores_ssh",
        "lockout_ipv6_management",
        "lockout_dhcpv6_under_deny",
        "lockout_snapshot_failure_rolls_back",
        "lockout_tampered_snapshot_refused",
    )),
    # Ubuntu 24.04, no foreign manager: boot, lifecycle and status (#68).
    "boot": _shard("ubuntu", "none", (
        "boot_enable_is_read_only",
        "boot_restore_after_reboot",
        "boot_ordering_no_cycle",
        "boot_pending_reboot_recovery",
        "boot_unstarted_apply_does_not_block_restore",
        "boot_refusal_foreign_table",
        "boot_refusal_damaged_artifact",
        "boot_status_after_flush",
        "boot_status_after_address_change",
        "boot_restore_iptables_capabilities",
        "boot_disable_removes_only_manyfw",
    )),
    "docker": _shard("ubuntu", "docker", (
        "boot_enable_is_read_only",
        "docker_published_allow_after_reboot",
        "docker_source_after_reboot",
        "docker_sync_busy_collection",
        "boot_disable_removes_only_manyfw",
    )),
    "ufw": _shard("ubuntu", "ufw", MANAGER_SCENARIOS),
    "firewalld": _shard("ubuntu", "firewalld", MANAGER_SCENARIOS),
    # Alpine/OpenRC, no foreign manager: lifecycle, lockout and reboot.
    "openrc": _shard("alpine", "none", (
        "boot_enable_is_read_only",
        "lockout_confirm_new_connection",
        "lockout_confirm_same_session_refused",
        "lockout_plan_cut_refused",
        "lockout_timeout_rollback_restores_ssh",
        "lockout_dropbear_detection",
        "boot_restore_after_reboot",
        "boot_ordering_no_cycle",
        "boot_pending_reboot_recovery",
        "boot_disable_removes_only_manyfw",
    )),
}

# Scenarios that may end NotApplicable, and why. Everything else must pass.
OPTIONAL = {
    "lockout_dhcpv6_under_deny":
        "QEMU user-mode networking may answer no DHCPv6 request; the scenario "
        "reports NotApplicable only when its control request, sent with no "
        "ManyFW table, gets no reply",
}


def shard_names():
    return list(SHARDS)


def all_scenarios():
    return sorted({name for shard in SHARDS.values() for name in shard["scenarios"]})


def matrix_jobs():
    return [{"job": f"{SUITE}-{shard}", "suite": SUITE, "shard": shard}
            for shard in sorted(SHARDS)]


def main(argv):
    usage = "usage: vps_host_shards.py names|optional|platform|manager|target|scenarios [SHARD]"
    if not argv:
        raise SystemExit(usage)
    command, arguments = argv[0], argv[1:]
    if command == "names" and not arguments:
        print("\n".join(shard_names()))
    elif command == "optional" and not arguments:
        print(json.dumps(OPTIONAL))
    elif command in ("platform", "manager", "target", "scenarios") and len(arguments) == 1:
        if arguments[0] not in SHARDS:
            raise SystemExit(f"unknown VPS host shard: {arguments[0]}")
        value = SHARDS[arguments[0]][command]
        print("\n".join(value) if command == "scenarios" else value)
    else:
        raise SystemExit(usage)


if __name__ == "__main__":
    main(sys.argv[1:])
