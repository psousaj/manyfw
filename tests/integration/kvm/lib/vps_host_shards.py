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
        # Debian and AlmaLinux 10 (glibc 2.39) run the same glibc build as Ubuntu.
        "target": ALPINE if platform == "alpine" else UBUNTU,
        "scenarios": tuple(scenarios),
    }


# Every variant with a foreign manager: the lifecycle and boot ordering of a
# host with no confirmed policy, then one-step Apply beside the manager's INPUT
# chain, its refusals, and what a later change of the manager's rules does.
MANAGER_SCENARIOS = (
    "manager_enable_without_policy",
    "manager_boot_ordering_without_policy",
    "manager_disable_without_policy",
    "manager_apply_beside_manager",
    "manager_coexistence_survives_reboot",
    "manager_shadowed_allow_refused",
    "manager_unread_rule_refused",
    "manager_changed_after_apply",
    "manager_disable_after_coexistence",
)
# The IPv6 allow is refused beside UFW and firewalld. Beside
# netfilter-persistent the product did not test it: recorded, not judged.
MANAGER_IPV6_REFUSED = ("manager_ipv6_allow_refused",)

SHARDS = {
    # Ubuntu 24.04, no foreign manager: remote-management lockout (#67).
    # Named `core` so that the workflow saves the suite's build cache from it.
    "core": _shard("ubuntu", "none", (
        "lockout_confirm_new_connection",
        "lockout_management_detected_through_sudo",
        "lockout_confirm_same_session_refused",
        "lockout_confirm_controlmaster_refused",
        "lockout_confirm_tmux_refused",
        "lockout_confirm_screen_refused",
        "lockout_confirm_local_hop_refused",
        "lockout_plan_cut_refused",
        "lockout_override_old_session_refused",
        "lockout_timeout_rollback_restores_ssh",
        "lockout_ipv6_management",
        "lockout_dhcpv6_under_deny",
        "lockout_snapshot_failure_rolls_back",
        "lockout_tampered_snapshot_refused",
        "lockout_nft_older_than_minimum_refused",
        "lockout_confirm_sigkill_keeps_pending",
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
        "boot_input_destination_cidr_after_reboot",
        "boot_encapsulated_route",
        "boot_status_ssh_port_closed",
        "boot_disable_removes_only_manyfw",
    )),
    # Ubuntu 24.04 with a virtio console added: `confirm --console` on ttyS0,
    # tty1 and hvc0. Apart from core: long deadlines.
    "console": _shard("ubuntu", "none", (
        "boot_enable_is_read_only",
        "lockout_console_over_ssh_refused",
        "lockout_console_serial_confirm",
        "lockout_console_tty1_confirm",
        "lockout_console_hvc_confirm",
        "boot_disable_removes_only_manyfw",
    )),
    # Ubuntu 24.04, no foreign manager: the lockout simulator against real
    # connections, and NAT entries across reboots.
    "nat": _shard("ubuntu", "none", (
        "boot_enable_is_read_only",
        "lockout_simulator_redirect_port_kept",
        "lockout_simulator_redirect_port_moved",
        "lockout_simulator_dnat_local",
        "lockout_simulator_dnat_no_listener",
        "lockout_simulator_dnat_diverted",
        "lockout_simulator_multihomed",
        "lockout_simulator_v1_pair",
        "boot_nat_restore_after_reboot",
        "boot_nat_restore_after_address_change",
        "boot_disable_removes_only_manyfw",
    )),
    "docker": _shard("ubuntu", "docker", (
        "boot_enable_is_read_only",
        "docker_published_allow_after_reboot",
        "docker_forward_default_after_reboot",
        "docker_source_refilled_after_reboot",
        "docker_source_dualstack_refilled_after_reboot",
        "docker_source_replan_after_recreate",
        "docker_source_readdress_and_reuse",
        "docker_source_daemon_stop",
        "docker_sync_busy_collection",
        "docker_published_intent_without_reapply",
        "boot_disable_removes_only_manyfw",
    )),
    # Docker's native nftables backend instead of the iptables one.
    "docker-nft": _shard("ubuntu", "docker-nftables", (
        "boot_enable_is_read_only",
        "docker_published_allow_after_reboot",
        "docker_forward_default_after_reboot",
        "docker_source_refilled_after_reboot",
        "docker_source_replan_after_recreate",
        "docker_source_readdress_and_reuse",
        "docker_source_daemon_stop",
        "docker_published_intent_without_reapply",
        "boot_disable_removes_only_manyfw",
    )),
    # Debian 13 (kernel 6.12) with Docker Engine: the core lifecycle, and the
    # `create element` batch of docker-sync; then Docker switched to its
    # native nftables backend, for the source scenarios there.
    "debian": _shard("debian", "docker", (
        "boot_enable_is_read_only",
        "debian_kernel_and_nft_versions",
        "lockout_confirm_new_connection",
        "lockout_confirm_same_session_refused",
        "lockout_plan_cut_refused",
        "lockout_timeout_rollback_restores_ssh",
        "boot_restore_after_reboot",
        "boot_ordering_no_cycle",
        "debian_docker_source_create_element",
        "debian_docker_nftables_backend",
        "docker_source_replan_after_recreate",
        "docker_source_readdress_and_reuse",
        "docker_source_daemon_stop",
        "boot_disable_removes_only_manyfw",
    )),
    "ufw": _shard("ubuntu", "ufw", MANAGER_SCENARIOS + MANAGER_IPV6_REFUSED + (
        "manager_ufw_boot_restore_shadowed_allow",
        "manager_ufw_boot_restore_shadowed_and_unread_refused",
        "manager_ufw_boot_restore_shadowed_dualstack",
    )),
    # Disables cloud-init for a boot without the stock image's ordering cycle;
    # the last scenario enables it again and takes that boot as it is.
    "firewalld": _shard("ubuntu", "firewalld", MANAGER_SCENARIOS + MANAGER_IPV6_REFUSED
                        + ("manager_stock_image_foreign_cycle",)),
    # netfilter-persistent with saved INPUT rules, and stand-ins in place of
    # its iptables/ip6tables.service aliases.
    "persistent": _shard("ubuntu", "iptables-persistent",
                         MANAGER_SCENARIOS + ("manager_ipv6_allow_observed",)),
    # AlmaLinux 10, SELinux enforcing, with its own iptables.service and
    # ip6tables.service units.
    "iptables-services": _shard("alma", "iptables-services", (
        "manager_enable_without_policy",
        "manager_apply_beside_manager",
        "manager_coexistence_survives_reboot",
        "manager_disable_after_coexistence",
    )),
    # The distribution's fail2ban with its sshd jail and no other manager: what
    # its real rules get from Apply, `status` and the boot restore.
    "fail2ban": _shard("ubuntu", "fail2ban", (
        "boot_enable_is_read_only",
        "fail2ban_default_action",
        "fail2ban_confirm_window",
        "fail2ban_iptables_action",
        "fail2ban_boot_restore_shadowed_allow",
        "boot_disable_removes_only_manyfw",
    )),
    # The same package, for what its bans do while a confirmation is pending:
    # a shard of its own, as the other's deadlines leave no room.
    "fail2ban-pending": _shard("ubuntu", "fail2ban", (
        "boot_enable_is_read_only",
        "fail2ban_pending_new_table",
        "fail2ban_pending_iptables_bans",
        "fail2ban_pending_ban_reaches_allow",
        "fail2ban_pending_foreign_accept",
        "boot_disable_removes_only_manyfw",
    )),
    # Alpine/OpenRC, no foreign manager: lifecycle, lockout and reboot.
    "openrc": _shard("alpine", "none", (
        "boot_enable_is_read_only",
        "lockout_confirm_new_connection",
        "lockout_confirm_same_session_refused",
        "lockout_plan_cut_refused",
        "lockout_timeout_rollback_restores_ssh",
        "lockout_dropbear_detection",
        "lockout_simulator_v1_pair",
        "boot_restore_after_reboot",
        "boot_ordering_no_cycle",
        "boot_pending_reboot_recovery",
        "boot_disable_removes_only_manyfw",
    )),
    # Alpine/OpenRC: the lockout simulator's NAT verdicts against real
    # connections. Apart from `openrc`, whose deadlines leave no room for them.
    "openrc-nat": _shard("alpine", "none", (
        "boot_enable_is_read_only",
        "lockout_simulator_redirect_port_kept",
        "lockout_simulator_redirect_port_moved",
        "lockout_simulator_dnat_local",
        "boot_disable_removes_only_manyfw",
    )),
}

# Scenarios that may end NotApplicable, each only for the one reason its
# recorded text starts with. Everything else must pass.
OPTIONAL = {
    # A guest whose repositories offer no DHCPv6 server or client package.
    "lockout_dhcpv6_under_deny": "no DHCPv6 package in the guest's repositories: ",
}


def not_applicable_accepted(name, reason):
    return name in OPTIONAL and bool(reason) and reason.startswith(OPTIONAL[name])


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
