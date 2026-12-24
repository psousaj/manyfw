//! Contract tests for the packaged service units: the exact capability set of
//! each, so a capability is never added or dropped by accident (#65).

use std::collections::BTreeSet;
use std::path::PathBuf;

fn packaged(path: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging")
        .join(path);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn unit(name: &str) -> String {
    packaged(&format!("systemd/{name}"))
}

/// The settings of a unit: its lines without comments.
fn settings(unit: &str) -> Vec<&str> {
    unit.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

/// The capabilities one `Key=` line grants: the key must appear exactly once
/// (outside comments), as a plain allow list (a `~` deny list or an empty
/// assignment is not an exact set).
fn capabilities(unit: &str, key: &str) -> BTreeSet<String> {
    let lines = unit
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.strip_prefix(&format!("{key}=")))
        .collect::<Vec<_>>();
    assert_eq!(lines.len(), 1, "{key} must be set exactly once: {lines:?}");
    let value = lines[0].trim();
    assert!(
        !value.is_empty() && !value.starts_with('~'),
        "{key}= must be an explicit allow list, not {value:?}"
    );
    value.split_whitespace().map(str::to_owned).collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn docker_sync_holds_exactly_net_admin_and_sys_ptrace() {
    let unit = unit("manyfw-docker-sync.service");
    let expected = set(&["CAP_NET_ADMIN", "CAP_SYS_PTRACE"]);
    // Bounding and ambient sets are the same: nothing is bounded in that is
    // not also held, nothing held that is not bounded.
    assert_eq!(capabilities(&unit, "CapabilityBoundingSet"), expected);
    assert_eq!(capabilities(&unit, "AmbientCapabilities"), expected);
    // The rest of the confinement the capability grant relies on.
    assert!(
        unit.lines()
            .any(|line| line.trim() == "NoNewPrivileges=true")
    );
    assert!(unit.lines().any(|line| line.trim() == "User=root"));
    // It never gets a hook that could remove elements, or a wider capability
    // through another directive.
    assert!(
        !unit
            .lines()
            .any(|line| line.trim_start().starts_with("ExecStopPost"))
    );
    assert!(
        !unit
            .lines()
            .any(|line| line.trim_start().starts_with("CapabilityBoundingSet=~"))
    );
}

/// The recovery supervisor keeps its single capability: the ptrace grant is
/// for the namespace reads of docker-sync alone.
#[test]
fn the_recovery_service_keeps_only_net_admin() {
    let unit = unit("manyfw-recovery.service");
    let expected = set(&["CAP_NET_ADMIN"]);
    assert_eq!(capabilities(&unit, "CapabilityBoundingSet"), expected);
    assert_eq!(capabilities(&unit, "AmbientCapabilities"), expected);
}

/// The checker itself refuses what is not an exact allow list.
#[test]
fn the_capability_check_refuses_a_deny_list_a_missing_or_a_repeated_key() {
    let denied = std::panic::catch_unwind(|| {
        capabilities(
            "CapabilityBoundingSet=~CAP_SYS_ADMIN\n",
            "CapabilityBoundingSet",
        )
    });
    assert!(denied.is_err());
    let missing = std::panic::catch_unwind(|| capabilities("User=root\n", "AmbientCapabilities"));
    assert!(missing.is_err());
    let repeated = std::panic::catch_unwind(|| {
        capabilities(
            "AmbientCapabilities=CAP_NET_ADMIN\nAmbientCapabilities=CAP_SYS_ADMIN\n",
            "AmbientCapabilities",
        )
    });
    assert!(repeated.is_err());
    // A commented line is not a setting.
    assert_eq!(
        capabilities(
            "# AmbientCapabilities=CAP_SYS_ADMIN\nAmbientCapabilities=CAP_NET_ADMIN\n",
            "AmbientCapabilities"
        ),
        set(&["CAP_NET_ADMIN"])
    );
}

/// Boot restore (#68): a oneshot that runs before the network, confined like
/// the other units. CAP_NET_RAW is only for reading iptables-legacy.
#[test]
fn the_restore_unit_is_a_confined_oneshot_before_network_pre() {
    let unit = unit("manyfw-restore.service");
    let settings = settings(&unit);
    for expected in [
        "Type=oneshot",
        "RemainAfterExit=yes",
        "DefaultDependencies=no",
        "Wants=network-pre.target",
        "Before=network-pre.target shutdown.target",
        "Conflicts=shutdown.target",
        "RequiresMountsFor=/var/lib/manyfw",
        "ExecStart=/usr/bin/manyfw recover --boot-restore",
        "Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        "User=root",
        "Group=root",
        "UMask=0077",
        "NoNewPrivileges=true",
        "WantedBy=multi-user.target",
    ] {
        assert!(settings.contains(&expected), "{expected}");
    }
    let expected = set(&["CAP_NET_ADMIN", "CAP_NET_RAW"]);
    assert_eq!(capabilities(&unit, "CapabilityBoundingSet"), expected);
    assert_eq!(capabilities(&unit, "AmbientCapabilities"), expected);
    // nftables.service flushes the ruleset when it starts, and the others
    // load the rules the restore analyses.
    let after = settings
        .iter()
        .find_map(|line| line.strip_prefix("After="))
        .unwrap()
        .split_whitespace()
        .collect::<Vec<_>>();
    for manager in [
        "nftables.service",
        "netfilter-persistent.service",
        "iptables.service",
        "ip6tables.service",
        "ufw.service",
        "firewalld.service",
    ] {
        assert!(after.contains(&manager), "{manager}");
    }
    // Nothing runs on stop.
    assert!(!settings.iter().any(|line| line.starts_with("ExecStop")));
}

#[test]
fn the_openrc_restore_service_runs_once_before_net() {
    let service = packaged("openrc/manyfw-restore");
    let settings = settings(&service);
    assert!(service.starts_with("#!/sbin/openrc-run\n"));
    assert!(settings.contains(&"before net"));
    assert!(settings.contains(&"need localmount"));
    assert!(
        settings
            .iter()
            .any(|line| line.starts_with("after ") && line.contains(" nftables "))
    );
    assert!(settings.contains(
        &"env PATH=/usr/sbin:/usr/bin:/sbin:/bin /usr/bin/manyfw recover --boot-restore"
    ));
    // A oneshot: no supervisor and no stop hook.
    assert!(!settings.iter().any(|line| line.starts_with("supervisor=")));
    assert!(!settings.iter().any(|line| line.starts_with("stop")));
}

/// `manyfw enable` marks the files it installs, and `disable` removes only
/// marked ones.
#[test]
fn every_packaged_service_carries_the_ownership_marker() {
    for path in [
        "systemd/manyfw-recovery.service",
        "systemd/manyfw-restore.service",
        "systemd/manyfw-docker-sync.service",
        "openrc/manyfw-recovery",
        "openrc/manyfw-restore",
        "openrc/manyfw-docker-sync",
    ] {
        assert!(
            packaged(path)
                .lines()
                .any(|line| line.starts_with("# manyfw-unit-v1")),
            "{path}"
        );
    }
}

/// The supervisor holds the only deadline rollback, so neither service manager
/// may ever give up restarting it: systemd's default start limit (5 starts in
/// 10 s) is off, and OpenRC's respawn count is unlimited.
#[test]
fn the_recovery_supervisor_is_restarted_without_a_limit() {
    let unit = unit("manyfw-recovery.service");
    let settings = settings(&unit);
    let section = |name: &str| {
        settings
            .iter()
            .skip_while(|line| **line != name)
            .skip(1)
            .take_while(|line| !line.starts_with('['))
            .copied()
            .collect::<Vec<_>>()
    };
    assert!(section("[Unit]").contains(&"StartLimitIntervalSec=0"));
    assert!(section("[Service]").contains(&"Restart=always"));
    assert!(
        !settings
            .iter()
            .any(|line| line.starts_with("StartLimitBurst"))
    );
    let openrc = packaged("openrc/manyfw-recovery");
    assert!(openrc.lines().any(|line| line.trim() == "respawn_max=0"));
}
