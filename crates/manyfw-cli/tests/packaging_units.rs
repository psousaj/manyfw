//! Contract tests for the packaged service units: the exact capability set of
//! each, so a capability is never added or dropped by accident (#65).

use std::collections::BTreeSet;
use std::path::PathBuf;

fn unit(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/systemd")
        .join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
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
