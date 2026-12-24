mod wiring;

use super::{
    ManagementCheck, SnapshotEntry, Surroundings, check_confirmation_origin, check_management_path,
    connection_snapshot, held_from,
};
use manyfw_core::backend::{AddressFamily, LocalSources, PacketPath, PlanOperation};
use manyfw_core::host::{AddressScope, InterfaceAddress, InterfaceState, NetworkInterface};
use manyfw_core::lockout::HeldAddress;
use manyfw_linux::management::Connection;
use std::net::SocketAddr;

/// A host as a command sees it; by default no management connection, no
/// listeners, and no console.
#[derive(Clone)]
pub(crate) struct FakeSurroundings {
    pub(crate) management: Result<Vec<Connection>, String>,
    pub(crate) open: Result<Vec<Connection>, String>,
    pub(crate) listeners: Result<Vec<SocketAddr>, String>,
    pub(crate) addresses: Result<Vec<HeldAddress>, String>,
    pub(crate) terminal: Result<Option<String>, String>,
    pub(crate) delivery: LocalSources,
}

impl Default for FakeSurroundings {
    fn default() -> Self {
        Self {
            management: Ok(Vec::new()),
            open: Ok(Vec::new()),
            listeners: Ok(Vec::new()),
            addresses: Ok(vec![HeldAddress {
                interface: "wan0".into(),
                address: "192.0.2.10".parse().unwrap(),
            }]),
            terminal: Ok(None),
            delivery: LocalSources::default(),
        }
    }
}

impl Surroundings for FakeSurroundings {
    fn management_connections(&self) -> Result<Vec<Connection>, String> {
        self.management.clone()
    }
    fn open_connections(&self) -> Result<Vec<Connection>, String> {
        self.open.clone()
    }
    fn remote_access_listeners(&self) -> Result<Vec<SocketAddr>, String> {
        self.listeners.clone()
    }
    fn held_addresses(&self) -> Result<Vec<HeldAddress>, String> {
        self.addresses.clone()
    }
    fn local_delivery(&self) -> LocalSources {
        self.delivery.clone()
    }
    fn console_terminal(&self) -> Result<Option<String>, String> {
        self.terminal.clone()
    }
}

pub(crate) fn connection(client: &str, local: &str) -> Connection {
    Connection {
        client: client.parse().unwrap(),
        local: local.parse().unwrap(),
    }
}

fn old_session() -> Connection {
    connection("203.0.113.5:50000", "192.0.2.10:22")
}

/// A host whose change was applied over `old_session`, seen from `caller`.
fn after_apply(caller: &[Connection]) -> (FakeSurroundings, String) {
    let host = FakeSurroundings {
        management: Ok(caller.to_vec()),
        open: Ok(vec![
            old_session(),
            connection("198.51.100.1:443", "192.0.2.10:40000"),
        ]),
        ..FakeSurroundings::default()
    };
    let snapshot = connection_snapshot(&host, &[]).unwrap();
    (host, snapshot)
}

#[test]
fn a_confirmation_from_a_connection_open_at_apply_is_refused() {
    let (host, snapshot) = after_apply(&[old_session()]);
    let error = check_confirmation_origin(&host, false, &snapshot).unwrap_err();
    assert!(
        error.contains("203.0.113.5:50000 -> 192.0.2.10:22"),
        "{error}"
    );
    assert!(error.contains("-o ControlPath=none"), "{error}");
}

#[test]
fn a_confirmation_from_a_new_connection_is_accepted() {
    let (host, snapshot) = after_apply(&[connection("203.0.113.5:50002", "192.0.2.10:22")]);
    check_confirmation_origin(&host, false, &snapshot).unwrap();
}

#[test]
fn any_old_connection_of_the_session_refuses() {
    let (host, snapshot) = after_apply(&[
        connection("203.0.113.5:50002", "192.0.2.10:22"),
        old_session(),
    ]);
    assert!(check_confirmation_origin(&host, false, &snapshot).is_err());
}

#[test]
fn console_confirmation_needs_a_console_and_no_management_connection() {
    let (mut host, snapshot) = after_apply(&[]);
    // tmux or screen under the old connection: no connection, a pty.
    let error = check_confirmation_origin(&host, false, &snapshot).unwrap_err();
    assert!(error.contains("--console"), "{error}");
    let error = check_confirmation_origin(&host, true, &snapshot).unwrap_err();
    assert!(error.contains("pseudo-terminal"), "{error}");
    host.terminal = Ok(Some("tty1".into()));
    check_confirmation_origin(&host, true, &snapshot).unwrap();
    assert!(
        check_confirmation_origin(&host, false, &snapshot).is_err(),
        "a console confirms only when it says so"
    );
    host.terminal = Err("no /sys".into());
    assert!(check_confirmation_origin(&host, true, &snapshot).is_err());
    // Over a connection, even a new one, --console is refused.
    host.terminal = Ok(Some("ttyS0".into()));
    host.management = Ok(vec![connection("203.0.113.5:50002", "192.0.2.10:22")]);
    let error = check_confirmation_origin(&host, true, &snapshot).unwrap_err();
    assert!(error.contains("203.0.113.5:50002"), "{error}");
}

#[test]
fn a_corrupt_snapshot_or_failed_detection_fails_closed() {
    let (mut host, snapshot) = after_apply(&[connection("203.0.113.5:50002", "192.0.2.10:22")]);
    for corrupt in [
        "",
        "{}",
        "{\"version\":2,\"connections\":[]}",
        "{\"version\":1,\"connections\":[{\"client\":\"x\",\"local\":\"y\"}]}",
        &snapshot[..snapshot.len() - 1],
    ] {
        let error = check_confirmation_origin(&host, false, corrupt).unwrap_err();
        assert!(error.contains("corrupt"), "{corrupt}: {error}");
    }
    host.terminal = Ok(Some("tty1".into()));
    host.management = Err("sock_diag denied".into());
    for console in [false, true] {
        let error = check_confirmation_origin(&host, console, &snapshot).unwrap_err();
        assert!(error.contains("sock_diag denied"), "{error}");
    }
    host.open = Err("sock_diag denied".into());
    assert!(connection_snapshot(&host, &[]).is_err());
}

fn default_deny() -> Vec<PlanOperation> {
    vec![
        PlanOperation::ConnectionState {
            path: PacketPath::Input,
            family: AddressFamily::Ipv4,
            managed_resource: None,
        },
        PlanOperation::SetManagedDefault {
            action: manyfw_core::Action::Deny,
            path: PacketPath::Input,
            family: AddressFamily::Ipv4,
            managed_resource: None,
        },
    ]
}

fn managed_over_ssh() -> FakeSurroundings {
    FakeSurroundings {
        management: Ok(vec![old_session()]),
        ..FakeSurroundings::default()
    }
}

#[test]
fn a_plan_cutting_the_management_path_is_refused_unless_overridden() {
    let host = managed_over_ssh();
    let error = check_management_path(&default_deny(), &host, false).unwrap_err();
    for part in [
        "would cut a new connection from 203.0.113.5 to 192.0.2.10:22",
        "IPv4 INPUT default",
        "--allow-management-change",
        "Nothing was changed",
    ] {
        assert!(error.contains(part), "{error}");
    }
    let ManagementCheck { report, warnings } =
        check_management_path(&default_deny(), &host, true).unwrap();
    assert_eq!(report.check, "overridden");
    assert_eq!(report.connections, [SnapshotEntry::from(&old_session())]);
    assert!(warnings[0].contains("would cut"), "{warnings:?}");

    let accepted = check_management_path(&[], &host, false).unwrap();
    assert_eq!(accepted.report.check, "new_connection_accepted");
    assert!(accepted.warnings.is_empty());
}

#[test]
fn an_undecided_check_refuses_like_a_cut() {
    for host in [
        FakeSurroundings {
            management: Err("cannot read /proc/7/fd".into()),
            ..FakeSurroundings::default()
        },
        FakeSurroundings {
            addresses: Err("the link dump failed".into()),
            ..managed_over_ssh()
        },
    ] {
        assert!(check_management_path(&[], &host, false).is_err());
        let overridden = check_management_path(&[], &host, true).unwrap();
        assert_eq!(overridden.report.check, "overridden");
        assert_eq!(overridden.warnings.len(), 1);
    }
}

#[test]
fn without_a_connection_closed_ssh_listeners_are_a_warning() {
    let mut host = FakeSurroundings {
        listeners: Ok(vec!["0.0.0.0:22".parse().unwrap()]),
        ..FakeSurroundings::default()
    };
    let check = check_management_path(&default_deny(), &host, false).unwrap();
    assert_eq!(check.report.check, "not_detected");
    assert_eq!(
        check.warnings,
        [
            "management path: the planned policy drops new IPv4 connections from every source to the SSH listener on 0.0.0.0:22"
        ]
    );
    assert!(
        check_management_path(&[], &host, false)
            .unwrap()
            .warnings
            .is_empty()
    );
    host.listeners = Err("no dump".into());
    let check = check_management_path(&default_deny(), &host, false).unwrap();
    assert!(
        check.warnings[0].contains("no dump"),
        "{:?}",
        check.warnings
    );
}

/// Management connections whose client is this host itself: loopback or one
/// of its own addresses, in either family and IPv4-mapped.
fn local_hops() -> [Connection; 7] {
    [
        connection("127.0.0.1:50002", "127.0.0.1:22"),
        connection("127.8.8.8:50002", "127.0.0.1:22"),
        connection("[::1]:50002", "[::1]:22"),
        connection("192.0.2.10:50002", "192.0.2.10:22"),
        connection("[2001:db8::10]:50002", "[2001:db8::10]:22"),
        connection("[::ffff:127.0.0.1]:50002", "[::ffff:127.0.0.1]:22"),
        connection("[::ffff:192.0.2.10]:50002", "[::ffff:192.0.2.10]:22"),
    ]
}

fn dual_stack_addresses() -> Vec<HeldAddress> {
    ["192.0.2.10", "2001:db8::10"]
        .map(|address| HeldAddress {
            interface: "wan0".into(),
            address: address.parse().unwrap(),
        })
        .to_vec()
}

#[test]
fn a_confirmation_over_a_local_hop_is_refused() {
    for hop in local_hops() {
        // New since Apply, yet it proves nothing about the remote path.
        let (mut host, snapshot) = after_apply(&[hop]);
        host.addresses = Ok(dual_stack_addresses());
        for console in [false, true] {
            let error = check_confirmation_origin(&host, console, &snapshot).unwrap_err();
            assert!(
                error.contains("does not prove the remote path"),
                "{hop:?}: {error}"
            );
            assert!(error.contains("console"), "{error}");
        }
    }
    // Any one local hop among the connections refuses.
    let remote = connection("203.0.113.5:50002", "192.0.2.10:22");
    let (host, snapshot) = after_apply(&[remote, local_hops()[0]]);
    assert!(check_confirmation_origin(&host, false, &snapshot).is_err());
    // Whether the client is this host cannot be told: refused.
    let (mut host, snapshot) = after_apply(&[remote]);
    host.addresses = Err("the link dump failed".into());
    let error = check_confirmation_origin(&host, false, &snapshot).unwrap_err();
    assert!(error.contains("the link dump failed"), "{error}");
}

#[test]
fn a_local_hop_is_unknown_before_apply() {
    for hop in local_hops() {
        let host = FakeSurroundings {
            management: Ok(vec![hop]),
            addresses: Ok(dual_stack_addresses()),
            ..FakeSurroundings::default()
        };
        // Refused even by a plan that would stop nothing.
        let error = check_management_path(&[], &host, false).unwrap_err();
        assert!(
            error.contains("does not prove the remote path"),
            "{hop:?}: {error}"
        );
        assert!(error.contains("--allow-management-change"), "{error}");
        let overridden = check_management_path(&[], &host, true).unwrap();
        assert_eq!(overridden.report.check, "overridden");
        assert_eq!(overridden.warnings.len(), 1);
    }
}

/// A socket dump that skips the caller's socket must not let the session that
/// ran Apply confirm: what was detected before the change counts too.
#[test]
fn the_connections_detected_before_the_change_are_part_of_the_snapshot() {
    let host = FakeSurroundings {
        management: Ok(vec![old_session()]),
        open: Ok(vec![connection("198.51.100.1:443", "192.0.2.10:40000")]),
        ..FakeSurroundings::default()
    };
    let detected = [SnapshotEntry::from(&old_session())];
    let snapshot = connection_snapshot(&host, &detected).unwrap();
    let error = check_confirmation_origin(&host, false, &snapshot).unwrap_err();
    assert!(error.contains("already open"), "{error}");
    // Listed by both, stored once.
    let both = FakeSurroundings {
        open: Ok(vec![old_session()]),
        ..host
    };
    let snapshot = connection_snapshot(&both, &detected).unwrap();
    assert_eq!(snapshot.matches("203.0.113.5:50000").count(), 1);
}

#[test]
fn the_override_and_console_flags_parse() {
    use clap::Parser;
    let apply = |arguments: &[&str]| {
        let parsed = crate::Cli::try_parse_from(arguments).unwrap();
        matches!(
            parsed.command,
            crate::Command::Apply {
                allow_management_change: true,
                ..
            }
        )
    };
    assert!(apply(&[
        "manyfw",
        "apply",
        "-f",
        "policy.toml",
        "--allow-management-change"
    ]));
    assert!(!apply(&["manyfw", "apply", "-f", "policy.toml"]));
    let parsed = crate::Cli::try_parse_from(["manyfw", "confirm", "mfw-1", "--console"]).unwrap();
    assert!(matches!(
        parsed.command,
        crate::Command::Confirm { console: true, .. }
    ));
}

/// AnyIP: an address no interface holds that a local route delivers to this
/// host is a local hop, and unreadable local routes prove nothing either way.
#[test]
fn a_client_a_local_route_delivers_here_is_a_local_hop() {
    let caller = connection("198.51.100.7:50002", "192.0.2.10:22");
    let (mut host, snapshot) = after_apply(&[caller]);
    check_confirmation_origin(&host, false, &snapshot).unwrap();

    host.delivery.networks = vec!["198.51.100.0/24".parse().unwrap()];
    let error = check_confirmation_origin(&host, false, &snapshot).unwrap_err();
    assert!(error.contains("comes from this host itself"), "{error}");
    let error = check_management_path(&[], &host, false).unwrap_err();
    assert!(error.contains("comes from this host itself"), "{error}");

    host.delivery = LocalSources {
        networks: Vec::new(),
        unknown: vec![(AddressFamily::Ipv4, "the route dumps failed".into())],
    };
    let error = check_confirmation_origin(&host, false, &snapshot).unwrap_err();
    assert!(error.contains("the route dumps failed"), "{error}");
    let error = check_management_path(&[], &host, false).unwrap_err();
    assert!(error.contains("the route dumps failed"), "{error}");
    let overridden = check_management_path(&[], &host, true).unwrap();
    assert_eq!(overridden.report.check, "overridden");

    // The other family's gap says nothing about this client.
    host.delivery.unknown[0].0 = AddressFamily::Ipv6;
    check_confirmation_origin(&host, false, &snapshot).unwrap();
}

#[test]
fn held_addresses_keep_the_dump_order_of_each_interface() {
    let dumped = |index, name: Option<&str>, address: &str| InterfaceAddress {
        interface_index: Some(index),
        interface_name: name.map(str::to_owned),
        address: address.parse().unwrap(),
        prefix_length: Some(24),
        scope: AddressScope::Universe,
    };
    let links = [NetworkInterface {
        index: 3,
        name: "eth1".into(),
        administrative_state: InterfaceState::Up,
        operational_state: InterfaceState::Up,
        kind: None,
    }];
    // The primary address of `eth0` sorts after its secondary one.
    let held = held_from(
        &links,
        vec![
            dumped(2, Some("eth0"), "192.0.2.200"),
            dumped(3, None, "198.51.100.10"),
            dumped(2, Some("eth0"), "192.0.2.10"),
        ],
    )
    .unwrap();
    assert_eq!(
        held.iter()
            .map(|one| (one.interface.as_str(), one.address.to_string()))
            .collect::<Vec<_>>(),
        [
            ("eth0", "192.0.2.200".to_owned()),
            ("eth1", "198.51.100.10".to_owned()),
            ("eth0", "192.0.2.10".to_owned()),
        ]
    );
    assert!(held_from(&links, vec![dumped(9, None, "192.0.2.1")]).is_err());
}
