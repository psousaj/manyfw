mod wiring;

use super::{
    ManagementCheck, SnapshotEntry, Surroundings, check_confirmation_origin, check_management_path,
    connection_snapshot, held_from, vrf_names,
};
use manyfw_core::backend::{AddressFamily, LocalSources, PacketPath, PlanOperation};
use manyfw_core::host::{AddressScope, InterfaceAddress, InterfaceState, NetworkInterface};
use manyfw_core::lockout::{HeldAddress, ListeningSocket};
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
    pub(crate) sockets: Result<Vec<ListeningSocket>, String>,
    pub(crate) vrfs: Result<Vec<String>, String>,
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
            sockets: Err("not read".into()),
            vrfs: Ok(Vec::new()),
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
    fn listening_sockets(&self) -> Result<Vec<ListeningSocket>, String> {
        self.sockets.clone()
    }
    fn vrf_devices(&self) -> Result<Vec<String>, String> {
        self.vrfs.clone()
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
        ..Default::default()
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

/// A client under an encapsulated route may be delivered here or not: nothing
/// is concluded about it, before the change or at confirmation. A client
/// outside is unaffected.
#[test]
fn a_client_under_an_encapsulated_route_proves_nothing() {
    let caller = connection("198.51.100.7:50002", "192.0.2.10:22");
    let (mut host, snapshot) = after_apply(&[caller]);
    host.delivery.unresolved = vec!["198.51.100.0/24".parse().unwrap()];

    let error = check_confirmation_origin(&host, false, &snapshot).unwrap_err();
    assert!(error.contains("is encapsulated"), "{error}");
    assert!(error.contains("nexthop_compat_mode=0"), "{error}");
    assert!(error.contains("198.51.100.0/24"), "{error}");
    assert!(error.contains("--console"), "{error}");
    let error = check_management_path(&[], &host, false).unwrap_err();
    assert!(error.contains("is encapsulated"), "{error}");
    let overridden = check_management_path(&[], &host, true).unwrap();
    assert_eq!(overridden.report.check, "overridden");

    host.delivery.unresolved = vec!["203.0.113.0/24".parse().unwrap()];
    check_confirmation_origin(&host, false, &snapshot).unwrap();
    check_management_path(&[], &host, false).unwrap();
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
        master: None,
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

/// A `dnat` of the management connection to another address of this host is
/// judged by what listens there.
#[test]
fn a_dnat_to_a_local_address_is_judged_by_the_listening_sockets() {
    let operations = [PlanOperation::EnsureTranslation {
        nat_id: "moved".into(),
        chain: manyfw_core::NatChain::Dstnat,
        action: manyfw_core::NatAction::Dnat,
        family: AddressFamily::Ipv4,
        source: manyfw_core::Selector::Any,
        source_interfaces: vec![],
        source_subnets: vec![],
        destination: manyfw_core::Selector::Host("self".into()),
        destination_local: true,
        destination_subnets: vec![],
        destination_interfaces: vec![],
        protocol: Some(manyfw_core::Protocol::Tcp),
        ports: manyfw_core::PortScope::Specific(vec![manyfw_core::PortRange {
            start: 22,
            end: 22,
        }]),
        to_address: Some("192.0.2.77".parse().unwrap()),
        to_port: None,
        priority: 10,
        managed_resource: None,
    }];
    let mut host = FakeSurroundings {
        management: Ok(vec![old_session()]),
        ..FakeSurroundings::default()
    };
    host.addresses.as_mut().unwrap().push(HeldAddress {
        interface: "mfw-addr".into(),
        address: "192.0.2.77".parse().unwrap(),
    });
    let listening = |address: &str| {
        Ok(vec![ListeningSocket {
            address: address.parse().unwrap(),
            port: 22,
            v6_only: None,
            device_bound: false,
        }])
    };

    host.sockets = listening("0.0.0.0");
    let accepted = check_management_path(&operations, &host, false).unwrap();
    assert_eq!(accepted.report.check, "new_connection_accepted");
    assert!(accepted.warnings.is_empty(), "{:?}", accepted.warnings);

    // A socket of its own on the new address may be another service.
    host.sockets = listening("192.0.2.77");
    let error = check_management_path(&operations, &host, false).unwrap_err();
    assert!(error.contains("cannot be told"), "{error}");
    assert!(error.contains("may answer on 192.0.2.77:22"), "{error}");

    host.sockets = listening("192.0.2.10");
    let error = check_management_path(&operations, &host, false).unwrap_err();
    assert!(error.contains("would cut a new connection"), "{error}");
    assert!(
        error.contains("nothing listens on 192.0.2.77:22"),
        "{error}"
    );

    // With a VRF, an address this host holds may not be delivered to from
    // the input interface, whatever listens.
    host.sockets = listening("0.0.0.0");
    for (vrfs, named) in [
        (Ok(vec!["vrf-red".to_owned()]), "VRF device (vrf-red)"),
        (
            Err("the link dump failed".to_owned()),
            "whether a VRF device is present cannot be read: the link dump failed",
        ),
    ] {
        host.vrfs = vrfs;
        let error = check_management_path(&operations, &host, false).unwrap_err();
        assert!(error.contains("cannot be told"), "{error}");
        assert!(error.contains("192.0.2.77"), "{error}");
        assert!(error.contains(named), "{error}");
        let overridden = check_management_path(&operations, &host, true).unwrap();
        assert_eq!(overridden.report.check, "overridden");
    }
    host.vrfs = Ok(Vec::new());

    host.sockets = Err("the socket diagnostic dump failed".into());
    let error = check_management_path(&operations, &host, false).unwrap_err();
    assert!(error.contains("cannot be told"), "{error}");
    assert!(error.contains("what listens there is not known"), "{error}");
    assert!(
        error.contains("the socket diagnostic dump failed"),
        "{error}"
    );
}

/// A VRF device and, so, any interface enslaved to one.
#[test]
fn vrf_devices_are_the_links_of_that_kind() {
    let link = |name: &str, kind: Option<&str>| NetworkInterface {
        master: None,
        index: 1,
        name: name.into(),
        administrative_state: manyfw_core::host::InterfaceState::Down,
        operational_state: manyfw_core::host::InterfaceState::Down,
        kind: kind.map(str::to_owned),
    };
    assert_eq!(
        vrf_names(&[
            link("eth0", None),
            link("vrf-red", Some("vrf")),
            link("br0", Some("bridge")),
        ]),
        ["vrf-red"]
    );
}
