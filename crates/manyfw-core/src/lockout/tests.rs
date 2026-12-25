use super::{
    CutListener, HeldAddress, Listener, ListeningSocket, NewConnection, Outcome, cut_listeners,
    simulate_new_connection,
};
use crate::backend::{AddressFamily, PacketPath, PlanOperation};
use crate::{
    Action, InterfaceSelector, NatAction, NatChain, PortRange, PortScope, Protocol, Selector,
};
use std::net::IpAddr;

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

fn family_of(address: &str) -> AddressFamily {
    if ip(address).is_ipv4() {
        AddressFamily::Ipv4
    } else {
        AddressFamily::Ipv6
    }
}

fn connection(client: &str, local: &str, port: u16) -> NewConnection {
    NewConnection {
        client: ip(client),
        client_port: 50000,
        local: ip(local),
        local_port: port,
    }
}

fn held(interface: &str, address: &str) -> HeldAddress {
    HeldAddress {
        interface: interface.into(),
        address: ip(address),
    }
}

fn host() -> Vec<HeldAddress> {
    vec![
        held("lo", "127.0.0.1"),
        held("lo", "::1"),
        held("eth0", "192.0.2.10"),
        held("eth0", "2001:db8::10"),
        held("eth1", "198.51.100.10"),
    ]
}

fn ports(port: u16) -> PortScope {
    PortScope::Specific(vec![PortRange {
        start: port,
        end: port,
    }])
}

struct RuleSpec<'a> {
    id: &'a str,
    family: AddressFamily,
    action: Action,
    port: u16,
    sources: &'a [&'a str],
    interfaces: &'a [&'a str],
    destinations: &'a [&'a str],
}

impl Default for RuleSpec<'_> {
    fn default() -> Self {
        Self {
            id: "rule",
            family: AddressFamily::Ipv4,
            action: Action::Allow,
            port: 22,
            sources: &[],
            interfaces: &[],
            destinations: &[],
        }
    }
}

fn rule(spec: RuleSpec<'_>) -> PlanOperation {
    PlanOperation::EnsureRule {
        rule_id: spec.id.into(),
        source: Selector::Any,
        source_interfaces: spec
            .interfaces
            .iter()
            .map(|name| InterfaceSelector::Exact((*name).into()))
            .collect(),
        source_subnets: Box::new(spec.sources.iter().map(|s| s.parse().unwrap()).collect()),
        destination: Selector::Host("self".into()),
        priority: 10,
        requires_dnat_original_destination: false,
        requires_conntrack: false,
        path: PacketPath::Input,
        family: spec.family,
        action: spec.action,
        protocol: Protocol::Tcp,
        ports: ports(spec.port),
        host_port: None,
        container_port: None,
        publication: None,
        container_targets: Box::default(),
        host_address: Box::new(None),
        managed_resource: None,
        destination_subnets: Box::new(
            spec.destinations
                .iter()
                .map(|s| s.parse().unwrap())
                .collect(),
        ),
        destination_interfaces: Box::default(),
        excluded_source_interfaces: Box::default(),
        source_set: None,
        excluded_destination_interfaces: Box::default(),
    }
}

fn default(family: AddressFamily, action: Action) -> PlanOperation {
    PlanOperation::SetManagedDefault {
        action,
        path: PacketPath::Input,
        family,
        managed_resource: None,
    }
}

fn state(family: AddressFamily) -> PlanOperation {
    PlanOperation::ConnectionState {
        path: PacketPath::Input,
        family,
        managed_resource: None,
    }
}

fn dstnat(
    action: NatAction,
    port: u16,
    to_address: Option<&str>,
    to_port: Option<u16>,
) -> PlanOperation {
    PlanOperation::EnsureTranslation {
        nat_id: "nat".into(),
        chain: NatChain::Dstnat,
        action,
        family: AddressFamily::Ipv4,
        source: Selector::Any,
        source_interfaces: vec![],
        source_subnets: vec![],
        destination: Selector::Host("self".into()),
        destination_local: true,
        destination_subnets: vec![],
        destination_interfaces: vec![],
        protocol: Some(Protocol::Tcp),
        ports: ports(port),
        to_address: to_address.map(|a| a.parse().unwrap()),
        to_port: to_port.map(|p| PortRange { start: p, end: p }),
        priority: 10,
        managed_resource: None,
    }
}

fn derived_accept(port: u16, to_address: &str) -> PlanOperation {
    PlanOperation::EnsureTranslationAccept {
        nat_id: "nat".into(),
        path: PacketPath::Input,
        family: AddressFamily::Ipv4,
        source_interfaces: vec![],
        source_subnets: vec![],
        original_destinations: vec![],
        original_local: false,
        protocol: Protocol::Tcp,
        original_ports: vec![PortRange {
            start: port,
            end: port,
        }],
        to_address: Some(to_address.parse().unwrap()),
        redirect_targets: vec![],
        translated_ports: vec![PortRange {
            start: port,
            end: port,
        }],
        priority: 10,
        managed_resource: None,
    }
}

fn outcome(operations: &[PlanOperation], new: NewConnection, addresses: &[HeldAddress]) -> Outcome {
    simulate_new_connection(operations, new, addresses, None).outcome
}

fn ssh() -> NewConnection {
    connection("203.0.113.5", "192.0.2.10", 22)
}

#[test]
fn an_allow_before_the_deny_default_accepts_in_both_families() {
    for (client, local, source) in [
        ("203.0.113.5", "192.0.2.10", "203.0.113.0/24"),
        ("2001:db8:5::5", "2001:db8::10", "2001:db8:5::/48"),
    ] {
        let family = family_of(client);
        let operations = [
            state(family),
            rule(RuleSpec {
                family,
                sources: &[source],
                ..RuleSpec::default()
            }),
            default(family, Action::Deny),
        ];
        assert_eq!(
            outcome(&operations, connection(client, local, 22), &host()),
            Outcome::Accepted
        );
    }
}

#[test]
fn the_deny_default_drops_an_unmatched_connection_and_names_itself() {
    let operations = [
        state(AddressFamily::Ipv4),
        rule(RuleSpec {
            sources: &["10.0.0.0/8"],
            ..RuleSpec::default()
        }),
        default(AddressFamily::Ipv4, Action::Deny),
    ];
    let assessment = simulate_new_connection(&operations, ssh(), &host(), None);
    assert_eq!(assessment.outcome, Outcome::Dropped);
    assert!(
        assessment.detail.contains("IPv4 INPUT default"),
        "{}",
        assessment.detail
    );
}

#[test]
fn the_first_match_decides_and_the_rule_is_named() {
    let deny = rule(RuleSpec {
        id: "block",
        action: Action::Deny,
        ..RuleSpec::default()
    });
    let allow = rule(RuleSpec::default());
    let dropped = simulate_new_connection(&[deny.clone(), allow.clone()], ssh(), &host(), None);
    assert_eq!(dropped.outcome, Outcome::Dropped);
    assert!(dropped.detail.contains("block"), "{}", dropped.detail);
    assert_eq!(outcome(&[allow, deny], ssh(), &host()), Outcome::Accepted);
    let reject = rule(RuleSpec {
        action: Action::Reject,
        ..RuleSpec::default()
    });
    assert_eq!(outcome(&[reject], ssh(), &host()), Outcome::Rejected);
}

#[test]
fn the_default_action_of_the_other_family_does_not_govern() {
    let operations = [default(AddressFamily::Ipv6, Action::Deny)];
    assert_eq!(outcome(&operations, ssh(), &host()), Outcome::Accepted);
    let v6 = connection("2001:db8:5::5", "2001:db8::10", 22);
    assert_eq!(outcome(&operations, v6, &host()), Outcome::Dropped);
    assert_eq!(outcome(&[], ssh(), &host()), Outcome::Accepted);
}

#[test]
fn other_ports_addresses_and_protocols_do_not_match() {
    let operations = [
        rule(RuleSpec {
            action: Action::Deny,
            port: 80,
            ..RuleSpec::default()
        }),
        rule(RuleSpec {
            action: Action::Deny,
            destinations: &["198.51.100.10/32"],
            ..RuleSpec::default()
        }),
    ];
    assert_eq!(outcome(&operations, ssh(), &host()), Outcome::Accepted);
}

#[test]
fn version_one_rules_precede_the_loopback_exception_and_version_two_follows_it() {
    let local = connection("127.0.0.1", "127.0.0.1", 22);
    let deny = rule(RuleSpec {
        action: Action::Deny,
        ..RuleSpec::default()
    });
    let v1 = [deny.clone(), default(AddressFamily::Ipv4, Action::Deny)];
    assert_eq!(outcome(&v1, local, &host()), Outcome::Dropped);
    let v2 = [
        state(AddressFamily::Ipv4),
        deny,
        default(AddressFamily::Ipv4, Action::Deny),
    ];
    assert_eq!(outcome(&v2, local, &host()), Outcome::Accepted);
    // The version 1 loopback exception still precedes its default.
    assert_eq!(outcome(&v1[1..], local, &host()), Outcome::Accepted);
    // A connection from one of this host's own addresses arrives on lo.
    let own = connection("192.0.2.10", "192.0.2.10", 22);
    assert_eq!(outcome(&v2, own, &host()), Outcome::Accepted);
}

#[test]
fn an_ambiguous_ingress_interface_is_unknown_only_when_it_changes_the_outcome() {
    let mut addresses = host();
    addresses.push(held("eth2", "192.0.2.10"));
    let allow = rule(RuleSpec {
        interfaces: &["eth0"],
        ..RuleSpec::default()
    });
    let closed = [allow.clone(), default(AddressFamily::Ipv4, Action::Deny)];
    assert_eq!(outcome(&closed, ssh(), &host()), Outcome::Accepted);
    assert_eq!(outcome(&closed, ssh(), &addresses), Outcome::Unknown);
    assert_eq!(outcome(&[allow], ssh(), &addresses), Outcome::Accepted);
    let plain = [
        rule(RuleSpec::default()),
        default(AddressFamily::Ipv4, Action::Deny),
    ];
    assert_eq!(outcome(&plain, ssh(), &addresses), Outcome::Accepted);
}

#[test]
fn a_remote_client_of_an_address_on_lo_is_not_loopback_traffic() {
    let addresses = vec![held("lo", "192.0.2.10"), held("eth0", "198.51.100.10")];
    let operations = [
        state(AddressFamily::Ipv4),
        default(AddressFamily::Ipv4, Action::Deny),
    ];
    assert_eq!(outcome(&operations, ssh(), &addresses), Outcome::Dropped);
}

#[test]
fn a_local_address_no_interface_holds_leaves_the_ingress_unknown() {
    let operations = [
        rule(RuleSpec {
            interfaces: &["eth0"],
            ..RuleSpec::default()
        }),
        default(AddressFamily::Ipv4, Action::Deny),
    ];
    assert_eq!(outcome(&operations, ssh(), &[]), Outcome::Unknown);
}

#[test]
fn own_dstnat_applies_before_input() {
    let open = |nat: PlanOperation| [state(AddressFamily::Ipv4), nat];
    // Another port on this host: ManyFW cannot tell what answers there.
    let moved = open(dstnat(NatAction::Redirect, 22, None, Some(2222)));
    assert_eq!(outcome(&moved, ssh(), &host()), Outcome::Unknown);
    // Another host.
    let away = open(dstnat(NatAction::Dnat, 22, Some("10.9.9.9"), None));
    assert_eq!(outcome(&away, ssh(), &host()), Outcome::Diverted);
    // Other ports are untouched.
    let other = open(dstnat(NatAction::Dnat, 80, Some("10.9.9.9"), None));
    assert_eq!(outcome(&other, ssh(), &host()), Outcome::Accepted);
    // IPv4 translation never touches IPv6.
    let v6 = connection("2001:db8:5::5", "2001:db8::10", 22);
    assert_eq!(outcome(&away, v6, &host()), Outcome::Accepted);
    // A translation to this host keeps the port: INPUT decides, and the
    // derived accept admits it over the deny default.
    let kept = [
        state(AddressFamily::Ipv4),
        dstnat(NatAction::Dnat, 22, Some("198.51.100.10"), None),
        derived_accept(22, "198.51.100.10"),
        default(AddressFamily::Ipv4, Action::Deny),
    ];
    // Admitted, but delivered to another address.
    assert_eq!(outcome(&kept, ssh(), &host()), Outcome::Unknown);
    let without_accept = [kept[0].clone(), kept[1].clone(), kept[3].clone()];
    assert_eq!(outcome(&without_accept, ssh(), &host()), Outcome::Dropped);
}

fn redirect_accept(port: u16) -> PlanOperation {
    let mut accept = derived_accept(port, "192.0.2.10");
    let PlanOperation::EnsureTranslationAccept {
        to_address,
        redirect_targets,
        ..
    } = &mut accept
    else {
        unreachable!()
    };
    *to_address = None;
    *redirect_targets = ["192.0.2.10/32", "192.0.2.11/32", "198.51.100.10/32"]
        .map(|net| net.parse().unwrap())
        .to_vec();
    accept
}

/// `eth0` with a secondary address after its primary one, in the kernel's
/// dump order.
fn with_secondary() -> Vec<HeldAddress> {
    let mut addresses = host();
    addresses.push(held("eth0", "192.0.2.11"));
    addresses
}

fn under(action: Action, nat: PlanOperation, accept: PlanOperation) -> [PlanOperation; 4] {
    [
        state(AddressFamily::Ipv4),
        nat,
        accept,
        default(AddressFamily::Ipv4, action),
    ]
}

/// `ct status dnat` is set only when the translation changes the tuple
/// (`nf_nat_setup_info`), so a redirect that keeps the port of a connection
/// to the interface's primary address is not admitted by its derived accept.
#[test]
fn a_redirect_that_leaves_the_tuple_unchanged_is_not_admitted_by_its_derived_accept() {
    for to_port in [None, Some(22)] {
        let nat = dstnat(NatAction::Redirect, 22, None, to_port);
        let denied = under(Action::Deny, nat.clone(), redirect_accept(22));
        let assessment = simulate_new_connection(&denied, ssh(), &with_secondary(), None);
        assert_eq!(
            assessment.outcome,
            Outcome::Dropped,
            "{}",
            assessment.detail
        );
        assert!(
            assessment.detail.contains("IPv4 INPUT default"),
            "{}",
            assessment.detail
        );
        let rejected = under(Action::Reject, nat.clone(), redirect_accept(22));
        assert_eq!(outcome(&rejected, ssh(), &host()), Outcome::Rejected);
        let open = under(Action::Allow, nat.clone(), redirect_accept(22));
        assert_eq!(outcome(&open, ssh(), &host()), Outcome::Accepted);
        // An explicit allow of the port admits it, translated or not.
        let mut allowed = denied.to_vec();
        allowed.insert(1, rule(RuleSpec::default()));
        let assessment = simulate_new_connection(&allowed, ssh(), &host(), None);
        assert_eq!(assessment.outcome, Outcome::Accepted);
        assert_eq!(assessment.detail, "accepted by rule `rule`");
    }
}

#[test]
fn a_redirect_of_a_secondary_address_changes_it_to_the_primary_one() {
    let nat = dstnat(NatAction::Redirect, 22, None, None);
    let denied = under(Action::Deny, nat.clone(), redirect_accept(22));
    let secondary = connection("203.0.113.5", "192.0.2.11", 22);
    let assessment = simulate_new_connection(&denied, secondary, &with_secondary(), None);
    assert_eq!(
        assessment.outcome,
        Outcome::Unknown,
        "{}",
        assessment.detail
    );
    assert!(
        assessment
            .detail
            .contains("delivers it to 192.0.2.10, and what listens there is not known"),
        "{}",
        assessment.detail
    );
    // The redirect delivers to the primary address, so a deny naming the
    // dialled secondary address no longer matches, one naming the primary does.
    let deny_of = |address| {
        let mut operations = denied.to_vec();
        operations.insert(
            1,
            rule(RuleSpec {
                action: Action::Deny,
                destinations: &[address],
                ..RuleSpec::default()
            }),
        );
        outcome(&operations, secondary, &with_secondary())
    };
    assert_eq!(deny_of("192.0.2.11/32"), Outcome::Unknown);
    assert_eq!(deny_of("192.0.2.10/32"), Outcome::Dropped);
}

/// A kept-port translation that changes the address: the management listener
/// may be bound to the dialled address only, so without the listening sockets
/// it is never accepted.
#[test]
fn a_changed_destination_address_is_never_accepted_without_the_listeners() {
    for nat in [
        dstnat(NatAction::Dnat, 22, Some("198.51.100.10"), None),
        dstnat(NatAction::Dnat, 22, Some("198.51.100.10"), Some(22)),
    ] {
        let open = under(
            Action::Allow,
            nat.clone(),
            derived_accept(22, "198.51.100.10"),
        );
        assert_eq!(outcome(&open, ssh(), &host()), Outcome::Unknown);
        let mut allowed = open.to_vec();
        allowed.insert(1, rule(RuleSpec::default()));
        assert_eq!(outcome(&allowed, ssh(), &host()), Outcome::Unknown);
        // What the plan drops stays dropped.
        let mut denied = open.to_vec();
        denied.insert(
            1,
            rule(RuleSpec {
                action: Action::Deny,
                ..RuleSpec::default()
            }),
        );
        assert_eq!(outcome(&denied, ssh(), &host()), Outcome::Dropped);
    }
}

/// The kernel drops a redirected packet whose input interface has no IPv4
/// address, so with the interface unknown a redirect is never accepted.
#[test]
fn a_redirect_whose_ingress_is_unknown_is_never_accepted() {
    let nat = dstnat(NatAction::Redirect, 22, None, None);
    let mut shared = host();
    shared.push(held("eth2", "192.0.2.10"));
    // The dialled address is this host's only one, on `lo`.
    let only_on_lo = vec![held("lo", "127.0.0.1"), held("lo", "192.0.2.10")];
    for addresses in [shared, only_on_lo, Vec::new()] {
        for action in [Action::Allow, Action::Deny] {
            let operations = under(action, nat.clone(), redirect_accept(22));
            let outcome = outcome(&operations, ssh(), &addresses);
            match action {
                Action::Allow => assert_eq!(outcome, Outcome::Unknown, "{addresses:?}"),
                _ => assert_ne!(outcome, Outcome::Accepted, "{addresses:?}"),
            }
        }
    }
    // A redirect of another port says nothing about this one.
    let other = under(
        Action::Allow,
        dstnat(NatAction::Redirect, 80, None, None),
        redirect_accept(80),
    );
    assert_eq!(outcome(&other, ssh(), &[]), Outcome::Accepted);
}

#[test]
fn a_dnat_to_the_dialled_address_and_port_is_not_admitted_by_its_derived_accept() {
    for to_port in [None, Some(22)] {
        let nat = dstnat(NatAction::Dnat, 22, Some("192.0.2.10"), to_port);
        let accept = derived_accept(22, "192.0.2.10");
        let denied = under(Action::Deny, nat.clone(), accept.clone());
        assert_eq!(outcome(&denied, ssh(), &host()), Outcome::Dropped);
        let open = under(Action::Allow, nat.clone(), accept.clone());
        assert_eq!(outcome(&open, ssh(), &host()), Outcome::Accepted);
        let mut allowed = denied.to_vec();
        allowed.insert(1, rule(RuleSpec::default()));
        assert_eq!(outcome(&allowed, ssh(), &host()), Outcome::Accepted);
    }
}

#[test]
fn a_tuple_preserving_redirect_is_no_evidence_against_a_listener_cut() {
    let listeners = [Listener {
        address: ip("192.0.2.10"),
        port: 22,
    }];
    // The connection's ingress is not known: the redirect may change it.
    let operations = under(
        Action::Deny,
        dstnat(NatAction::Redirect, 22, None, None),
        redirect_accept(22),
    );
    assert!(cut_listeners(&operations, &listeners, &host()).is_empty());
}

fn cut(listener: Listener, family: AddressFamily) -> CutListener {
    CutListener { listener, family }
}

#[test]
fn any_remote_source_listeners_are_reported_only_when_every_source_is_cut() {
    let listeners = [
        Listener {
            address: ip("0.0.0.0"),
            port: 22,
        },
        Listener {
            address: ip("::"),
            port: 22,
        },
        Listener {
            address: ip("127.0.0.1"),
            port: 22,
        },
    ];
    let closed = [
        state(AddressFamily::Ipv4),
        state(AddressFamily::Ipv6),
        default(AddressFamily::Ipv4, Action::Deny),
        default(AddressFamily::Ipv6, Action::Deny),
    ];
    // The IPv6 wildcard may be dual-stack: both of its families are judged.
    assert_eq!(
        cut_listeners(&closed, &listeners, &host()),
        [
            cut(listeners[0], AddressFamily::Ipv4),
            cut(listeners[1], AddressFamily::Ipv4),
            cut(listeners[1], AddressFamily::Ipv6),
        ]
    );
    let only_v4_closed = [
        state(AddressFamily::Ipv4),
        default(AddressFamily::Ipv4, Action::Deny),
    ];
    assert_eq!(
        cut_listeners(&only_v4_closed, &listeners[1..2], &host()),
        [cut(listeners[1], AddressFamily::Ipv4)]
    );
    // One allowed source keeps the IPv4 listener reachable.
    let allowed = [
        state(AddressFamily::Ipv4),
        rule(RuleSpec {
            sources: &["10.0.0.0/8"],
            ..RuleSpec::default()
        }),
        default(AddressFamily::Ipv4, Action::Deny),
    ];
    assert!(cut_listeners(&allowed, &listeners[..1], &host()).is_empty());
    // A deny of every source cuts it, whatever the default is.
    let denied = [rule(RuleSpec {
        action: Action::Deny,
        sources: &["0.0.0.0/0"],
        ..RuleSpec::default()
    })];
    assert_eq!(cut_listeners(&denied, &listeners[..1], &host()).len(), 1);
    // A deny of some sources does not.
    let partial = [rule(RuleSpec {
        action: Action::Deny,
        sources: &["10.0.0.0/8"],
        ..RuleSpec::default()
    })];
    assert!(cut_listeners(&partial, &listeners, &host()).is_empty());
}

fn listening(address: &str, port: u16) -> ListeningSocket {
    ListeningSocket {
        address: ip(address),
        port,
        v6_only: ip(address).is_ipv6().then_some(true),
        device_bound: false,
    }
}

/// `dnat` of SSH to another address this host holds.
fn moved_to_local(default: Action) -> [PlanOperation; 4] {
    under(
        default,
        dstnat(NatAction::Dnat, 22, Some("198.51.100.10"), None),
        derived_accept(22, "198.51.100.10"),
    )
}

/// The one socket that answered on the dialled address answers on the new one.
#[test]
fn one_wildcard_socket_serving_both_addresses_answers_it() {
    let dual = ListeningSocket {
        v6_only: Some(false),
        ..listening("::", 22)
    };
    for listeners in [
        vec![listening("0.0.0.0", 22)],
        vec![listening("::ffff:0.0.0.0", 22)],
        vec![dual],
        // Sockets that can answer neither address do not matter.
        vec![
            listening("0.0.0.0", 22),
            listening("127.0.0.1", 22),
            listening("::", 22),
            listening("198.51.100.10", 2222),
        ],
    ] {
        for default in [Action::Allow, Action::Deny] {
            let assessment =
                simulate_new_connection(&moved_to_local(default), ssh(), &host(), Some(&listeners));
            assert_eq!(assessment.outcome, Outcome::Accepted, "{listeners:?}");
        }
        // The rest of the chain still decides.
        let mut denied = moved_to_local(Action::Allow).to_vec();
        denied.insert(
            1,
            rule(RuleSpec {
                action: Action::Deny,
                ..RuleSpec::default()
            }),
        );
        assert_eq!(
            simulate_new_connection(&denied, ssh(), &host(), Some(&listeners)).outcome,
            Outcome::Dropped
        );
    }
}

/// Another socket on the new address may be another service, which only
/// confirming over the translated path would show.
#[test]
fn a_different_socket_on_the_new_address_is_never_accepted() {
    let wildcard = listening("0.0.0.0", 22);
    let dialled = listening("192.0.2.10", 22);
    let translated = listening("198.51.100.10", 22);
    let device = ListeningSocket {
        device_bound: true,
        ..wildcard
    };
    let dual = ListeningSocket {
        v6_only: Some(false),
        ..listening("::", 22)
    };
    for listeners in [
        vec![translated],
        vec![listening("::ffff:198.51.100.10", 22)],
        vec![dialled, translated],
        // SO_REUSEPORT lets these coexist.
        vec![wildcard, translated],
        vec![wildcard, dialled],
        vec![wildcard, wildcard],
        vec![wildcard, dual],
        vec![wildcard, device],
    ] {
        let assessment = simulate_new_connection(
            &moved_to_local(Action::Allow),
            ssh(),
            &host(),
            Some(&listeners),
        );
        assert_eq!(assessment.outcome, Outcome::Unknown, "{listeners:?}");
        assert!(
            assessment.detail.contains(
                "a different listening socket than the one serving 192.0.2.10:22 may answer on 198.51.100.10:22"
            ),
            "{}",
            assessment.detail
        );
    }
}

#[test]
fn a_complete_read_without_a_matching_listener_is_a_cut() {
    let unknown_v6_only = ListeningSocket {
        v6_only: None,
        ..listening("::", 22)
    };
    for listeners in [
        vec![],
        // Bound to the dialled address only.
        vec![listening("192.0.2.10", 22)],
        vec![listening("::", 22)],
        vec![unknown_v6_only],
        vec![listening("0.0.0.0", 2222)],
    ] {
        let assessment = simulate_new_connection(
            &moved_to_local(Action::Allow),
            ssh(),
            &host(),
            Some(&listeners),
        );
        assert_eq!(assessment.outcome, Outcome::Rejected, "{listeners:?}");
        assert!(
            assessment
                .detail
                .contains("nothing listens on 198.51.100.10:22"),
            "{}",
            assessment.detail
        );
    }
}

#[test]
fn a_listener_bound_to_a_device_proves_nothing() {
    for address in ["0.0.0.0", "198.51.100.10"] {
        let bound = ListeningSocket {
            device_bound: true,
            ..listening(address, 22)
        };
        let assessment = simulate_new_connection(
            &moved_to_local(Action::Allow),
            ssh(),
            &host(),
            Some(&[bound]),
        );
        assert_eq!(assessment.outcome, Outcome::Unknown);
        assert!(assessment.detail.contains("network device"));
    }
}

/// The listeners settle only a changed address: a moved port and a redirect
/// with no known input interface stay unknown, and an unchanged tuple is
/// judged as without them.
#[test]
fn listeners_change_no_other_verdict() {
    let everywhere = [listening("0.0.0.0", 22), listening("0.0.0.0", 2222)];
    let judged = |operations: &[PlanOperation], addresses: &[HeldAddress], listeners| {
        simulate_new_connection(operations, ssh(), addresses, listeners).outcome
    };
    let moved_port = under(
        Action::Allow,
        dstnat(NatAction::Redirect, 22, None, Some(2222)),
        redirect_accept(22),
    );
    assert_eq!(
        judged(&moved_port, &host(), Some(&everywhere[..])),
        Outcome::Unknown
    );
    let unknown_ingress = under(
        Action::Allow,
        dstnat(NatAction::Redirect, 22, None, None),
        redirect_accept(22),
    );
    assert_eq!(
        judged(&unknown_ingress, &[], Some(&everywhere[..])),
        Outcome::Unknown
    );
    // Nothing listens, and nothing was translated.
    let unchanged = under(
        Action::Deny,
        dstnat(NatAction::Dnat, 22, Some("192.0.2.10"), None),
        derived_accept(22, "192.0.2.10"),
    );
    assert_eq!(judged(&unchanged, &host(), Some(&[][..])), Outcome::Dropped);
    // A redirect from a secondary address to the primary one.
    let secondary = connection("203.0.113.5", "192.0.2.11", 22);
    let redirect = under(
        Action::Deny,
        dstnat(NatAction::Redirect, 22, None, None),
        redirect_accept(22),
    );
    let answer = |listeners: &[ListeningSocket]| {
        simulate_new_connection(&redirect, secondary, &with_secondary(), Some(listeners)).outcome
    };
    assert_eq!(answer(&everywhere), Outcome::Accepted);
    assert_eq!(answer(&[listening("192.0.2.11", 22)]), Outcome::Rejected);
    assert_eq!(answer(&[listening("192.0.2.10", 22)]), Outcome::Unknown);
}
