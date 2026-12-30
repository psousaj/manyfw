use super::*;
use netlink_packet_route::{
    address::{AddressHeader, AddressMessage},
    link::{LinkFlags, LinkHeader},
    route::{RouteHeader, RouteMessage, RouteProtocol, RouteScope},
};

#[test]
fn link_admin_and_operational_states_remain_distinct() {
    let mut message = LinkMessage::default();
    message.header = LinkHeader {
        index: 4,
        flags: LinkFlags::Up,
        ..Default::default()
    };
    message.attributes = vec![
        LinkAttribute::IfName("eth0".into()),
        LinkAttribute::OperState(KernelLinkState::Down),
    ];

    let (records, partial) = map_links(vec![message]).unwrap();
    assert!(!partial);
    assert_eq!(records[0].name, "eth0");
    assert_eq!(records[0].index, 4);
    assert_eq!(records[0].administrative_state, InterfaceState::Up);
    assert_eq!(records[0].operational_state, InterfaceState::Down);
}

/// An enslaved link proves nothing about its ingress (ADR-0007, 2026-12-30).
#[test]
fn a_links_master_is_reported() {
    let link = |index, attributes| {
        let mut message = LinkMessage::default();
        message.header.index = index;
        message.attributes = attributes;
        message
    };
    let (records, _) = map_links(vec![
        link(
            5,
            vec![
                LinkAttribute::IfName("tun0".into()),
                LinkAttribute::Controller(7),
            ],
        ),
        link(6, vec![LinkAttribute::IfName("tun1".into())]),
    ])
    .unwrap();
    assert_eq!(records[0].master, Some(7));
    assert_eq!(records[1].master, None);
}

/// The lockout check gates on this kind.
#[test]
fn a_vrf_link_has_the_kind_vrf() {
    use netlink_packet_route::link::{InfoKind, LinkInfo};
    let mut message = LinkMessage::default();
    message.header.index = 7;
    message.attributes = vec![
        LinkAttribute::IfName("vrf-red".into()),
        LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::Vrf)]),
    ];
    let (records, _) = map_links(vec![message]).unwrap();
    assert_eq!(records[0].kind.as_deref(), Some("vrf"));
}

#[test]
fn address_mapping_preserves_family_prefix_scope_and_interface() {
    let mut ipv4 = AddressMessage::default();
    ipv4.header = AddressHeader {
        family: AddressFamily::Inet,
        prefix_len: 24,
        index: 7,
        scope: KernelAddressScope::Universe,
        ..Default::default()
    };
    ipv4.attributes = vec![
        AddressAttribute::Address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0))),
        AddressAttribute::Local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 17))),
    ];

    let mut ipv6 = AddressMessage::default();
    ipv6.header = AddressHeader {
        family: AddressFamily::Inet6,
        prefix_len: 64,
        index: 7,
        scope: KernelAddressScope::Link,
        ..Default::default()
    };
    ipv6.attributes = vec![AddressAttribute::Address(IpAddr::V6(
        "fe80::17".parse().unwrap(),
    ))];

    let names = BTreeMap::from([(7, "eth0".into())]);
    let (records, partial) = map_addresses(vec![ipv4, ipv6], &names);

    assert!(!partial);
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].address, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 17)));
    assert_eq!(records[0].prefix_length, Some(24));
    assert_eq!(records[0].scope, AddressScope::Universe);
    assert_eq!(records[0].interface_name.as_deref(), Some("eth0"));
    assert_eq!(records[1].address, IpAddr::V6("fe80::17".parse().unwrap()));
    assert_eq!(records[1].prefix_length, Some(64));
    assert_eq!(records[1].scope, AddressScope::Link);
    assert_eq!(records[1].interface_index, Some(7));
}

fn inet_header(family: u8, state: u8, address: IpAddr, port: u16) -> InetResponseHeader {
    InetResponseHeader {
        family,
        state,
        timer: None,
        socket_id: SocketId {
            source_port: port,
            destination_port: 0,
            source_address: address,
            destination_address: address,
            interface_id: 0,
            cookie: [0; 8],
        },
        recv_queue: 0,
        send_queue: 0,
        uid: 0,
        inode: 0,
    }
}

#[test]
fn socket_diagnostics_distinguish_tcp_listeners_and_udp_bound_sockets() {
    let tcp = map_socket_response(
        inet_header(AF_INET, TCP_LISTEN, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443),
        AF_INET,
        IPPROTO_TCP,
    )
    .unwrap()
    .unwrap();
    assert_eq!(tcp.protocol, TransportProtocol::Tcp);
    assert_eq!(tcp.family, IpFamily::Ipv4);
    assert!(tcp.wildcard);
    assert_eq!(tcp.owner, SocketOwner::Unknown);

    let established = map_socket_response(
        inet_header(AF_INET, 1, IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        AF_INET,
        IPPROTO_TCP,
    )
    .unwrap();
    assert!(established.is_none());

    let udp = map_socket_response(
        inet_header(AF_INET6, 7, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 53),
        AF_INET6,
        IPPROTO_UDP,
    )
    .unwrap()
    .unwrap();
    assert_eq!(udp.protocol, TransportProtocol::Udp);
    assert_eq!(udp.family, IpFamily::Ipv6);
    assert!(udp.wildcard);
    assert_eq!(udp.port, 53);
}

/// `INET_DIAG_SKV6ONLY` and the bound interface index of a TCP socket.
#[test]
fn tcp_socket_mapping_reads_v6only_and_the_bound_device() {
    use netlink_packet_sock_diag::inet::{InetResponse, nlas::Nla};
    let response = |v6_only: Option<bool>, interface_id| {
        let mut header = inet_header(AF_INET6, TCP_LISTEN, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 22);
        header.socket_id.interface_id = interface_id;
        let mut response = InetResponse {
            header,
            nlas: Default::default(),
        };
        response.nlas.extend(v6_only.map(Nla::SkV6Only));
        map_tcp_socket(response)
    };
    let plain = response(None, 0);
    assert!(plain.listening && !plain.device_bound);
    assert_eq!(plain.v6_only, None);
    assert_eq!(response(Some(false), 0).v6_only, Some(false));
    assert_eq!(response(Some(true), 0).v6_only, Some(true));
    assert!(response(None, 3).device_bound);
}

#[test]
fn route_dump_mapping_preserves_family_table_gateway_and_interface() {
    let mut message = RouteMessage::default();
    message.header = RouteHeader {
        address_family: AddressFamily::Inet,
        destination_prefix_length: 24,
        table: 254,
        protocol: RouteProtocol::Static,
        scope: RouteScope::Universe,
        kind: KernelRouteType::Unicast,
        ..Default::default()
    };
    message.attributes = vec![
        RouteAttribute::Destination(RouteAddress::Inet(Ipv4Addr::new(192, 0, 2, 0))),
        RouteAttribute::Gateway(RouteAddress::Inet(Ipv4Addr::new(192, 0, 2, 1))),
        RouteAttribute::Oif(7),
        RouteAttribute::Table(100),
        RouteAttribute::Priority(25),
    ];
    let names = BTreeMap::from([(7, "eth0".to_owned())]);

    let (route, gaps) = map_route(message, &names).unwrap();
    assert!(gaps.is_empty(), "{gaps:?}");
    assert_eq!(route.family, IpFamily::Ipv4);
    assert_eq!(route.destination, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)));
    assert_eq!(route.prefix_length, 24);
    assert_eq!(route.gateway, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
    assert_eq!(route.interface_index, Some(7));
    assert_eq!(route.interface_name.as_deref(), Some("eth0"));
    assert_eq!(route.table, Some(100));
    assert_eq!(route.metric, Some(25));
    assert_eq!(route.route_type, RouteType::Unicast);
}

#[test]
fn address_mapping_keeps_the_kernel_dump_order() {
    let message = |last| {
        let mut message = AddressMessage::default();
        message.header = AddressHeader {
            family: AddressFamily::Inet,
            prefix_len: 24,
            index: 7,
            scope: KernelAddressScope::Universe,
            ..Default::default()
        };
        message.attributes = vec![AddressAttribute::Local(IpAddr::V4(Ipv4Addr::new(
            192, 0, 2, last,
        )))];
        message
    };

    let names = BTreeMap::from([(7, "eth0".into())]);
    let (records, _) = map_addresses(vec![message(200), message(10), message(99)], &names);

    assert_eq!(
        records
            .iter()
            .map(|record| record.address.to_string())
            .collect::<Vec<_>>(),
        ["192.0.2.200", "192.0.2.10", "192.0.2.99"]
    );
}

#[test]
fn a_dump_marked_interrupted_on_any_reply_is_not_accepted() {
    use route_netlink::{DoneMessage, NetlinkHeader, NetlinkMessage, NetlinkPayload};
    let reply = |flags, payload| {
        let mut header = NetlinkHeader::default();
        header.flags = flags;
        NetlinkMessage::new(header, payload)
    };
    let link = |flags| {
        reply(
            flags,
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(LinkMessage::default())),
        )
    };
    let done = |flags, code| {
        let mut done = DoneMessage::default();
        done.code = code;
        reply(flags, NetlinkPayload::Done(done))
    };
    let interrupted = route_netlink::NLM_F_DUMP_INTR;

    assert_eq!(dump_replies(vec![link(0), done(0, 0)]).unwrap().len(), 1);
    for replies in [
        vec![link(interrupted), done(0, 0)],
        vec![link(0), done(interrupted, 0)],
        // Cut short: no `Done`.
        vec![link(0)],
    ] {
        assert_eq!(dump_replies(replies), Err(HostSourceError::Interrupted));
    }
    assert_eq!(
        dump_replies(vec![done(0, -libc::EPERM)]),
        Err(HostSourceError::PermissionDenied)
    );
}

/// One netlink datagram of `messages`, as the kernel packs them.
fn datagram(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for message in messages {
        bytes.extend_from_slice(message);
        bytes.resize(bytes.len().div_ceil(4) * 4, 0);
    }
    bytes
}

/// A netlink message of `message_type` with sequence number `sequence`.
fn wire(message_type: u16, sequence: u32, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(16 + payload.len()).unwrap();
    let mut bytes = length.to_ne_bytes().to_vec();
    bytes.extend_from_slice(&message_type.to_ne_bytes());
    bytes.extend_from_slice(&2_u16.to_ne_bytes()); // NLM_F_MULTI
    bytes.extend_from_slice(&sequence.to_ne_bytes());
    bytes.extend_from_slice(&0_u32.to_ne_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_NEWROUTE: u16 = 24;

/// netlink-proto logs and drops a message it cannot decode and still
/// completes the dump, so a lost route read as a complete dump. Here it
/// fails the dump.
#[test]
fn an_undecodable_message_fails_the_dump() {
    let link = wire(RTM_NEWLINK, 1, &[0; 16]);
    let done = wire(NLMSG_DONE, 1, &0_i32.to_ne_bytes());

    let mut replies = Vec::new();
    assert_eq!(
        decode_datagram(&datagram(&[link.clone(), done.clone()]), 1, &mut replies),
        Ok(true)
    );
    assert_eq!(dump_replies(replies).unwrap().len(), 1);
    // No `Done` yet: more datagrams follow.
    let mut replies = Vec::new();
    assert_eq!(
        decode_datagram(&datagram(std::slice::from_ref(&link)), 1, &mut replies),
        Ok(false)
    );

    let fails = |bytes: Vec<u8>, needle: &str| {
        let result = decode_datagram(&bytes, 1, &mut Vec::new());
        let Err(HostSourceError::Malformed(reason)) = &result else {
            panic!("{needle}: {result:?}");
        };
        assert!(reason.contains(needle), "{reason}");
    };
    // A route message shorter than its header, before a valid `Done`.
    fails(
        datagram(&[
            link.clone(),
            wire(RTM_NEWROUTE, 1, &[2, 0, 0, 0]),
            done.clone(),
        ]),
        "netlink message type 24 could not be decoded",
    );
    // An attribute that overruns its message.
    let mut route = [0_u8; 12].to_vec();
    route.extend_from_slice(&[200, 0, 1, 0]);
    fails(
        datagram(&[wire(RTM_NEWROUTE, 1, &route), done.clone()]),
        "type 24 could not be decoded",
    );
    // A length beyond the datagram, a reply to another request, and a
    // datagram cut inside a header.
    let mut cut = link.clone();
    cut.truncate(20);
    fails(cut, "could not be decoded");
    fails(wire(RTM_NEWLINK, 9, &[0; 16]), "sequence number 9");
    fails(vec![0; 7], "could not be decoded");
}

fn route_message(attributes: Vec<RouteAttribute>) -> RouteMessage {
    let mut message = RouteMessage::default();
    message.header = RouteHeader {
        address_family: AddressFamily::Inet,
        destination_prefix_length: 24,
        table: 254,
        protocol: RouteProtocol::Static,
        scope: RouteScope::Universe,
        kind: KernelRouteType::Unicast,
        ..Default::default()
    };
    message.attributes = vec![RouteAttribute::Destination(RouteAddress::Inet(
        Ipv4Addr::new(198, 51, 100, 0),
    ))];
    message.attributes.extend(attributes);
    message
}

/// Each condition that marks a route partial names itself.
#[test]
fn a_route_the_record_cannot_state_says_why() {
    use netlink_packet_route::route::{
        RouteLwEnCapType, RouteMfcStats, RouteMplsTtlPropagation, RouteNextHop, RouteVia,
    };
    let gaps = |message: RouteMessage| map_route(message, &Default::default()).unwrap().1;
    assert_eq!(gaps(route_message(Vec::new())), Vec::<String>::new());
    let attribute = |value| gaps(route_message(vec![value]));
    for (value, name) in [
        (
            RouteAttribute::Source(RouteAddress::Inet(Ipv4Addr::LOCALHOST)),
            "RTA_SRC (2)",
        ),
        (RouteAttribute::Iif(3), "RTA_IIF (3)"),
        (
            RouteAttribute::MultiPath(vec![RouteNextHop::default()]),
            "RTA_MULTIPATH (9)",
        ),
        (RouteAttribute::Mark(1), "RTA_MARK (16)"),
        (
            RouteAttribute::MfcStats(RouteMfcStats::parse(&[0; 24]).unwrap()),
            "RTA_MFC_STATS (17)",
        ),
        (
            RouteAttribute::Via(RouteVia::Inet6("fe80::1".parse().unwrap())),
            "RTA_VIA (18)",
        ),
        (
            RouteAttribute::NewDestination(Vec::new()),
            "RTA_NEWDST (19)",
        ),
        (
            RouteAttribute::EncapType(RouteLwEnCapType::Seg6Local),
            "RTA_ENCAP_TYPE (21)",
        ),
        (RouteAttribute::Encap(Vec::new()), "RTA_ENCAP (22)"),
        (RouteAttribute::Uid(0), "RTA_UID (25)"),
        (
            RouteAttribute::TtlPropagate(RouteMplsTtlPropagation::Enabled),
            "RTA_TTL_PROPAGATE (26)",
        ),
        (RouteAttribute::IpProto(6), "RTA_IP_PROTO (27)"),
        (RouteAttribute::Sport(1), "RTA_SPORT (28)"),
        (RouteAttribute::Dport(1), "RTA_DPORT (29)"),
        (RouteAttribute::Flowlabel(1), "RTA_FLOWLABEL (31)"),
    ] {
        assert_eq!(attribute(value), [format!("attribute {name}")]);
    }
    // An attribute this reader does not decode, a realm included.
    for (kind, name) in [(11, "RTA_FLOW (11)"), (200, "RTA_UNKNOWN (200)")] {
        use netlink_packet_core::DefaultNla;
        assert_eq!(
            attribute(RouteAttribute::Other(DefaultNla::new(kind, vec![0; 4]))),
            [format!("attribute {name}")]
        );
    }
    assert_eq!(
        attribute(RouteAttribute::Oif(0)),
        ["output interface index 0"]
    );
    assert_eq!(
        attribute(RouteAttribute::Gateway(RouteAddress::Other(vec![1]))),
        ["unreadable gateway (RTA_GATEWAY)"]
    );
    let mut message = route_message(Vec::new());
    message.header.tos = 0x10;
    message.header.source_prefix_length = 24;
    message.header.kind = KernelRouteType::Nat;
    assert_eq!(
        gaps(message),
        [
            "type of service 0x10",
            "source prefix length 24",
            "unclassified route type Nat"
        ]
    );
}

/// A default route of `family` through an RA-style next hop, as systemd-networkd
/// installs it, with `attributes` after the destination.
fn default_route(ipv6: bool, attributes: Vec<RouteAttribute>) -> RouteMessage {
    let mut message = route_message(Vec::new());
    message.header.destination_prefix_length = 0;
    if ipv6 {
        message.header.address_family = AddressFamily::Inet6;
    }
    message.attributes = attributes;
    message
}

fn next_hop(ipv6: bool) -> Vec<RouteAttribute> {
    let gateway = if ipv6 {
        RouteAddress::Inet6("fe80::2".parse().unwrap())
    } else {
        RouteAddress::Inet(Ipv4Addr::new(192, 0, 2, 1))
    };
    vec![RouteAttribute::Gateway(gateway), RouteAttribute::Oif(2)]
}

/// With `net.ipv4.nexthop_compat_mode` on, a route through a single nexthop
/// object states its next hop itself and reads like any other route.
#[test]
fn a_nexthop_object_route_that_states_its_next_hop_is_complete() {
    let names = BTreeMap::from([(2, "enp0s2".to_owned())]);
    for ipv6 in [false, true] {
        let plain = map_route(default_route(ipv6, next_hop(ipv6)), &names).unwrap();
        let mut attributes = vec![RouteAttribute::NhId(1_690_221_460)];
        attributes.extend(next_hop(ipv6));
        let through_object = map_route(default_route(ipv6, attributes.clone()), &names).unwrap();
        assert_eq!(through_object, plain);
        assert!(through_object.1.is_empty(), "{:?}", through_object.1);
        assert_eq!(through_object.0.interface_name.as_deref(), Some("enp0s2"));
        assert!(through_object.0.gateway.is_some());

        let local = |attributes| local_route_fact(&default_route(ipv6, attributes)).unwrap();
        assert_eq!(local(attributes), local(next_hop(ipv6)));
    }
}

/// Without `RTA_OIF` (compat mode off) the record does not state where the
/// packet goes.
#[test]
fn a_nexthop_object_route_that_states_no_next_hop_is_partial() {
    const UNSTATED: &str = "attribute RTA_NH_ID (30) without RTA_OIF: the next hop is not \
                            stated in the record (see net.ipv4.nexthop_compat_mode)";
    for ipv6 in [false, true] {
        let gaps = |attributes| {
            map_route(default_route(ipv6, attributes), &Default::default())
                .unwrap()
                .1
        };
        assert_eq!(gaps(vec![RouteAttribute::NhId(7)]), [UNSTATED]);
        assert_eq!(
            gaps(vec![RouteAttribute::NhId(7), RouteAttribute::Oif(0)]),
            [UNSTATED, "output interface index 0"]
        );
    }
}

/// The compat expansion of a group or of a next hop the record cannot state
/// stays partial by its own attribute.
#[test]
fn a_nexthop_object_route_keeps_every_other_gap() {
    use netlink_packet_route::route::{RouteLwEnCapType, RouteNextHop, RouteVia};
    let gaps = |attributes| {
        map_route(route_message(attributes), &Default::default())
            .unwrap()
            .1
    };
    // A group: `RTA_MULTIPATH` and no top-level `RTA_OIF`.
    assert_eq!(
        gaps(vec![
            RouteAttribute::NhId(7),
            RouteAttribute::MultiPath(vec![RouteNextHop::default()]),
        ]),
        ["attribute RTA_MULTIPATH (9)"]
    );
    assert_eq!(
        gaps(vec![
            RouteAttribute::NhId(7),
            RouteAttribute::Oif(2),
            RouteAttribute::EncapType(RouteLwEnCapType::Seg6Local),
            RouteAttribute::Encap(Vec::new()),
        ]),
        ["attribute RTA_ENCAP_TYPE (21)", "attribute RTA_ENCAP (22)"]
    );
    assert_eq!(
        gaps(vec![
            RouteAttribute::NhId(7),
            RouteAttribute::Via(RouteVia::Inet6("fe80::1".parse().unwrap())),
            RouteAttribute::Oif(2),
        ]),
        ["attribute RTA_VIA (18)"]
    );
}

/// A route type that discards or passes on needs no next hop: the kernel
/// types a blackhole nexthop's route as blackhole.
#[test]
fn a_discarding_route_through_a_nexthop_object_reads_as_without_it() {
    for kind in [
        KernelRouteType::BlackHole,
        KernelRouteType::Unreachable,
        KernelRouteType::Prohibit,
        KernelRouteType::Throw,
    ] {
        for ipv6 in [false, true] {
            let mapped = |attributes| {
                let mut message = default_route(ipv6, attributes);
                message.header.kind = kind;
                map_route(message, &Default::default()).unwrap()
            };
            let through_object = mapped(vec![RouteAttribute::NhId(7)]);
            assert!(through_object.1.is_empty(), "{:?}", through_object.1);
            assert_eq!(through_object, mapped(Vec::new()));
        }
    }
}

/// The dump's details name each partial route by what identifies it, and
/// stay bounded.
#[test]
fn route_details_name_the_route_and_are_bounded() {
    let mapped = |message| map_route(message, &Default::default()).unwrap();
    let (route, gaps) = mapped(route_message(vec![
        RouteAttribute::Mark(1),
        RouteAttribute::Table(1000),
    ]));
    assert_eq!(
        route_detail(&route, &gaps),
        "route 198.51.100.0/24 table 1000 type Unicast (IPv4): attribute RTA_MARK (16)"
    );
    let mut details = (0..30).map(|index| format!("route {index}")).collect();
    bound_details(&mut details);
    assert_eq!(details.len(), MAX_DETAILS + 1);
    assert_eq!(details[MAX_DETAILS], "22 more not shown");
    let mut details = vec!["one".to_owned()];
    bound_details(&mut details);
    assert_eq!(details, ["one"]);
}

/// A receive nothing answers ends with the timeout, as an interrupted dump.
/// Nothing is sent: the socket only waits.
#[test]
fn a_dump_receive_that_times_out_is_an_interrupted_dump() {
    let mut socket = Socket::new(NETLINK_ROUTE).unwrap();
    socket.bind_auto().unwrap();
    set_receive_timeout(&socket, std::time::Duration::from_millis(10)).unwrap();
    assert_eq!(
        receive_dump(&socket).err(),
        Some(HostSourceError::Interrupted)
    );
}

/// Each receive waits for the per-receive bound or what is left of the dump's
/// deadline, the less of the two, and never for zero, which `SO_RCVTIMEO`
/// reads as no timeout.
#[test]
fn a_dump_deadline_bounds_every_receive() {
    use std::time::Duration;
    assert_eq!(receive_wait(DUMP_DEADLINE), Some(DUMP_RECEIVE_TIMEOUT));
    assert_eq!(
        receive_wait(Duration::from_millis(1500)),
        Some(Duration::from_millis(1500))
    );
    assert_eq!(
        receive_wait(Duration::from_millis(1)),
        Some(Duration::from_millis(1))
    );
    assert_eq!(receive_wait(Duration::from_micros(999)), None);
    assert_eq!(receive_wait(Duration::ZERO), None);
}

/// A spent deadline is an interrupted dump, never a complete one.
#[test]
fn a_spent_dump_deadline_is_an_interrupted_dump() {
    let mut socket = Socket::new(NETLINK_ROUTE).unwrap();
    socket.bind_auto().unwrap();
    assert_eq!(
        bound_receive(&socket, std::time::Instant::now()),
        Err(HostSourceError::Interrupted)
    );
}

/// The socket diagnostic dump ends the same way. Nothing is sent: the socket
/// only waits.
#[test]
fn a_socket_dump_receive_that_times_out_is_an_interrupted_dump() {
    let mut socket = Socket::new(NETLINK_SOCK_DIAG).unwrap();
    socket.bind_auto().unwrap();
    let mut buffer = vec![0; 64];
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(20);
    for _ in 0..2 {
        assert_eq!(
            receive_sockets(&socket, &mut buffer, deadline),
            Err(HostSourceError::Interrupted)
        );
    }
}

/// A route that may hand its packets to this host by encapsulation says so,
/// whatever its type: seg6local, ILA, or a nexthop (of a group, or of an
/// object the record does not expand) that may carry one.
#[test]
fn a_local_route_fact_says_when_the_route_may_be_encapsulated() {
    use netlink_packet_route::route::{RouteLwEnCapType, RouteNextHop};
    let encapsulated = |kind, attributes| {
        let mut message = default_route(false, attributes);
        message.header.kind = kind;
        local_route_fact(&message).unwrap().encapsulated
    };
    let unicast = KernelRouteType::Unicast;
    assert!(!encapsulated(unicast, next_hop(false)));
    for attribute in [
        RouteAttribute::EncapType(RouteLwEnCapType::Seg6Local),
        RouteAttribute::Encap(Vec::new()),
    ] {
        let mut attributes = next_hop(false);
        attributes.push(attribute.clone());
        assert!(encapsulated(unicast, attributes));
        let mut hop = RouteNextHop::default();
        hop.attributes = vec![attribute];
        let group = vec![RouteAttribute::MultiPath(vec![
            RouteNextHop::default(),
            hop,
        ])];
        assert!(encapsulated(unicast, group));
    }
    let plain_group = vec![RouteAttribute::MultiPath(vec![RouteNextHop::default()])];
    assert!(!encapsulated(unicast, plain_group));
    // A nexthop object: expanded (compat mode on) it states its
    // encapsulation; not expanded, the record cannot rule one out. A route
    // that discards needs no next hop.
    let mut expanded = next_hop(false);
    expanded.push(RouteAttribute::NhId(7));
    assert!(!encapsulated(unicast, expanded));
    assert!(encapsulated(unicast, vec![RouteAttribute::NhId(7)]));
    assert!(!encapsulated(
        KernelRouteType::BlackHole,
        vec![RouteAttribute::NhId(7)]
    ));
}
