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

    let (route, partial) = map_route(message, &names).unwrap();
    assert!(!partial);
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
