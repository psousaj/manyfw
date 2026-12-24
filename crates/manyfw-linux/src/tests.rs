use super::*;

struct FailedKernel(HostSourceError);
impl LinuxKernelSource for FailedKernel {
    fn interfaces(&self) -> Result<host::SourceData<NetworkInterface>, HostSourceError> {
        Err(self.0.clone())
    }
    fn addresses(&self) -> Result<host::SourceData<InterfaceAddress>, HostSourceError> {
        Err(self.0.clone())
    }
    fn listeners(&self) -> Result<host::SourceData<SocketListener>, HostSourceError> {
        Err(self.0.clone())
    }
    fn routes(&self) -> Result<host::SourceData<NetworkRoute>, HostSourceError> {
        Err(self.0.clone())
    }
}

#[test]
fn unavailable_netlink_uses_an_explicit_partial_sysfs_fallback() {
    let root = std::env::temp_dir().join(format!("manyfw-netlink-fallback-{}", now_millis()));
    let sys_root = root.join("sys/class/net");
    let proc_root = root.join("proc/net");
    std::fs::create_dir_all(sys_root.join("lo")).unwrap();
    std::fs::create_dir_all(&proc_root).unwrap();
    std::fs::write(sys_root.join("lo/ifindex"), "1\n").unwrap();
    std::fs::write(sys_root.join("lo/flags"), "0x1\n").unwrap();
    std::fs::write(sys_root.join("lo/operstate"), "unknown\n").unwrap();

    let sources = LinuxHostSources::with_kernel_source(
        FailedKernel(HostSourceError::Unavailable),
        sys_root.clone(),
        proc_root.clone(),
    );
    let host_sources: HostSources = sources.into();
    let observation = host_sources.interfaces.interfaces().unwrap();

    assert!(observation.partial);
    assert_eq!(observation.provenance.source, "sysfs-fallback");
    assert!(
        observation
            .limitations
            .contains(&Limitation::NetlinkUnavailable)
    );
    assert_eq!(observation.records[0].name, "lo");

    let denied_sources = LinuxHostSources::with_kernel_source(
        FailedKernel(HostSourceError::PermissionDenied),
        sys_root.clone(),
        proc_root.clone(),
    );
    let host_sources: HostSources = denied_sources.into();
    let denied = host_sources.interfaces.interfaces().unwrap();
    assert!(denied.partial);
    assert!(denied.limitations.contains(&Limitation::PermissionDenied));

    let malformed_sources = LinuxHostSources::with_kernel_source(
        FailedKernel(HostSourceError::Malformed("fixture error".into())),
        sys_root,
        proc_root,
    );
    let host_sources: HostSources = malformed_sources.into();
    let malformed = host_sources.interfaces.interfaces().unwrap();
    assert!(malformed.partial);
    assert!(malformed.limitations.contains(&Limitation::MalformedSource));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_netlink_does_not_report_tailscale_absent_from_sysfs_alone() {
    let root = std::env::temp_dir().join(format!("manyfw-tailscale-fallback-{}", now_millis()));
    let sys_root = root.join("sys/class/net");
    let proc_root = root.join("proc/net");
    std::fs::create_dir_all(&sys_root).unwrap();
    std::fs::create_dir_all(&proc_root).unwrap();

    let sources = LinuxHostSources::with_kernel_source(
        FailedKernel(HostSourceError::Unavailable),
        sys_root,
        proc_root,
    );
    let host_sources: HostSources = sources.into();
    let observation = host_sources.tailscale.tailscale().unwrap();

    assert!(observation.partial);
    assert!(
        observation
            .limitations
            .contains(&Limitation::NetlinkUnavailable)
    );
    assert_eq!(
        observation.records[0].state,
        host::TailscaleState::PartiallyObservable
    );
}

#[test]
fn failed_primary_and_fallback_sources_preserve_primary_limitation() {
    let root = std::env::temp_dir().join(format!("manyfw-double-failure-{}", now_millis()));
    let sources = LinuxHostSources::with_kernel_source(
        FailedKernel(HostSourceError::Unavailable),
        root.join("missing/sys/class/net"),
        root.join("missing/proc/net"),
    );
    let host_sources: HostSources = sources.into();
    let error = host_sources.interfaces.interfaces().unwrap_err();

    assert!(matches!(
        error,
        HostSourceError::SourcesFailed {
            primary_limitation: Limitation::NetlinkUnavailable,
            fallback: _
        }
    ));
}

#[test]
fn unavailable_socket_diagnostics_uses_an_explicit_procfs_fallback() {
    let root = std::env::temp_dir().join(format!("manyfw-sockdiag-fallback-{}", now_millis()));
    let sys_root = root.join("sys/class/net");
    let proc_root = root.join("proc/net");
    std::fs::create_dir_all(&sys_root).unwrap();
    std::fs::create_dir_all(&proc_root).unwrap();
    for file in ["tcp", "tcp6", "udp", "udp6"] {
        std::fs::write(
            proc_root.join(file),
            "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt\n",
        )
        .unwrap();
    }

    let sources = LinuxHostSources::with_kernel_source(
        FailedKernel(HostSourceError::Unavailable),
        sys_root,
        proc_root,
    );
    let host_sources: HostSources = sources.into();
    let observation = host_sources.listeners.listeners().unwrap();

    assert!(observation.partial);
    assert_eq!(observation.provenance.source, "procfs-fallback");
    assert!(
        observation
            .limitations
            .contains(&Limitation::SocketDiagnosticsUnavailable)
    );
    std::fs::remove_dir_all(root).unwrap();
}

mod issue55_local_sources {
    use super::super::{local_delivery_from, local_sources};
    use crate::netlink::{LocalRouteDump, local_route_fact, map_route};
    use manyfw_core::backend::AddressFamily;
    use manyfw_core::host::RouteType as HostRouteType;
    use manyfw_core::host::{AddressScope, InterfaceAddress};
    use netlink_packet_route::{
        AddressFamily as KernelFamily,
        route::{
            RouteAddress, RouteAttribute, RouteCacheInfo, RouteLwEnCapType, RouteMessage,
            RouteMetric, RouteNextHop, RoutePreference, RouteType, RouteVia,
        },
    };
    use std::net::IpAddr;

    const MAIN: u8 = 254;
    const LOCAL: u8 = 255;

    fn address(value: &str) -> InterfaceAddress {
        InterfaceAddress {
            interface_index: Some(2),
            interface_name: None,
            address: value.parse().unwrap(),
            prefix_length: Some(24),
            scope: AddressScope::Universe,
        }
    }

    fn route_address(value: &str) -> RouteAddress {
        match value.parse::<IpAddr>().unwrap() {
            IpAddr::V4(value) => RouteAddress::Inet(value),
            IpAddr::V6(value) => RouteAddress::Inet6(value),
        }
    }

    /// A route as the kernel dumps it: the table in the header and in
    /// `RTA_TABLE`, the destination, the output interface, and the extras.
    fn route(
        kind: RouteType,
        table: u8,
        destination: &str,
        prefix: u8,
        extras: Vec<RouteAttribute>,
    ) -> RouteMessage {
        let mut message = RouteMessage::default();
        let ipv4 = destination.contains('.');
        message.header.address_family = if ipv4 {
            KernelFamily::Inet
        } else {
            KernelFamily::Inet6
        };
        message.header.table = table;
        message.header.kind = kind;
        message.header.destination_prefix_length = prefix;
        message.attributes = vec![RouteAttribute::Table(u32::from(table))];
        if prefix > 0 {
            message
                .attributes
                .push(RouteAttribute::Destination(route_address(destination)));
        }
        message.attributes.push(RouteAttribute::Oif(2));
        message.attributes.extend(extras);
        message
    }

    fn prefsrc(value: &str) -> Vec<RouteAttribute> {
        vec![RouteAttribute::PrefSource(route_address(value))]
    }

    /// What every IPv6 route carries: metric, preference, cache information.
    fn ipv6_extras(metric: u32) -> Vec<RouteAttribute> {
        vec![
            RouteAttribute::Priority(metric),
            RouteAttribute::Preference(RoutePreference::Medium),
            RouteAttribute::CacheInfo(RouteCacheInfo::parse(&[0; 32]).unwrap()),
        ]
    }

    /// `ip -4 route show table all` in the packet suite's target namespace
    /// (Ubuntu 24.04, kernel 6.8): kernel routes with a preferred source,
    /// local and broadcast entries in the local table, and a multipath
    /// route.
    fn ubuntu_ipv4_routes() -> Vec<RouteMessage> {
        let mut hop = RouteNextHop::default();
        hop.interface_index = 2;
        vec![
            route(
                RouteType::Unicast,
                MAIN,
                "192.0.2.0",
                24,
                prefsrc("192.0.2.1"),
            ),
            route(
                RouteType::Unicast,
                MAIN,
                "192.0.3.0",
                24,
                prefsrc("192.0.3.1"),
            ),
            route(
                RouteType::Unicast,
                MAIN,
                "198.51.100.0",
                24,
                prefsrc("198.51.100.1"),
            ),
            route(
                RouteType::Unicast,
                MAIN,
                "203.0.113.0",
                24,
                vec![RouteAttribute::MultiPath(vec![hop.clone(), hop])],
            ),
            route(
                RouteType::Local,
                LOCAL,
                "127.0.0.0",
                8,
                prefsrc("127.0.0.1"),
            ),
            route(
                RouteType::Local,
                LOCAL,
                "127.0.0.1",
                32,
                prefsrc("127.0.0.1"),
            ),
            route(
                RouteType::Broadcast,
                LOCAL,
                "127.255.255.255",
                32,
                prefsrc("127.0.0.1"),
            ),
            route(
                RouteType::Local,
                LOCAL,
                "192.0.2.1",
                32,
                prefsrc("192.0.2.1"),
            ),
            route(
                RouteType::Local,
                LOCAL,
                "192.0.2.9",
                32,
                prefsrc("192.0.2.1"),
            ),
            route(
                RouteType::Broadcast,
                LOCAL,
                "192.0.2.255",
                32,
                prefsrc("192.0.2.1"),
            ),
            route(
                RouteType::Local,
                LOCAL,
                "192.0.3.1",
                32,
                prefsrc("192.0.3.1"),
            ),
            route(
                RouteType::Broadcast,
                LOCAL,
                "192.0.3.255",
                32,
                prefsrc("192.0.3.1"),
            ),
            route(
                RouteType::Local,
                LOCAL,
                "198.51.100.1",
                32,
                prefsrc("198.51.100.1"),
            ),
            route(
                RouteType::Broadcast,
                LOCAL,
                "198.51.100.255",
                32,
                prefsrc("198.51.100.1"),
            ),
        ]
    }

    /// `ip -6 route show table all` there: kernel and link-local routes,
    /// local entries (with an anycast one, as with forwarding on), and the
    /// multicast route, all with metric, preference and cache information.
    fn ubuntu_ipv6_routes() -> Vec<RouteMessage> {
        vec![
            route(RouteType::Unicast, MAIN, "fd24::", 64, ipv6_extras(256)),
            route(RouteType::Unicast, MAIN, "fd24:1::", 64, ipv6_extras(256)),
            route(RouteType::Unicast, MAIN, "fe80::", 64, ipv6_extras(256)),
            route(RouteType::Local, LOCAL, "::1", 128, ipv6_extras(0)),
            route(RouteType::Local, LOCAL, "fd24::1", 128, ipv6_extras(0)),
            route(RouteType::Local, LOCAL, "fd24::9", 128, ipv6_extras(0)),
            route(RouteType::Anycast, LOCAL, "fd24::", 128, ipv6_extras(0)),
            route(RouteType::Local, LOCAL, "fd24:1::1", 128, ipv6_extras(0)),
            route(
                RouteType::Local,
                LOCAL,
                "fe80::8c3a:4dff:fe11:2201",
                128,
                ipv6_extras(0),
            ),
            route(RouteType::Multicast, LOCAL, "ff00::", 8, ipv6_extras(256)),
        ]
    }

    fn facts(messages: Vec<RouteMessage>) -> LocalRouteDump {
        messages.iter().map(local_route_fact).collect()
    }

    fn sysctls(
        v4: Result<&'static str, &'static str>,
        v6: Result<&'static str, &'static str>,
    ) -> impl Fn(&str) -> Result<String, String> {
        move |path| {
            if path.contains("ipv4") { v4 } else { v6 }
                .map(str::to_owned)
                .map_err(str::to_owned)
        }
    }

    fn addresses() -> Result<Vec<InterfaceAddress>, String> {
        Ok([
            "127.0.0.1",
            "192.0.2.1",
            "192.0.2.9",
            "192.0.3.1",
            "198.51.100.1",
            "::1",
            "fd24::1",
            "fd24::9",
            "fd24:1::1",
        ]
        .into_iter()
        .map(address)
        .collect())
    }

    fn networks(values: &[&str]) -> Vec<ipnet::IpNet> {
        let mut networks = values
            .iter()
            .map(|value| value.parse().unwrap())
            .collect::<Vec<ipnet::IpNet>>();
        networks.sort();
        networks
    }

    /// A plain Ubuntu 24.04 host (`ip route show table all`): a DHCP
    /// default route and its gateway, the connected subnet, a Docker bridge
    /// route, local and broadcast entries; IPv6 router-advertisement routes
    /// (prefix and default via a link-local router, with metric, preference,
    /// cache information carrying the expiry, and a hop-limit metric), the
    /// link-local prefix, local entries and the multicast route.
    fn ubuntu_host_routes() -> Vec<RouteMessage> {
        let gateway = |value: &str| RouteAttribute::Gateway(route_address(value));
        let dhcp = |extra: Vec<RouteAttribute>| {
            let mut attributes = vec![RouteAttribute::Priority(100)];
            attributes.extend(prefsrc("10.0.2.15"));
            attributes.extend(extra);
            attributes
        };
        let ra = |extra: Vec<RouteAttribute>| {
            let mut attributes = ipv6_extras(100);
            attributes.push(RouteAttribute::Metrics(vec![RouteMetric::Hoplimit(64)]));
            attributes.extend(extra);
            attributes
        };
        vec![
            route(
                RouteType::Unicast,
                MAIN,
                "0.0.0.0",
                0,
                dhcp(vec![gateway("10.0.2.2")]),
            ),
            route(RouteType::Unicast, MAIN, "10.0.2.0", 24, dhcp(Vec::new())),
            route(RouteType::Unicast, MAIN, "10.0.2.2", 32, dhcp(Vec::new())),
            route(
                RouteType::Unicast,
                MAIN,
                "172.17.0.0",
                16,
                prefsrc("172.17.0.1"),
            ),
            route(
                RouteType::Local,
                LOCAL,
                "10.0.2.15",
                32,
                prefsrc("10.0.2.15"),
            ),
            route(
                RouteType::Broadcast,
                LOCAL,
                "10.0.2.255",
                32,
                prefsrc("10.0.2.15"),
            ),
            route(
                RouteType::Local,
                LOCAL,
                "127.0.0.0",
                8,
                prefsrc("127.0.0.1"),
            ),
            route(
                RouteType::Local,
                LOCAL,
                "172.17.0.1",
                32,
                prefsrc("172.17.0.1"),
            ),
            route(
                RouteType::Broadcast,
                LOCAL,
                "172.17.255.255",
                32,
                prefsrc("172.17.0.1"),
            ),
            route(RouteType::Unicast, MAIN, "fec0::", 64, ra(Vec::new())),
            route(RouteType::Unicast, MAIN, "fe80::", 64, ipv6_extras(256)),
            route(
                RouteType::Unicast,
                MAIN,
                "::",
                0,
                ra(vec![gateway("fe80::2")]),
            ),
            route(RouteType::Local, LOCAL, "::1", 128, ipv6_extras(0)),
            route(
                RouteType::Local,
                LOCAL,
                "fec0::5054:ff:fe12:3456",
                128,
                ipv6_extras(0),
            ),
            route(
                RouteType::Local,
                LOCAL,
                "fe80::5054:ff:fe12:3456",
                128,
                ipv6_extras(0),
            ),
            route(RouteType::Multicast, LOCAL, "ff00::", 8, ipv6_extras(256)),
        ]
    }

    #[test]
    fn the_general_route_reader_reads_real_dumps_completely() {
        // Before, every route here marked the host route observation partial
        // (KVM run 47238659502), so the planner blocked every plan built from
        // a real host. Only the multipath route in the namespace set still
        // does: its next hops are a path selection a record cannot state.
        let multipath = "203.0.113.0".parse::<IpAddr>().unwrap();
        let mut types = std::collections::BTreeSet::new();
        for message in ubuntu_ipv4_routes()
            .into_iter()
            .chain(ubuntu_ipv6_routes())
            .chain(ubuntu_host_routes())
        {
            let (route, gaps) = map_route(message, &Default::default()).unwrap();
            assert_eq!(
                !gaps.is_empty(),
                route.destination == multipath,
                "{route:?}"
            );
            types.insert(format!("{:?}", route.route_type));
            if route.destination == "0.0.0.0".parse::<IpAddr>().unwrap() {
                assert_eq!(route.gateway, Some("10.0.2.2".parse().unwrap()));
                assert_eq!((route.table, route.metric), (Some(254), Some(100)));
            }
        }
        // Every type in these dumps is classified; none is `Other`.
        assert_eq!(
            types.into_iter().collect::<Vec<_>>(),
            ["Anycast", "Broadcast", "Local", "Multicast", "Unicast"]
        );
    }

    #[test]
    fn route_types_are_classified_and_unknown_ones_stay_partial() {
        for (kind, expected) in [
            (RouteType::Unicast, HostRouteType::Unicast),
            (RouteType::Local, HostRouteType::Local),
            (RouteType::Broadcast, HostRouteType::Broadcast),
            (RouteType::Anycast, HostRouteType::Anycast),
            (RouteType::Multicast, HostRouteType::Multicast),
            (RouteType::BlackHole, HostRouteType::Blackhole),
            (RouteType::Unreachable, HostRouteType::Unreachable),
            (RouteType::Prohibit, HostRouteType::Prohibit),
            (RouteType::Throw, HostRouteType::Throw),
        ] {
            let (route, gaps) = map_route(
                route(kind, MAIN, "198.51.100.0", 24, Vec::new()),
                &Default::default(),
            )
            .unwrap();
            assert_eq!((route.route_type, gaps.is_empty()), (expected, true));
        }
        for kind in [
            RouteType::Unspec,
            RouteType::Nat,
            RouteType::ExternalResolve,
            RouteType::Other(42),
        ] {
            let (route, gaps) = map_route(
                route(kind, MAIN, "198.51.100.0", 24, Vec::new()),
                &Default::default(),
            )
            .unwrap();
            assert_eq!(
                (route.route_type, gaps.is_empty()),
                (HostRouteType::Other, false)
            );
        }
    }

    #[test]
    fn path_selecting_attributes_still_mark_routes_partial() {
        let mut hop = RouteNextHop::default();
        hop.interface_index = 2;
        let partial = |message: RouteMessage| {
            !map_route(message, &Default::default())
                .unwrap()
                .1
                .is_empty()
        };
        let with =
            |extra: Vec<RouteAttribute>| route(RouteType::Unicast, MAIN, "198.51.100.0", 24, extra);
        // Multipath next hops, a gateway of the other family, encapsulation,
        // a source prefix.
        for extra in [
            vec![RouteAttribute::MultiPath(vec![hop.clone(), hop])],
            vec![RouteAttribute::Via(RouteVia::Inet6(
                "fe80::1".parse().unwrap(),
            ))],
            vec![RouteAttribute::EncapType(RouteLwEnCapType::Mpls)],
            vec![RouteAttribute::Source(route_address("192.0.2.0"))],
            vec![RouteAttribute::Iif(3)],
            vec![RouteAttribute::Mark(1)],
        ] {
            assert!(partial(with(extra.clone())), "{extra:?}");
        }
        // A next-hop object whose next hop the record does not state.
        let mut message = with(vec![RouteAttribute::NhId(7)]);
        message
            .attributes
            .retain(|attribute| !matches!(attribute, RouteAttribute::Oif(_)));
        assert!(partial(message));
        // A TOS selector or a source prefix in the header.
        let mut message = with(Vec::new());
        message.header.tos = 0x10;
        assert!(partial(message));
        let mut message = with(Vec::new());
        message.header.source_prefix_length = 24;
        assert!(partial(message));
        // An output interface index 0 and an unreadable gateway, as before.
        assert!(partial(with(vec![RouteAttribute::Oif(0)])));
        // The ignored attributes alone, on the same route, do not.
        assert!(!partial(with(
            [prefsrc("192.0.2.1"), ipv6_extras(100)]
                .concat()
                .into_iter()
                .chain([
                    RouteAttribute::Expires(30),
                    RouteAttribute::Metrics(vec![RouteMetric::Mtu(1400)]),
                ])
                .collect()
        )));
        // A route in a policy-routing table (Tailscale's 52) is represented
        // with its table, not partial; the policy-routing rules that select
        // that table stay a stated `PolicyRoutingIncomplete` limitation.
        let (route, gaps) = map_route(
            route(RouteType::Unicast, 52, "100.64.0.0", 10, Vec::new()),
            &Default::default(),
        )
        .unwrap();
        assert_eq!((route.table, gaps.is_empty()), (Some(52), true));
    }

    #[test]
    fn ubuntu_namespace_routes_give_the_local_sources() {
        let sources = local_sources(
            addresses(),
            [facts(ubuntu_ipv4_routes()), facts(ubuntu_ipv6_routes())],
            &sysctls(Ok("0\n"), Ok("0\n")),
        );
        assert_eq!(sources.unknown, Vec::new());
        // Local and anycast routes and the addresses; never a broadcast,
        // multicast or unicast route, and never the peer 192.0.2.2.
        assert_eq!(
            sources.networks,
            networks(&[
                "127.0.0.0/8",
                "127.0.0.1/32",
                "192.0.2.1/32",
                "192.0.2.9/32",
                "192.0.3.1/32",
                "198.51.100.1/32",
                "::1/128",
                "fd24::/128",
                "fd24::1/128",
                "fd24::9/128",
                "fd24:1::1/128",
                "fe80::8c3a:4dff:fe11:2201/128",
            ])
        );
    }

    #[test]
    fn local_delivery_adds_broadcast_multicast_and_anycast_to_the_local_sources() {
        let delivery = local_delivery_from(
            addresses(),
            [facts(ubuntu_ipv4_routes()), facts(ubuntu_ipv6_routes())],
        );
        assert_eq!(delivery.unknown, Vec::new());
        // Unlike the local sources: broadcast routes, multicast, and the
        // limited broadcast are delivered here too.
        for network in [
            "127.0.0.0/8",
            "192.0.2.1/32",
            "224.0.0.0/4",
            "255.255.255.255/32",
            "ff00::/8",
        ] {
            assert!(
                delivery.networks.contains(&network.parse().unwrap()),
                "{network}: {:?}",
                delivery.networks
            );
        }
        assert!(
            ubuntu_ipv4_routes()
                .iter()
                .any(|route| route.header.kind == RouteType::Broadcast),
            "the fixture has a broadcast route"
        );
        let broadcast = local_sources(
            addresses(),
            [facts(ubuntu_ipv4_routes()), facts(ubuntu_ipv6_routes())],
            &sysctls(Ok("0\n"), Ok("0\n")),
        );
        assert!(delivery.networks.len() > broadcast.networks.len());
        // Without the local table, or a failed address dump: unknown.
        let no_local = ubuntu_ipv4_routes()
            .into_iter()
            .filter(|route| route.header.table != LOCAL)
            .collect::<Vec<_>>();
        let delivery =
            local_delivery_from(addresses(), [facts(no_local), facts(ubuntu_ipv6_routes())]);
        assert_eq!(delivery.unknown.len(), 1);
        let delivery = local_delivery_from(
            Err("the address dump is partial".into()),
            [facts(ubuntu_ipv4_routes()), facts(ubuntu_ipv6_routes())],
        );
        assert_eq!(delivery.unknown.len(), 2);
    }

    /// An encapsulated route (seg6local here) leaves the delivery of its
    /// prefix, and of nothing else, unresolved, and counts it as no local
    /// prefix; the local sources of its family are unknown, as the planner's
    /// are over the partial route observation.
    #[test]
    fn an_encapsulated_route_is_unresolved_never_local_or_complete() {
        use netlink_packet_route::route::RouteLwEnCapType;
        let mut ipv4 = ubuntu_ipv4_routes();
        ipv4.push(route(
            RouteType::Unicast,
            MAIN,
            "203.0.113.0",
            24,
            vec![RouteAttribute::EncapType(RouteLwEnCapType::Seg6Local)],
        ));
        // An encapsulated default route, the same.
        ipv4.push(route(
            RouteType::Unicast,
            MAIN,
            "0.0.0.0",
            0,
            vec![RouteAttribute::Encap(Vec::new())],
        ));
        let delivery = local_delivery_from(
            addresses(),
            [facts(ipv4.clone()), facts(ubuntu_ipv6_routes())],
        );
        assert_eq!(delivery.unknown, Vec::new());
        assert_eq!(
            delivery.unresolved,
            networks(&["0.0.0.0/0", "203.0.113.0/24"])
        );
        assert!(
            delivery
                .networks
                .iter()
                .all(|network| !delivery.unresolved.contains(network))
        );

        let sources = local_sources(
            addresses(),
            [facts(ipv4), facts(ubuntu_ipv6_routes())],
            &sysctls(Ok("0"), Ok("0")),
        );
        assert_eq!(sources.unknown.len(), 1, "{:?}", sources.unknown);
        assert_eq!(sources.unknown[0].0, AddressFamily::Ipv4);
        // The reason names the first such route of the dump.
        assert!(
            sources.unknown[0]
                .1
                .contains("route to 203.0.113.0/24 that is encapsulated"),
            "{}",
            sources.unknown[0].1
        );
        assert!(
            sources.unknown[0].1.contains("nexthop_compat_mode=0"),
            "{}",
            sources.unknown[0].1
        );
        assert!(
            sources
                .networks
                .iter()
                .all(|network| network.addr().is_ipv6())
        );
    }

    #[test]
    fn anyip_and_unnamed_route_types_are_local_sources_in_any_table() {
        let mut ipv4 = ubuntu_ipv4_routes();
        // AnyIP in the local table, a local route in a VRF-style table,
        // and a type this reader does not name (it only widens).
        ipv4.push(route(
            RouteType::Local,
            LOCAL,
            "203.0.113.0",
            24,
            Vec::new(),
        ));
        ipv4.push(route(RouteType::Local, 100, "198.18.0.0", 15, Vec::new()));
        ipv4.push(route(RouteType::Nat, MAIN, "100.64.0.0", 10, Vec::new()));
        let sources = local_sources(
            addresses(),
            [facts(ipv4), facts(ubuntu_ipv6_routes())],
            &sysctls(Ok("0"), Ok("0")),
        );
        for network in ["203.0.113.0/24", "198.18.0.0/15", "100.64.0.0/10"] {
            assert!(
                sources.networks.contains(&network.parse().unwrap()),
                "{network}"
            );
        }
    }

    #[test]
    fn each_unknown_family_names_its_reason_and_leaves_the_other_known() {
        let routes = || [facts(ubuntu_ipv4_routes()), facts(ubuntu_ipv6_routes())];
        let unknown = |sources: manyfw_core::backend::LocalSources| sources.unknown;
        // A non-local bind allowed, or a sysctl that cannot be read (the
        // IPv6 file is absent when IPv6 is disabled at boot): that family
        // only.
        let sources = local_sources(addresses(), routes(), &sysctls(Ok("1\n"), Ok("0\n")));
        assert!(sources.networks.contains(&"fd24::1/128".parse().unwrap()));
        assert!(
            !sources
                .networks
                .iter()
                .any(|network| network.addr().is_ipv4())
        );
        assert_eq!(
            unknown(sources),
            vec![(
                AddressFamily::Ipv4,
                "/proc/sys/net/ipv4/ip_nonlocal_bind is 1".to_owned()
            )]
        );
        let sources = local_sources(
            addresses(),
            routes(),
            &sysctls(Ok("0"), Err("No such file or directory (os error 2)")),
        );
        assert!(sources.networks.contains(&"192.0.2.1/32".parse().unwrap()));
        assert_eq!(
            unknown(sources),
            vec![(
                AddressFamily::Ipv6,
                "/proc/sys/net/ipv6/ip_nonlocal_bind cannot be read: No such file or directory (os error 2)"
                    .to_owned()
            )]
        );
        // A failed or malformed route dump, or one without the local
        // table: that family only.
        let off = sysctls(Ok("0"), Ok("0"));
        let sources = local_sources(
            addresses(),
            [
                facts(ubuntu_ipv4_routes()),
                Err("the route dump failed: EAFNOSUPPORT".into()),
            ],
            &off,
        );
        assert_eq!(
            unknown(sources),
            vec![(
                AddressFamily::Ipv6,
                "the route dump failed: EAFNOSUPPORT".to_owned()
            )]
        );
        let mut bad = ubuntu_ipv4_routes();
        bad[0].header.destination_prefix_length = 40;
        let sources = local_sources(addresses(), [facts(bad), facts(ubuntu_ipv6_routes())], &off);
        assert_eq!(sources.unknown.len(), 1);
        assert!(sources.unknown[0].1.contains("route prefix length 40"));
        let main_only = ubuntu_ipv4_routes()
            .into_iter()
            .filter(|message| message.header.table == MAIN)
            .collect();
        let sources = local_sources(
            addresses(),
            [facts(main_only), facts(ubuntu_ipv6_routes())],
            &off,
        );
        assert_eq!(
            unknown(sources),
            vec![(
                AddressFamily::Ipv4,
                "the route dump shows no local table".to_owned()
            )]
        );
        // A partial address dump: both families.
        let sources = local_sources(Err("the address dump is partial".into()), routes(), &off);
        assert_eq!(sources.networks, Vec::new());
        assert_eq!(
            unknown(sources),
            vec![
                (
                    AddressFamily::Ipv4,
                    "the address dump is partial".to_owned()
                ),
                (
                    AddressFamily::Ipv6,
                    "the address dump is partial".to_owned()
                ),
            ]
        );
    }
}
