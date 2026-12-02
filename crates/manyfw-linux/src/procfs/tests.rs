
use super::*;

#[test]
fn procfs_fallback_fixtures_keep_ipv4_ipv6_sockets_routes_and_interfaces() {
    let root = std::env::temp_dir().join(format!("manyfw-procfs-{}", now_millis()));
    let sys_root = root.join("sys/class/net");
    let proc_root = root.join("proc/net");
    fs::create_dir_all(sys_root.join("lo")).unwrap();
    fs::create_dir_all(sys_root.join("eth0")).unwrap();
    fs::create_dir_all(sys_root.join("tailscale0")).unwrap();
    fs::create_dir_all(&proc_root).unwrap();
    fs::write(sys_root.join("lo/ifindex"), "1\n").unwrap();
    fs::write(sys_root.join("lo/flags"), "0x1\n").unwrap();
    fs::write(sys_root.join("lo/operstate"), "unknown\n").unwrap();
    fs::write(sys_root.join("eth0/ifindex"), "2\n").unwrap();
    fs::write(sys_root.join("eth0/flags"), "0x1\n").unwrap();
    fs::write(sys_root.join("eth0/operstate"), "up\n").unwrap();
    fs::write(sys_root.join("tailscale0/ifindex"), "3\n").unwrap();
    fs::write(
        proc_root.join("if_inet6"),
        "00000000000000000000000000000001 01 0080 0010 80 lo\n",
    )
    .unwrap();
    fs::write(
            proc_root.join("fib_trie"),
            "Main:\n  +-- 127.0.0.0/8 2 0 2\n     |-- 127.0.0.0\n        /8 host LOCAL\n     |-- 127.0.0.1\n        /32 host LOCAL\n",
        )
        .unwrap();
    fs::write(
            proc_root.join("tcp"),
            "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt\n 0: 00000000:01BB 00000000:0000 0A 0 0 0 0 0 0\n 1: 0100007F:1F90 00000000:0000 0A 0 0 0 0 0 0\n",
        )
        .unwrap();
    fs::write(
            proc_root.join("tcp6"),
            "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt\n 0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 0 0 0 0 0 0\n",
        )
        .unwrap();
    fs::write(
            proc_root.join("udp"),
            "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt\n 0: 00000000:0035 00000000:0000 07 0 0 0 0 0 0\n 1: 0100007F:3039 0100007F:0035 01 0 0 0 0 0 0\n",
        )
        .unwrap();
    fs::write(
            proc_root.join("udp6"),
            "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt\n 0: 00000000000000000000000000000001:0035 00000000000000000000000000000000:0000 07 0 0 0 0 0 0\n",
        )
        .unwrap();
    fs::write(
            proc_root.join("route"),
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\neth0 00000000 0101A8C0 0003 0 0 10 00000000 1500 0 0\neth0 0002A8C0 00000000 0001 0 0 5 00FFFFFF 1500 0 0\n",
        )
        .unwrap();
    fs::write(
            proc_root.join("ipv6_route"),
            "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 0000000 0 0 1 lo\n",
        )
        .unwrap();

    let observed_interfaces = interfaces(&sys_root).unwrap();
    let observed_addresses = addresses(&proc_root).unwrap();
    let listener_dump = listeners(&proc_root).unwrap();
    assert!(listener_dump.limitations.is_empty());
    let observed_listeners = listener_dump.records;
    let observed_routes = routes(&proc_root, &sys_root).unwrap();
    let observed_tailscale = tailscale(&sys_root).unwrap();

    assert!(observed_interfaces.iter().any(|value| value.name == "eth0"));
    assert!(
        observed_addresses
            .records
            .iter()
            .any(|value| { value.address == "127.0.0.1".parse::<IpAddr>().unwrap() })
    );
    assert!(
        observed_addresses
            .records
            .iter()
            .any(|value| { value.address == "::1".parse::<IpAddr>().unwrap() })
    );
    assert!(observed_addresses.records.iter().any(|address| {
        address.address == "127.0.0.1".parse::<IpAddr>().unwrap()
            && address.prefix_length == Some(32)
            && address.interface_index.is_none()
            && address.interface_name.is_none()
    }));
    assert!(observed_listeners.iter().any(|value| {
        value.wildcard && value.family == IpFamily::Ipv4 && value.protocol == TransportProtocol::Tcp
    }));
    assert!(observed_listeners.iter().any(|value| {
        value.wildcard && value.family == IpFamily::Ipv6 && value.protocol == TransportProtocol::Tcp
    }));
    assert!(
        observed_listeners
            .iter()
            .any(|value| { value.protocol == TransportProtocol::Udp && value.port == 53 })
    );
    assert!(
        !observed_listeners
            .iter()
            .any(|listener| listener.port == 12345)
    );
    assert!(
        observed_routes
            .records
            .iter()
            .any(|value| value.family == IpFamily::Ipv4)
    );
    assert!(
        observed_routes
            .records
            .iter()
            .any(|value| value.family == IpFamily::Ipv6)
    );
    assert!(
        observed_routes
            .records
            .iter()
            .any(|route| { route.family == IpFamily::Ipv4 && route.prefix_length == 24 })
    );
    assert_eq!(observed_tailscale[0].state, TailscaleState::Present);
    assert!(
        observed_addresses
            .limitations
            .contains(&Limitation::InterfaceAssociationUnavailable)
    );
    assert!(
        observed_routes
            .limitations
            .contains(&Limitation::PolicyRoutingIncomplete)
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn malformed_or_missing_address_and_route_fallbacks_are_partial() {
    let root = std::env::temp_dir().join(format!("manyfw-procfs-partial-{}", now_millis()));
    let proc_root = root.join("proc/net");
    let sys_root = root.join("sys/class/net");
    fs::create_dir_all(&proc_root).unwrap();
    fs::create_dir_all(&sys_root).unwrap();
    let malformed_ipv6 = format!("0é{} 01 40 00 00 eth0\n", "0".repeat(29));
    fs::write(
        proc_root.join("if_inet6"),
        format!("not a valid IPv6 address row\n{malformed_ipv6}"),
    )
    .unwrap();
    fs::write(
            proc_root.join("route"),
            "Iface Destination Gateway Flags RefCnt Use Metric Mask\ninvalid short row\neth0 00000000 00000000 0003 0 0 10 ff00ff00\n",
        )
        .unwrap();

    let addresses = addresses(&proc_root).unwrap();
    assert!(addresses.records.is_empty());
    assert!(addresses.limitations.contains(&Limitation::MalformedSource));
    assert!(
        addresses
            .limitations
            .contains(&Limitation::ProcfsUnavailable)
    );

    let routes = routes(&proc_root, &sys_root).unwrap();
    assert!(routes.records.is_empty());
    assert!(routes.limitations.contains(&Limitation::MalformedSource));
    assert!(routes.limitations.contains(&Limitation::ProcfsUnavailable));

    let address_source = ProcfsAddressSource(proc_root.clone()).addresses().unwrap();
    assert!(address_source.partial);
    assert!(
        address_source
            .limitations
            .contains(&Limitation::ProcfsUnavailable)
    );
    let route_source = ProcfsRouteSource(sys_root, proc_root).routes().unwrap();
    assert!(route_source.partial);
    assert!(
        route_source
            .limitations
            .contains(&Limitation::MalformedSource)
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn malformed_fib_rows_and_route_headers_mark_fallbacks_partial() {
    struct FixedClock;
    impl host::Clock for FixedClock {
        fn now(&self) -> u64 {
            10
        }
    }

    let root = std::env::temp_dir().join(format!("manyfw-procfs-malformed-{}", now_millis()));
    let proc_root = root.join("proc/net");
    let sys_root = root.join("sys/class/net");
    fs::create_dir_all(&proc_root).unwrap();
    fs::create_dir_all(&sys_root).unwrap();
    fs::write(proc_root.join("if_inet6"), "").unwrap();
    fs::write(proc_root.join("fib_trie"), "unrecognized malformed row\n").unwrap();
    fs::write(
        proc_root.join("route"),
        "Iface Destination Gateway Flags RefCnt Use Metric Mask\n",
    )
    .unwrap();
    let malformed_ipv6_route = format!(
        "0é{} 80 {} 00 {} 00000400 00000001 00000000 00000001 lo\n",
        "0".repeat(29),
        "0".repeat(32),
        "0".repeat(32)
    );
    fs::write(proc_root.join("ipv6_route"), malformed_ipv6_route).unwrap();

    let addresses = addresses(&proc_root).unwrap();
    assert!(addresses.limitations.contains(&Limitation::MalformedSource));
    let routes = routes(&proc_root, &sys_root).unwrap();
    assert!(routes.limitations.contains(&Limitation::MalformedSource));

    let sources: HostSources = ProcfsHostSources::new(sys_root, proc_root).into();
    let observation = host::HostDiscovery::new(sources, FixedClock).collect();
    assert_eq!(
        observation.addresses.completeness,
        host::Completeness::Partial
    );
    assert!(
        observation
            .addresses
            .limitations
            .contains(&Limitation::MalformedSource)
    );
    assert_eq!(observation.routes.completeness, host::Completeness::Partial);
    assert!(
        observation
            .routes
            .limitations
            .contains(&Limitation::MalformedSource)
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn empty_address_tables_remain_complete_and_routes_report_policy_limitations() {
    let root = std::env::temp_dir().join(format!("manyfw-procfs-empty-{}", now_millis()));
    let proc_root = root.join("proc/net");
    let sys_root = root.join("sys/class/net");
    fs::create_dir_all(&proc_root).unwrap();
    fs::create_dir_all(&sys_root).unwrap();
    fs::write(proc_root.join("if_inet6"), "").unwrap();
    fs::write(proc_root.join("fib_trie"), "Main:\nLocal:\n").unwrap();
    fs::write(
        proc_root.join("route"),
        "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n",
    )
    .unwrap();
    fs::write(proc_root.join("ipv6_route"), "").unwrap();

    let addresses = ProcfsAddressSource(proc_root.clone()).addresses().unwrap();
    let routes = ProcfsRouteSource(sys_root, proc_root).routes().unwrap();
    assert!(addresses.records.is_empty());
    assert!(!addresses.partial);
    assert!(addresses.limitations.is_empty());
    assert!(routes.records.is_empty());
    assert!(routes.partial);
    assert!(
        routes
            .limitations
            .contains(&Limitation::PolicyRoutingIncomplete)
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn listener_fallback_keeps_valid_tables_when_another_table_cannot_be_read() {
    struct FixedClock;
    impl host::Clock for FixedClock {
        fn now(&self) -> u64 {
            10
        }
    }

    let root =
        std::env::temp_dir().join(format!("manyfw-procfs-listener-partial-{}", now_millis()));
    let proc_root = root.join("proc/net");
    let sys_root = root.join("sys/class/net");
    fs::create_dir_all(proc_root.join("tcp6")).unwrap();
    fs::create_dir_all(&sys_root).unwrap();
    fs::write(
            proc_root.join("tcp"),
            "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt\n 0: 0100007F:1F90 00000000:0000 0A 0 0 0 0 0 0\n",
        )
        .unwrap();
    fs::write(
            proc_root.join("udp"),
            "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt\n 0: 0100007F:0035 00000000:0000 07 0 0 0 0 0 0\n",
        )
        .unwrap();

    let source = ProcfsListenerSource(proc_root.clone()).listeners().unwrap();
    assert!(source.partial);
    assert!(source.limitations.contains(&Limitation::ProcfsUnavailable));
    assert!(source.records.iter().any(|listener| {
        listener.protocol == TransportProtocol::Tcp
            && listener.address == "127.0.0.1".parse::<IpAddr>().unwrap()
            && listener.port == 8080
    }));
    assert!(source.records.iter().any(|listener| {
        listener.protocol == TransportProtocol::Udp
            && listener.address == "127.0.0.1".parse::<IpAddr>().unwrap()
            && listener.port == 53
    }));
    assert_eq!(
        limitation_for_procfs_error(&HostSourceError::PermissionDenied),
        Limitation::PermissionDenied
    );
    assert_eq!(
        limitation_for_procfs_error(&HostSourceError::Interrupted),
        Limitation::CollectionInterrupted
    );

    let sources: HostSources = ProcfsHostSources::new(sys_root, proc_root).into();
    let observation = host::HostDiscovery::new(sources, FixedClock).collect();
    assert_eq!(
        observation.listeners.completeness,
        host::Completeness::Partial
    );
    assert!(
        observation
            .listeners
            .limitations
            .contains(&Limitation::ProcfsUnavailable)
    );
    assert!(observation.listeners.records.iter().any(|listener| {
        listener.protocol == TransportProtocol::Tcp
            && listener.address == "127.0.0.1".parse::<IpAddr>().unwrap()
    }));
    assert!(
        observation
            .listeners
            .records
            .iter()
            .any(|listener| { listener.protocol == TransportProtocol::Udp && listener.port == 53 })
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn malformed_listener_table_header_marks_coverage_partial_and_keeps_rows() {
    let root = std::env::temp_dir().join(format!("manyfw-procfs-listener-header-{}", now_millis()));
    let proc_root = root.join("proc/net");
    fs::create_dir_all(&proc_root).unwrap();
    fs::write(
        proc_root.join("tcp"),
        "malformed header\n 0: 0100007F:1F90 00000000:0000 0A 0 0 0 0 0 0\n",
    )
    .unwrap();
    let valid_header = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt\n";
    for table in ["tcp6", "udp", "udp6"] {
        fs::write(proc_root.join(table), valid_header).unwrap();
    }

    let source = ProcfsListenerSource(proc_root.clone()).listeners().unwrap();
    assert!(source.partial);
    assert!(source.limitations.contains(&Limitation::MalformedSource));
    assert!(source.records.iter().any(|listener| {
        listener.protocol == TransportProtocol::Tcp
            && listener.address == "127.0.0.1".parse::<IpAddr>().unwrap()
    }));

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn missing_primary_family_files_do_not_discard_other_family_records() {
    struct FixedClock;
    impl host::Clock for FixedClock {
        fn now(&self) -> u64 {
            10
        }
    }

    let root = std::env::temp_dir().join(format!("manyfw-procfs-family-{}", now_millis()));
    let proc_root = root.join("proc/net");
    let sys_root = root.join("sys/class/net");
    fs::create_dir_all(&proc_root).unwrap();
    fs::create_dir_all(&sys_root).unwrap();
    fs::write(
        proc_root.join("fib_trie"),
        "Main:\n |-- 127.0.0.1\n       /32 host LOCAL\n",
    )
    .unwrap();
    fs::write(
            proc_root.join("ipv6_route"),
            "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 0000000 0 0 1 lo\n",
        )
        .unwrap();

    let sources: HostSources = ProcfsHostSources::new(sys_root, proc_root.clone()).into();
    let observation = host::HostDiscovery::new(sources, FixedClock).collect();

    assert!(
        observation
            .addresses
            .records
            .iter()
            .any(|address| { address.address == "127.0.0.1".parse::<IpAddr>().unwrap() })
    );
    assert_eq!(
        observation.addresses.completeness,
        host::Completeness::Partial
    );
    assert!(
        observation
            .addresses
            .limitations
            .contains(&Limitation::ProcfsUnavailable)
    );
    assert!(
        observation
            .routes
            .records
            .iter()
            .any(|route| { route.family == IpFamily::Ipv6 })
    );
    assert_eq!(observation.routes.completeness, host::Completeness::Partial);
    assert!(
        observation
            .routes
            .limitations
            .contains(&Limitation::ProcfsUnavailable)
    );

    fs::remove_dir_all(root).unwrap();
}
