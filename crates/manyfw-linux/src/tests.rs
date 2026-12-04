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
    use super::super::local_sources;
    use manyfw_core::host::{AddressScope, InterfaceAddress, IpFamily, NetworkRoute, RouteType};

    fn address(value: &str) -> InterfaceAddress {
        InterfaceAddress {
            interface_index: None,
            interface_name: None,
            address: value.parse().unwrap(),
            prefix_length: Some(24),
            scope: AddressScope::Global,
        }
    }

    fn route(
        destination: &str,
        prefix_length: u8,
        table: u32,
        route_type: RouteType,
    ) -> NetworkRoute {
        NetworkRoute {
            family: IpFamily::Ipv4,
            destination: destination.parse().unwrap(),
            prefix_length,
            gateway: None,
            interface_index: None,
            interface_name: None,
            table: Some(table),
            metric: None,
            route_type,
        }
    }

    fn sysctls(
        v4: Option<&'static str>,
        v6: Option<&'static str>,
    ) -> impl Fn(&str) -> Option<String> {
        move |path| if path.contains("ipv4") { v4 } else { v6 }.map(str::to_owned)
    }

    #[test]
    fn local_sources_include_anyip_local_routes_from_the_local_table() {
        let routes = vec![
            route("127.0.0.0", 8, 255, RouteType::Local),
            route("203.0.113.0", 24, 255, RouteType::Local),
            // A local-type route outside the local table is not consulted
            // first, and a unicast route is not local delivery.
            route("198.51.100.0", 24, 100, RouteType::Local),
            route("0.0.0.0", 0, 254, RouteType::Unicast),
        ];
        let sources = local_sources(
            Some(vec![address("192.0.2.10")]),
            Some(routes),
            &sysctls(Some("0\n"), Some("0\n")),
        )
        .unwrap();
        let expected: Vec<ipnet::IpNet> = ["127.0.0.0/8", "192.0.2.10/32", "203.0.113.0/24"]
            .iter()
            .map(|value| value.parse().unwrap())
            .collect();
        assert_eq!(sources, expected);
    }

    #[test]
    fn unknown_or_permissive_inputs_drop_the_source_bound() {
        let routes = || Some(vec![route("127.0.0.0", 8, 255, RouteType::Local)]);
        let addresses = || Some(vec![address("192.0.2.10")]);
        // A non-local bind is allowed, or a sysctl cannot be read.
        for (v4, v6) in [
            (Some("1"), Some("0")),
            (Some("0"), Some("1")),
            (None, Some("0")),
            (Some("0"), None),
        ] {
            assert_eq!(local_sources(addresses(), routes(), &sysctls(v4, v6)), None);
        }
        let off = sysctls(Some("0"), Some("0"));
        // A failed or partial dump.
        assert_eq!(local_sources(None, routes(), &off), None);
        assert_eq!(local_sources(addresses(), None, &off), None);
        // A route dump that shows no local table.
        assert_eq!(
            local_sources(
                addresses(),
                Some(vec![route("0.0.0.0", 0, 254, RouteType::Unicast)]),
                &off
            ),
            None
        );
    }
}
