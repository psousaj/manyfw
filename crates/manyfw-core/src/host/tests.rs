use super::*;
#[derive(Clone)]
struct Fake<T> {
    value: Result<SourceData<T>, HostSourceError>,
}
macro_rules! source {
    ($trait:ident, $method:ident, $ty:ty) => {
        impl $trait for Fake<$ty> {
            fn $method(&self) -> Result<SourceData<$ty>, HostSourceError> {
                self.value.clone()
            }
        }
    };
}
source!(InterfaceSource, interfaces, NetworkInterface);
source!(AddressSource, addresses, InterfaceAddress);
source!(ListenerSource, listeners, SocketListener);
source!(RouteSource, routes, NetworkRoute);
source!(TailscaleSource, tailscale, TailscaleObservation);
struct Time;
impl Clock for Time {
    fn now(&self) -> u64 {
        10
    }
}
struct NamespaceStatus(bool);
impl NamespaceSource for NamespaceStatus {
    fn is_current_network_namespace(&self) -> bool {
        self.0
    }
}
fn data<T>(records: Vec<T>) -> Result<SourceData<T>, HostSourceError> {
    Ok(SourceData {
        records,
        alternative_records: Vec::new(),
        limitations: Vec::new(),
        interval: CollectionInterval {
            started_at: 10,
            finished_at: 10,
        },
        provenance: Provenance {
            source: "fixture".into(),
            operation: "read".into(),
        },
        alternative_provenance: Vec::new(),
        divergent: false,
        partial: false,
        details: Vec::new(),
    })
}
#[test]
fn empty_is_complete_but_failure_is_unavailable_and_sanitized() {
    let sources = (
        Fake {
            value: data(Vec::<NetworkInterface>::new()),
        },
        Fake {
            value: data(Vec::<InterfaceAddress>::new()),
        },
        Fake {
            value: Err(HostSourceError::Other("secret\npath".into())),
        },
        Fake {
            value: data(Vec::<NetworkRoute>::new()),
        },
        Fake {
            value: data(vec![TailscaleObservation {
                state: TailscaleState::Absent,
                interface_index: None,
                interface_name: None,
                addresses: Vec::new(),
            }]),
        },
    );
    let result = HostDiscovery::new(sources, Time).collect();
    assert_eq!(result.interfaces.completeness, Completeness::Complete);
    assert_eq!(result.listeners.completeness, Completeness::Unknown);
    assert!(!result.diagnostics[0].message.contains('\n'));
    assert_eq!(result.tailscale.records[0].state, TailscaleState::Absent);
}

#[test]
fn permission_denial_and_namespace_verification_failure_remain_explicit() {
    let denied = HostSources {
        interfaces: Arc::new(Fake {
            value: data(Vec::<NetworkInterface>::new()),
        }),
        addresses: Arc::new(Fake {
            value: data(Vec::<InterfaceAddress>::new()),
        }),
        listeners: Arc::new(Fake {
            value: Err(HostSourceError::PermissionDenied),
        }),
        routes: Arc::new(Fake {
            value: data(Vec::<NetworkRoute>::new()),
        }),
        tailscale: Arc::new(Fake {
            value: data(Vec::<TailscaleObservation>::new()),
        }),
        namespace: Arc::new(NamespaceStatus(true)),
    };
    let permission = HostDiscovery::new(denied, Time).collect();
    assert_eq!(
        permission.listeners.outcome,
        CollectionOutcome::PermissionDenied
    );
    assert_eq!(permission.listeners.completeness, Completeness::Unknown);
    assert!(
        permission
            .listeners
            .limitations
            .contains(&Limitation::PermissionDenied)
    );
    assert!(permission.diagnostics.iter().any(|diagnostic| {
        diagnostic.dimension == Dimension::Listeners
            && diagnostic.code == DiagnosticCode::CollectionError
            && diagnostic.message == "socket source unavailable: permission denied"
    }));

    let unverified = HostSources {
        interfaces: Arc::new(Fake {
            value: data(Vec::<NetworkInterface>::new()),
        }),
        addresses: Arc::new(Fake {
            value: data(Vec::<InterfaceAddress>::new()),
        }),
        listeners: Arc::new(Fake {
            value: data(Vec::<SocketListener>::new()),
        }),
        routes: Arc::new(Fake {
            value: data(Vec::<NetworkRoute>::new()),
        }),
        tailscale: Arc::new(Fake {
            value: data(Vec::<TailscaleObservation>::new()),
        }),
        namespace: Arc::new(NamespaceStatus(false)),
    };
    let namespace = HostDiscovery::new(unverified, Time).collect();
    assert_eq!(namespace.namespace.kind, NamespaceKind::Unknown);
    assert!(namespace.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == DiagnosticCode::CollectionError
            && diagnostic.message == "source is not observing the current network namespace"
    }));
    assert!(
        namespace
            .interfaces
            .limitations
            .contains(&Limitation::NamespaceNotVerified)
    );
    assert!(
        namespace
            .addresses
            .limitations
            .contains(&Limitation::NamespaceNotVerified)
    );
    assert!(
        namespace
            .listeners
            .limitations
            .contains(&Limitation::NamespaceNotVerified)
    );
    assert!(
        namespace
            .routes
            .limitations
            .contains(&Limitation::NamespaceNotVerified)
    );
    assert!(
        namespace
            .tailscale
            .limitations
            .contains(&Limitation::NamespaceNotVerified)
    );
    assert!(
        namespace
            .tailscale
            .limitations
            .contains(&Limitation::TailscaleDaemonNotQueried)
    );
}

#[test]
fn out_of_window_source_intervals_mark_only_that_dimension_temporal() {
    let address = |value: &str| InterfaceAddress {
        interface_index: None,
        interface_name: None,
        address: value.parse().unwrap(),
        prefix_length: Some(32),
        scope: AddressScope::Global,
    };
    let mut consistent = data(vec![address("192.0.2.2"), address("192.0.2.1")]).unwrap();
    consistent.interval = CollectionInterval {
        started_at: 10,
        finished_at: 10,
    };
    let mut inconsistent = data(vec![address("192.0.2.1"), address("192.0.2.2")]).unwrap();
    inconsistent.interval = CollectionInterval {
        started_at: 9,
        finished_at: 10,
    };
    let collect = |addresses| {
        let sources = (
            Fake {
                value: data(Vec::<NetworkInterface>::new()),
            },
            Fake {
                value: Ok(addresses),
            },
            Fake {
                value: data(Vec::<SocketListener>::new()),
            },
            Fake {
                value: data(Vec::<NetworkRoute>::new()),
            },
            Fake {
                value: data(Vec::<TailscaleObservation>::new()),
            },
        );
        HostDiscovery::new(sources, Time).collect()
    };
    let stable = collect(consistent);
    let result = collect(inconsistent);
    assert_eq!(stable.addresses.records, result.addresses.records);
    assert_eq!(
        stable.addresses.records[0].address,
        "192.0.2.1".parse::<IpAddr>().unwrap()
    );
    assert_eq!(stable.addresses.outcome, CollectionOutcome::Complete);
    assert_eq!(
        result.addresses.outcome,
        CollectionOutcome::TemporalInconsistency
    );
    assert!(
        result
            .addresses
            .limitations
            .contains(&Limitation::TemporalInconsistency)
    );
    assert!(result.diagnostics.iter().any(|diagnostic| {
        diagnostic.dimension == Dimension::Addresses
            && diagnostic.code == DiagnosticCode::TemporalInconsistency
    }));
    assert_eq!(result.interfaces.outcome, CollectionOutcome::Complete);
    assert_eq!(result.routes.outcome, CollectionOutcome::Complete);
}

#[test]
fn records_are_sorted_and_wildcard_family_is_retained() {
    let address = |value: IpAddr| InterfaceAddress {
        interface_index: Some(2),
        interface_name: Some("eth0".into()),
        address: value,
        prefix_length: Some(64),
        scope: AddressScope::Global,
    };
    let listener = |address: IpAddr| SocketListener {
        protocol: TransportProtocol::Tcp,
        family: IpFamily::Ipv6,
        address,
        wildcard: address.is_unspecified(),
        port: 443,
        interface_index: None,
        interface_name: None,
        owner: SocketOwner::Unknown,
    };
    let sources = (
        Fake {
            value: data(vec![
                NetworkInterface {
                    master: None,
                    index: 2,
                    name: "eth0".into(),
                    administrative_state: InterfaceState::Up,
                    operational_state: InterfaceState::Up,
                    kind: None,
                },
                NetworkInterface {
                    master: None,
                    index: 1,
                    name: "lo".into(),
                    administrative_state: InterfaceState::Up,
                    operational_state: InterfaceState::Up,
                    kind: None,
                },
            ]),
        },
        Fake {
            value: data(vec![
                address("2001:db8::1".parse().unwrap()),
                address("::1".parse().unwrap()),
            ]),
        },
        Fake {
            value: data(vec![
                listener("::".parse().unwrap()),
                listener("::1".parse().unwrap()),
            ]),
        },
        Fake {
            value: data(Vec::<NetworkRoute>::new()),
        },
        Fake {
            value: data(vec![TailscaleObservation {
                state: TailscaleState::PartiallyObservable,
                interface_index: Some(9),
                interface_name: Some("tailscale0".into()),
                addresses: Vec::new(),
            }]),
        },
    );
    let result = HostDiscovery::new(sources, Time).collect();
    assert_eq!(result.interfaces.records[0].index, 1);
    assert!(result.listeners.records[0].wildcard);
    assert_eq!(result.listeners.records[0].family, IpFamily::Ipv6);
}

#[test]
fn divergent_source_is_inconsistent_and_keeps_alternative_provenance() {
    let mut source = data(vec![1u32]).unwrap();
    source.alternative_records = vec![2];
    source.alternative_provenance = vec![Provenance {
        source: "second-reader".into(),
        operation: "read".into(),
    }];
    source.divergent = true;
    let result = collect_dimension(
        Dimension::Interfaces,
        Ok(source),
        10,
        &mut Vec::new(),
        |values: &mut Vec<u32>| values.sort(),
        Limitation::NetlinkUnavailable,
    );
    assert_eq!(result.outcome, CollectionOutcome::InconsistentSnapshot);
    assert_eq!(result.alternative_records, vec![2]);
    assert_eq!(result.alternative_provenance[0].source, "second-reader");
}

#[test]
fn partial_source_uses_its_specific_limitations_instead_of_a_generic_fallback() {
    let mut source = data(vec![1u32]).unwrap();
    source.partial = true;
    source.limitations = vec![Limitation::NetlinkUnavailable];
    let result = collect_dimension(
        Dimension::Interfaces,
        Ok(source),
        10,
        &mut Vec::new(),
        |values: &mut Vec<u32>| values.sort(),
        Limitation::ProcfsUnavailable,
    );
    assert!(result.limitations.contains(&Limitation::NetlinkUnavailable));
    assert!(
        result
            .limitations
            .contains(&Limitation::UnsupportedDimension)
    );
    assert!(!result.limitations.contains(&Limitation::ProcfsUnavailable));
}

#[test]
fn cross_source_reference_is_partial_not_silently_dropped() {
    let sources = (
        Fake {
            value: data(vec![NetworkInterface {
                master: None,
                index: 1,
                name: "lo".into(),
                administrative_state: InterfaceState::Up,
                operational_state: InterfaceState::Up,
                kind: None,
            }]),
        },
        Fake {
            value: data(vec![InterfaceAddress {
                interface_index: Some(99),
                interface_name: Some("gone".into()),
                address: "192.0.2.1".parse().unwrap(),
                prefix_length: Some(24),
                scope: AddressScope::Global,
            }]),
        },
        Fake {
            value: data(Vec::<SocketListener>::new()),
        },
        Fake {
            value: data(Vec::<NetworkRoute>::new()),
        },
        Fake {
            value: data(vec![TailscaleObservation {
                state: TailscaleState::Absent,
                interface_index: None,
                interface_name: None,
                addresses: Vec::new(),
            }]),
        },
    );
    let result = HostDiscovery::new(sources, Time).collect();
    assert_eq!(result.addresses.completeness, Completeness::Partial);
    assert!(
        result
            .addresses
            .limitations
            .contains(&Limitation::SourceDivergence)
    );
}

#[test]
fn reconciliation_covers_listeners_routes_and_tailscale_partial_state() {
    let sources = (
        Fake {
            value: data(vec![NetworkInterface {
                master: None,
                index: 1,
                name: "lo".into(),
                administrative_state: InterfaceState::Up,
                operational_state: InterfaceState::Up,
                kind: None,
            }]),
        },
        Fake {
            value: data(Vec::<InterfaceAddress>::new()),
        },
        Fake {
            value: data(vec![SocketListener {
                protocol: TransportProtocol::Tcp,
                family: IpFamily::Ipv4,
                address: "192.0.2.1".parse().unwrap(),
                wildcard: false,
                port: 443,
                interface_index: Some(9),
                interface_name: Some("gone".into()),
                owner: SocketOwner::Unknown,
            }]),
        },
        Fake {
            value: data(vec![NetworkRoute {
                family: IpFamily::Ipv4,
                destination: "192.0.2.0".parse().unwrap(),
                prefix_length: 24,
                gateway: None,
                interface_index: Some(9),
                interface_name: Some("gone".into()),
                table: Some(100),
                metric: Some(10),
                route_type: RouteType::Unicast,
            }]),
        },
        Fake {
            value: data(vec![TailscaleObservation {
                state: TailscaleState::PartiallyObservable,
                interface_index: Some(1),
                interface_name: Some("tailscale0".into()),
                addresses: vec![],
            }]),
        },
    );
    let result = HostDiscovery::new(sources, Time).collect();
    assert_eq!(result.listeners.completeness, Completeness::Partial);
    assert_eq!(result.routes.completeness, Completeness::Partial);
    assert_eq!(result.tailscale.completeness, Completeness::Partial);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.dimension == Dimension::Listeners)
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.dimension == Dimension::Routes)
    );
}

#[test]
fn tailscale_absence_is_not_inferred_when_interface_observation_is_unavailable() {
    let unavailable = || Fake::<NetworkInterface> {
        value: Err(HostSourceError::Unavailable),
    };
    let sources = (
        unavailable(),
        Fake {
            value: data(Vec::<InterfaceAddress>::new()),
        },
        Fake {
            value: data(Vec::<SocketListener>::new()),
        },
        Fake {
            value: data(Vec::<NetworkRoute>::new()),
        },
        Fake {
            value: data(vec![TailscaleObservation {
                state: TailscaleState::Absent,
                interface_index: None,
                interface_name: None,
                addresses: vec![],
            }]),
        },
    );
    let result = HostDiscovery::new(sources, Time).collect();
    assert_eq!(result.interfaces.completeness, Completeness::Unavailable);
    assert_eq!(result.tailscale.completeness, Completeness::Complete);
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.dimension == Dimension::Tailscale
                && diagnostic.code == DiagnosticCode::SourceDivergence)
    );
}

#[test]
fn tailscale_states_are_normalized_deterministically_without_peer_claims() {
    let observation = |state, name: Option<&str>| TailscaleObservation {
        state,
        interface_index: name.map(|_| 7),
        interface_name: name.map(str::to_owned),
        addresses: Vec::new(),
    };
    let input = vec![
        observation(TailscaleState::PartiallyObservable, Some("tailscale0")),
        observation(TailscaleState::Absent, None),
        observation(TailscaleState::Present, Some("tailscale0")),
    ];
    let mut records = input.clone();
    let mut reversed = input.into_iter().rev().collect::<Vec<_>>();

    sort_tailscale(&mut records);
    sort_tailscale(&mut reversed);

    assert_eq!(records, reversed);
    assert_eq!(records[0].state, TailscaleState::Absent);
    assert_eq!(records[1].state, TailscaleState::PartiallyObservable);
    assert_eq!(records[2].state, TailscaleState::Present);
    assert!(records.iter().all(|record| record.addresses.is_empty()));
}

#[test]
fn nonlocal_bind_rule_is_per_family_and_fails_closed() {
    // Issue #63: the rule Apply and the planner share.
    let observed = NonlocalBindObservation::read(&|path| {
        if path.contains("ipv4") {
            Ok("0\n".into())
        } else {
            Err("No such file or directory (os error 2)".into())
        }
    });
    assert_eq!(observed.ipv4, NonlocalBind::Value("0".into()));
    assert_eq!(observed.unknown_reason(IpFamily::Ipv4), None);
    assert_eq!(
        observed.unknown_reason(IpFamily::Ipv6).as_deref(),
        Some(
            "/proc/sys/net/ipv6/ip_nonlocal_bind cannot be read: No such file or directory (os error 2)"
        )
    );
    let on = NonlocalBindObservation::read(&|_| Ok("1".into()));
    assert_eq!(
        on.unknown_reason(IpFamily::Ipv4).as_deref(),
        Some("/proc/sys/net/ipv4/ip_nonlocal_bind is 1")
    );
    // Not observed (an older snapshot): unknown, never read as off.
    let missing = NonlocalBindObservation::default();
    assert!(missing.is_not_observed());
    assert!(
        missing
            .unknown_reason(IpFamily::Ipv4)
            .is_some_and(|reason| reason.contains("was not observed"))
    );
}

#[test]
fn snapshots_without_nonlocal_bind_still_read_and_are_written_unchanged() {
    let host = crate::fixtures::host_observation();
    let json = serde_json::to_value(&host).unwrap();
    // Not observed is not written, so older readers and goldens see no change.
    assert!(json.get("nonlocal_bind").is_none());
    let read: HostNetworkObservation = serde_json::from_value(json).unwrap();
    assert!(read.nonlocal_bind.is_not_observed());
    let mut observed = host;
    observed.nonlocal_bind = NonlocalBindObservation::read(&|_| Ok("0".into()));
    let json = serde_json::to_value(&observed).unwrap();
    assert_eq!(
        json["nonlocal_bind"],
        serde_json::json!({"ipv4": {"Value": "0"}, "ipv6": {"Value": "0"}})
    );
    let read: HostNetworkObservation = serde_json::from_value(json).unwrap();
    assert_eq!(read.nonlocal_bind, observed.nonlocal_bind);
}

/// A source says why it is partial, and the observation keeps it as a
/// bounded diagnostic of its dimension.
#[test]
fn partial_source_details_and_divergence_name_the_record() {
    let route = NetworkRoute {
        family: IpFamily::Ipv4,
        destination: "198.51.100.0".parse().unwrap(),
        prefix_length: 24,
        gateway: None,
        interface_index: Some(9),
        interface_name: None,
        table: Some(254),
        metric: None,
        route_type: RouteType::Unicast,
    };
    let mut routes = data(vec![route]).unwrap();
    routes.partial = true;
    routes.details = vec![
        "route 203.0.113.0/24: attribute RTA_MARK (16)".into(),
        "x".repeat(1000),
    ];
    let sources = (
        Fake {
            value: data(Vec::<NetworkInterface>::new()),
        },
        Fake {
            value: data(Vec::<InterfaceAddress>::new()),
        },
        Fake {
            value: data(Vec::<SocketListener>::new()),
        },
        Fake { value: Ok(routes) },
        Fake {
            value: data(vec![TailscaleObservation {
                state: TailscaleState::Absent,
                interface_index: None,
                interface_name: None,
                addresses: Vec::new(),
            }]),
        },
    );
    let result = HostDiscovery::new(sources, Time).collect();
    let messages = result
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.dimension == Dimension::Routes)
        .map(|diagnostic| diagnostic.message.as_str())
        .collect::<Vec<_>>();
    assert!(
        messages.contains(&"route 203.0.113.0/24: attribute RTA_MARK (16)"),
        "{messages:?}"
    );
    assert!(messages.iter().all(|message| message.len() <= 256));
    assert!(
        messages.contains(
            &"route source references an interface absent from the interface source: 198.51.100.0/24 (interface index 9)"
        ),
        "{messages:?}"
    );
}
