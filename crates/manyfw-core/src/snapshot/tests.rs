use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn docker_result(endpoint: docker::ObservedPublishedEndpoint) -> docker::DockerDiscoveryResult {
    docker::DockerDiscoveryResult {
        collected_at: docker::CollectionInterval {
            started_at: 10,
            finished_at: 20,
        },
        outcome: docker::CollectionOutcome::Complete,
        completeness: docker::Completeness::Complete,
        firewall_mode: docker::DockerFirewallMode::Unknown,
        containers: vec![docker::ContainerObservation {
            netns: None,
            netns_gap: None,
            names: Vec::new(),
            addresses: Vec::new(),
            logical_identity: Some(docker::LogicalIdentity {
                value: "docker:demo/api".into(),
                source: docker::IdentitySource::ComposeLabels,
            }),
            instance: docker::ContainerInstance {
                id: "instance".into(),
                replica_key: "api".into(),
            },
            lifecycle: docker::LifecycleState::Running,
            operational_status: docker::OperationalStatus::Running,
            network_mode: docker::NetworkMode::Bridge,
            configured_publications: Vec::new(),
            observed_endpoints: vec![endpoint],
        }],
        diagnostics: Vec::new(),
        provenance: docker::Provenance {
            source: "fixture".into(),
            operation: "read".into(),
        },
        limitations: Vec::new(),
        networks: None,
    }
}

fn host_result(
    listeners: Vec<host::SocketListener>,
    addresses: Vec<host::InterfaceAddress>,
    routes: Vec<host::NetworkRoute>,
) -> host::HostNetworkObservation {
    fn dimension<T>(records: Vec<T>) -> host::DimensionObservation<T> {
        host::DimensionObservation {
            records,
            alternative_records: Vec::new(),
            completeness: host::Completeness::Complete,
            outcome: host::CollectionOutcome::Complete,
            interval: host::CollectionInterval {
                started_at: 10,
                finished_at: 20,
            },
            provenance: vec![host::Provenance {
                source: "fixture".into(),
                operation: "read".into(),
            }],
            alternative_provenance: Vec::new(),
            limitations: Vec::new(),
        }
    }
    host::HostNetworkObservation {
        namespace: host::NamespaceScope {
            kind: host::NamespaceKind::CurrentNetworkNamespace,
            description: "fixture".into(),
        },
        collected_at: host::CollectionInterval {
            started_at: 10,
            finished_at: 20,
        },
        interfaces: dimension(Vec::new()),
        addresses: dimension(addresses),
        listeners: dimension(listeners),
        routes: dimension(routes),
        tailscale: dimension(Vec::new()),
        diagnostics: Vec::new(),
        nonlocal_bind: Default::default(),
        resolvers: Default::default(),
        forwarding: Default::default(),
    }
}

fn endpoint(
    address: Option<&str>,
    family: docker::IpFamily,
    protocol: docker::TransportProtocol,
) -> docker::ObservedPublishedEndpoint {
    docker::ObservedPublishedEndpoint {
        instance_id: "instance".into(),
        host: docker::HostBinding {
            address: address.map(str::parse).transpose().unwrap(),
            port: 8080,
        },
        container_port: 80,
        container_addresses: Vec::new(),
        protocol,
        family,
        network_mode: docker::NetworkMode::Bridge,
        mechanism: docker::PublicationMechanism::Nat,
        provenance: docker::FieldProvenance::PortBinding,
    }
}

fn listener(
    address: IpAddr,
    family: host::IpFamily,
    protocol: host::TransportProtocol,
) -> host::SocketListener {
    host::SocketListener {
        protocol,
        family,
        address,
        wildcard: address.is_unspecified(),
        port: 8080,
        interface_index: None,
        interface_name: None,
        owner: host::SocketOwner::Unknown,
    }
}

#[test]
fn exact_endpoint_and_listener_are_confirmed_without_reachability_verdict() {
    let mut endpoint = endpoint(
        Some("127.0.0.1"),
        docker::IpFamily::Ipv4,
        docker::TransportProtocol::Tcp,
    );
    endpoint.container_addresses.push(docker::ContainerAddress {
        network: "bridge".into(),
        address: "172.17.0.2".parse().unwrap(),
        provenance: docker::FieldProvenance::DockerInspection,
    });
    let snapshot = ObservationSnapshot::compose(
        docker_result(endpoint),
        host_result(
            vec![listener(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                host::IpFamily::Ipv4,
                host::TransportProtocol::Tcp,
            )],
            Vec::new(),
            Vec::new(),
        ),
    );
    assert!(
        snapshot
            .correlations
            .edges
            .iter()
            .any(|edge| edge.status == CorrelationEdgeStatus::Confirmed)
    );
    assert!(snapshot.correlations.edges.iter().any(|edge| {
            matches!(&edge.source, CorrelationNode::DockerEndpoint { container_addresses, .. }
                if container_addresses.iter().any(|address| address.address == "172.17.0.2".parse::<IpAddr>().unwrap()))
        }));
    assert!(
        snapshot
            .limitations
            .contains(&SnapshotLimitation::NoReachabilityProbe)
    );
    let json = serde_json::to_string(&snapshot).unwrap();
    assert!(!json.to_ascii_lowercase().contains("reachable"));
}

#[test]
fn host_network_endpoint_tuple_does_not_attribute_a_host_listener() {
    let mut endpoint = endpoint(
        Some("203.0.113.10"),
        docker::IpFamily::Ipv4,
        docker::TransportProtocol::Tcp,
    );
    endpoint.network_mode = docker::NetworkMode::Host;
    let snapshot = ObservationSnapshot::compose(
        docker_result(endpoint),
        host_result(
            vec![listener(
                "203.0.113.10".parse().unwrap(),
                host::IpFamily::Ipv4,
                host::TransportProtocol::Tcp,
            )],
            Vec::new(),
            Vec::new(),
        ),
    );
    assert!(
        snapshot.correlations.edges.iter().all(|edge| {
            edge.target.is_none() && edge.status != CorrelationEdgeStatus::Confirmed
        })
    );
}

#[test]
fn loopback_bind_is_correlated_as_a_local_fact_only() {
    let snapshot = ObservationSnapshot::compose(
        docker_result(endpoint(
            Some("127.0.0.1"),
            docker::IpFamily::Ipv4,
            docker::TransportProtocol::Tcp,
        )),
        host_result(
            vec![listener(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                host::IpFamily::Ipv4,
                host::TransportProtocol::Tcp,
            )],
            Vec::new(),
            Vec::new(),
        ),
    );
    assert!(
        snapshot
            .correlations
            .edges
            .iter()
            .any(|edge| edge.status == CorrelationEdgeStatus::Confirmed)
    );
    assert!(
        snapshot
            .limitations
            .contains(&SnapshotLimitation::NoReachabilityProbe)
    );
}

#[test]
fn dual_stack_publication_records_keep_family_and_protocol_separate() {
    let mut docker = docker_result(endpoint(
        Some("0.0.0.0"),
        docker::IpFamily::Ipv4,
        docker::TransportProtocol::Tcp,
    ));
    docker.containers[0].observed_endpoints.push(endpoint(
        Some("::"),
        docker::IpFamily::Ipv6,
        docker::TransportProtocol::Udp,
    ));
    let snapshot =
        ObservationSnapshot::compose(docker, host_result(Vec::new(), Vec::new(), Vec::new()));
    let endpoints = snapshot
        .correlations
        .edges
        .iter()
        .filter_map(|edge| match &edge.source {
            CorrelationNode::DockerEndpoint {
                family, protocol, ..
            } => Some((*family, *protocol)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(endpoints.len(), 2);
    assert!(endpoints.contains(&(docker::IpFamily::Ipv4, docker::TransportProtocol::Tcp)));
    assert!(endpoints.contains(&(docker::IpFamily::Ipv6, docker::TransportProtocol::Udp)));
    assert!(
        snapshot
            .limitations
            .contains(&SnapshotLimitation::NoReachabilityProbe)
    );
}

#[test]
fn composed_snapshot_preserves_source_metadata_and_exposes_only_owned_copies() {
    let endpoint = endpoint(
        Some("192.0.2.10"),
        docker::IpFamily::Ipv4,
        docker::TransportProtocol::Tcp,
    );
    let mut host = host_result(Vec::new(), Vec::new(), Vec::new());
    host.interfaces.completeness = host::Completeness::Partial;
    host.interfaces.outcome = host::CollectionOutcome::Partial;
    host.interfaces.limitations = vec![host::Limitation::NetlinkUnavailable];
    host.interfaces.provenance[0].source = "sysfs-fallback".into();
    let snapshot = ObservationSnapshot::compose(docker_result(endpoint), host);

    assert_eq!(snapshot.version(), OBSERVATION_SNAPSHOT_VERSION);
    assert_eq!(
        snapshot.collected_at(),
        ObservationInterval {
            started_at: 10,
            finished_at: 20
        }
    );
    assert_eq!(snapshot.docker().provenance.source, "fixture");
    let normalized_host = snapshot.host();
    assert_eq!(
        normalized_host.interfaces.completeness,
        host::Completeness::Partial
    );
    assert_eq!(
        normalized_host.interfaces.provenance[0].source,
        "sysfs-fallback"
    );
    assert!(
        normalized_host
            .interfaces
            .limitations
            .contains(&host::Limitation::NetlinkUnavailable)
    );

    let mut detached_copy = snapshot.host();
    detached_copy.interfaces.provenance.clear();
    assert_eq!(snapshot.host().interfaces.provenance.len(), 1);
    assert!(
        snapshot
            .limitations()
            .contains(&SnapshotLimitation::NoReachabilityProbe)
    );
}

#[test]
fn family_and_protocol_mismatches_are_not_correlations() {
    let snapshot = ObservationSnapshot::compose(
        docker_result(endpoint(
            Some("127.0.0.1"),
            docker::IpFamily::Ipv4,
            docker::TransportProtocol::Udp,
        )),
        host_result(
            vec![listener(
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                host::IpFamily::Ipv6,
                host::TransportProtocol::Tcp,
            )],
            Vec::new(),
            Vec::new(),
        ),
    );
    assert_eq!(snapshot.correlations.edges.len(), 1);
    assert_eq!(
        snapshot.correlations.edges[0].status,
        CorrelationEdgeStatus::Uncorrelated
    );
    assert!(snapshot.correlations.edges[0].target.is_none());
}

#[test]
fn interface_and_route_evidence_is_potential() {
    let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let snapshot = ObservationSnapshot::compose(
        docker_result(endpoint(
            Some("192.0.2.10"),
            docker::IpFamily::Ipv4,
            docker::TransportProtocol::Tcp,
        )),
        host_result(
            Vec::new(),
            vec![host::InterfaceAddress {
                interface_index: Some(2),
                interface_name: Some("eth0".into()),
                address,
                prefix_length: Some(24),
                scope: host::AddressScope::Global,
            }],
            vec![host::NetworkRoute {
                family: host::IpFamily::Ipv4,
                destination: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
                prefix_length: 24,
                gateway: None,
                interface_index: Some(2),
                interface_name: Some("eth0".into()),
                table: Some(254),
                metric: Some(100),
                route_type: host::RouteType::Unicast,
            }],
        ),
    );
    assert_eq!(
        snapshot
            .correlations
            .edges
            .iter()
            .filter(|edge| edge.status == CorrelationEdgeStatus::Potential)
            .count(),
        2
    );
}

#[test]
fn unavailable_or_temporal_host_fragments_remain_unknown() {
    let mut host = host_result(Vec::new(), Vec::new(), Vec::new());
    host.listeners.completeness = host::Completeness::Unavailable;
    host.listeners.outcome = host::CollectionOutcome::Unavailable;
    let snapshot = ObservationSnapshot::compose(
        docker_result(endpoint(
            None,
            docker::IpFamily::Ipv4,
            docker::TransportProtocol::Tcp,
        )),
        host,
    );
    assert_eq!(
        snapshot.correlations.edges[0].status,
        CorrelationEdgeStatus::Unknown
    );

    let mut host = host_result(Vec::new(), Vec::new(), Vec::new());
    host.listeners
        .limitations
        .push(host::Limitation::TemporalInconsistency);
    let snapshot = ObservationSnapshot::compose(
        docker_result(endpoint(
            None,
            docker::IpFamily::Ipv4,
            docker::TransportProtocol::Tcp,
        )),
        host,
    );
    assert_eq!(
        snapshot.correlations.edges[0].status,
        CorrelationEdgeStatus::Unknown
    );
    assert!(
        snapshot
            .limitations
            .contains(&SnapshotLimitation::TemporalInconsistency)
    );
}

#[test]
fn unspecified_family_is_unknown_not_uncorrelated() {
    let snapshot = ObservationSnapshot::compose(
        docker_result(endpoint(
            Some("127.0.0.1"),
            docker::IpFamily::Unspecified,
            docker::TransportProtocol::Tcp,
        )),
        host_result(
            vec![listener(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                host::IpFamily::Ipv4,
                host::TransportProtocol::Tcp,
            )],
            Vec::new(),
            Vec::new(),
        ),
    );
    assert_eq!(
        snapshot.correlations.edges[0].status,
        CorrelationEdgeStatus::Unknown
    );
    assert!(
        snapshot.correlations.edges[0]
            .limitations
            .contains(&SnapshotLimitation::FamilyOrProtocolUnknown)
    );
}

#[test]
fn non_running_container_does_not_confirm_a_listener() {
    let mut docker = docker_result(endpoint(
        Some("127.0.0.1"),
        docker::IpFamily::Ipv4,
        docker::TransportProtocol::Tcp,
    ));
    docker.containers[0].lifecycle = docker::LifecycleState::Exited;
    docker.containers[0].operational_status = docker::OperationalStatus::Stopped;
    let snapshot = ObservationSnapshot::compose(
        docker,
        host_result(
            vec![listener(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                host::IpFamily::Ipv4,
                host::TransportProtocol::Tcp,
            )],
            Vec::new(),
            Vec::new(),
        ),
    );
    assert_eq!(
        snapshot.correlations.edges[0].status,
        CorrelationEdgeStatus::Unknown
    );
    assert!(
        snapshot.correlations.edges[0]
            .limitations
            .contains(&SnapshotLimitation::LifecycleUncertain)
    );
}

#[test]
fn non_overlapping_collection_intervals_are_explicitly_temporal() {
    let docker = docker_result(endpoint(
        Some("127.0.0.1"),
        docker::IpFamily::Ipv4,
        docker::TransportProtocol::Tcp,
    ));
    let mut host = host_result(
        vec![listener(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            host::IpFamily::Ipv4,
            host::TransportProtocol::Tcp,
        )],
        Vec::new(),
        Vec::new(),
    );
    host.listeners.interval = host::CollectionInterval {
        started_at: 100,
        finished_at: 110,
    };
    let snapshot = ObservationSnapshot::compose(docker, host);
    assert!(
        snapshot
            .limitations
            .contains(&SnapshotLimitation::TemporalInconsistency)
    );
    assert_eq!(
        snapshot.correlations.edges[0].status,
        CorrelationEdgeStatus::Unknown
    );
}

#[test]
fn graph_order_is_deterministic() {
    let first = ObservationSnapshot::compose(
        docker_result(endpoint(
            Some("127.0.0.1"),
            docker::IpFamily::Ipv4,
            docker::TransportProtocol::Tcp,
        )),
        host_result(
            vec![listener(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                host::IpFamily::Ipv4,
                host::TransportProtocol::Tcp,
            )],
            Vec::new(),
            Vec::new(),
        ),
    );
    let second = first.clone();
    assert_eq!(first.correlations, second.correlations);
    assert_eq!(
        serde_json::to_vec(&first).unwrap(),
        serde_json::to_vec(&second).unwrap()
    );
}

#[test]
fn only_routes_that_may_deliver_give_potential_edges() {
    // Issue #63: the route type decides whether a containing route is a
    // possible path (`Potential`) or an unknown step.
    for (route_type, expected) in [
        (host::RouteType::Unicast, CorrelationEdgeStatus::Potential),
        (host::RouteType::Local, CorrelationEdgeStatus::Potential),
        (host::RouteType::Broadcast, CorrelationEdgeStatus::Unknown),
        (host::RouteType::Multicast, CorrelationEdgeStatus::Unknown),
        (host::RouteType::Anycast, CorrelationEdgeStatus::Unknown),
        (host::RouteType::Blackhole, CorrelationEdgeStatus::Unknown),
        (host::RouteType::Unreachable, CorrelationEdgeStatus::Unknown),
        (host::RouteType::Prohibit, CorrelationEdgeStatus::Unknown),
        (host::RouteType::Throw, CorrelationEdgeStatus::Unknown),
        (host::RouteType::Other, CorrelationEdgeStatus::Unknown),
    ] {
        let snapshot = ObservationSnapshot::compose(
            docker_result(endpoint(
                Some("192.0.2.10"),
                docker::IpFamily::Ipv4,
                docker::TransportProtocol::Tcp,
            )),
            host_result(
                Vec::new(),
                Vec::new(),
                vec![host::NetworkRoute {
                    family: host::IpFamily::Ipv4,
                    destination: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
                    prefix_length: 24,
                    gateway: None,
                    interface_index: None,
                    interface_name: None,
                    table: Some(254),
                    metric: None,
                    route_type,
                }],
            ),
        );
        let route_edges = snapshot
            .correlations
            .edges
            .iter()
            .filter(|edge| matches!(edge.target, Some(CorrelationNode::HostRoute { .. })))
            .map(|edge| edge.status)
            .collect::<Vec<_>>();
        assert_eq!(route_edges, vec![expected], "{route_type:?}");
    }
}
