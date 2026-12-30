use super::*;
use crate::{Action, docker, host};
use std::net::{IpAddr, Ipv4Addr};

fn docker(outcome: docker::CollectionOutcome) -> docker::DockerDiscoveryResult {
    docker::DockerDiscoveryResult {
        collected_at: docker::CollectionInterval {
            started_at: 10,
            finished_at: 20,
        },
        outcome,
        completeness: if outcome == docker::CollectionOutcome::Complete {
            docker::Completeness::Complete
        } else {
            docker::Completeness::Unavailable
        },
        firewall_mode: docker::DockerFirewallMode::Unknown,
        containers: Vec::new(),
        diagnostics: Vec::new(),
        provenance: docker::Provenance {
            source: "fixture".into(),
            operation: "test".into(),
        },
        limitations: Vec::new(),
        networks: None,
    }
}

fn dimension<T>(records: Vec<T>) -> host::DimensionObservation<T> {
    host::DimensionObservation {
        records,
        interval: host::CollectionInterval {
            started_at: 10,
            finished_at: 20,
        },
        provenance: vec![host::Provenance {
            source: "fixture".into(),
            operation: "test".into(),
        }],
        ..crate::fixtures::host_dimension(Vec::new())
    }
}

fn host(listeners: Vec<host::SocketListener>) -> host::HostNetworkObservation {
    host::HostNetworkObservation {
        namespace: host::NamespaceScope {
            kind: host::NamespaceKind::CurrentNetworkNamespace,
            description: "fixture".into(),
        },
        collected_at: host::CollectionInterval {
            started_at: 10,
            finished_at: 20,
        },
        interfaces: dimension(Vec::<host::NetworkInterface>::new()),
        addresses: dimension(Vec::<host::InterfaceAddress>::new()),
        listeners: dimension(listeners),
        routes: dimension(Vec::<host::NetworkRoute>::new()),
        tailscale: dimension(Vec::<host::TailscaleObservation>::new()),
        diagnostics: Vec::new(),
        nonlocal_bind: Default::default(),
        resolvers: Default::default(),
        forwarding: Default::default(),
    }
}

fn policy() -> NormalizedPolicy {
    NormalizedPolicy {
        version: 1,
        default_action: Action::Deny,
        zones: Default::default(),
        rules: Vec::new(),
        nat: Vec::new(),
    }
}

fn audit_golden(name: &str, policy: &NormalizedPolicy, snapshot: &snapshot::ObservationSnapshot) {
    let actual = evaluate(policy, snapshot)
        .expect("golden scenario should produce a valid report")
        .json()
        .unwrap();
    crate::test_support::assert_golden("audit", name, &actual);
}

fn golden_scenario(name: &str) -> (NormalizedPolicy, snapshot::ObservationSnapshot) {
    use crate::docker::{
        ContainerAddress, ContainerInstance, ContainerObservation, FieldProvenance, HostBinding,
        IdentitySource, LifecycleState, LogicalIdentity, NetworkMode, ObservedPublishedEndpoint,
        OperationalStatus, PublicationMechanism, TransportProtocol as DockerProtocol,
    };
    use crate::host::{
        AddressScope, InterfaceAddress, InterfaceState, IpFamily, NetworkInterface, NetworkRoute,
        RouteType, SocketListener, SocketOwner, TransportProtocol as HostProtocol,
    };

    let bindings: Vec<(&str, IpFamily, u16, &str)> = match name {
        "public-bind" => vec![("8.8.8.8", IpFamily::Ipv4, 8443, "eth0")],
        "loopback" => vec![("127.0.0.1", IpFamily::Ipv4, 8080, "lo")],
        "tailscale-only" => vec![("100.64.10.20", IpFamily::Ipv4, 8443, "tailscale0")],
        "dual-stack" => vec![
            ("8.8.8.8", IpFamily::Ipv4, 8443, "eth0"),
            ("2001:db8::10", IpFamily::Ipv6, 8443, "eth0"),
        ],
        _ => panic!("unknown audit golden scenario {name}"),
    };
    let mut docker_observation = docker(docker::CollectionOutcome::Complete);
    let endpoints = bindings
        .iter()
        .map(
            |(address, family, host_port, _)| ObservedPublishedEndpoint {
                instance_id: "golden-container-1".into(),
                host: HostBinding {
                    address: Some(address.parse().unwrap()),
                    port: *host_port,
                },
                container_port: 8080,
                container_addresses: vec![ContainerAddress {
                    network: "bridge".into(),
                    address: "172.18.0.2".parse().unwrap(),
                    provenance: FieldProvenance::DockerInspection,
                }],
                protocol: DockerProtocol::Tcp,
                family: match family {
                    IpFamily::Ipv4 => docker::IpFamily::Ipv4,
                    IpFamily::Ipv6 => docker::IpFamily::Ipv6,
                },
                network_mode: NetworkMode::Bridge,
                mechanism: PublicationMechanism::Nat,
                provenance: FieldProvenance::PortBinding,
            },
        )
        .collect::<Vec<_>>();
    docker_observation.containers.push(ContainerObservation {
        netns: None,
        netns_gap: None,
        names: Vec::new(),
        addresses: Vec::new(),
        logical_identity: Some(LogicalIdentity {
            value: "docker:demo/web".into(),
            source: IdentitySource::ComposeLabels,
        }),
        instance: ContainerInstance {
            id: "golden-container-1".into(),
            replica_key: "demo/web".into(),
        },
        lifecycle: LifecycleState::Running,
        operational_status: OperationalStatus::Running,
        network_mode: NetworkMode::Bridge,
        configured_publications: Vec::new(),
        observed_endpoints: endpoints,
    });

    let mut host_observation = host(Vec::new());
    let mut interfaces = Vec::new();
    let mut addresses = Vec::new();
    let mut listeners = Vec::new();
    let mut routes = Vec::new();
    for (address, family, host_port, interface) in &bindings {
        let index = if *interface == "lo" {
            1
        } else if *interface == "tailscale0" {
            7
        } else {
            2
        };
        if !interfaces
            .iter()
            .any(|item: &NetworkInterface| item.name == *interface)
        {
            interfaces.push(NetworkInterface {
                master: None,
                index,
                name: (*interface).into(),
                administrative_state: InterfaceState::Up,
                operational_state: InterfaceState::Up,
                kind: None,
            });
        }
        let ip: IpAddr = address.parse().unwrap();
        addresses.push(InterfaceAddress {
            interface_index: Some(index),
            interface_name: Some((*interface).into()),
            address: ip,
            prefix_length: Some(if *family == IpFamily::Ipv4 { 24 } else { 64 }),
            scope: if *interface == "lo" {
                AddressScope::Host
            } else {
                AddressScope::Global
            },
        });
        listeners.push(SocketListener {
            protocol: HostProtocol::Tcp,
            family: *family,
            address: ip,
            wildcard: false,
            port: *host_port,
            interface_index: Some(index),
            interface_name: Some((*interface).into()),
            owner: SocketOwner::Unknown,
        });
        if *interface != "lo" {
            routes.push(NetworkRoute {
                family: *family,
                destination: if *family == IpFamily::Ipv4 {
                    "0.0.0.0"
                } else {
                    "::"
                }
                .parse()
                .unwrap(),
                prefix_length: 0,
                gateway: None,
                interface_index: Some(index),
                interface_name: Some((*interface).into()),
                table: Some(254),
                metric: Some(100 + index),
                route_type: RouteType::Unicast,
            });
        }
    }
    host_observation.interfaces = dimension(interfaces);
    host_observation.addresses = dimension(addresses.clone());
    host_observation.listeners = dimension(listeners);
    host_observation.routes = dimension(routes);
    if name == "tailscale-only" {
        host_observation.tailscale = dimension(vec![crate::host::TailscaleObservation {
            state: crate::host::TailscaleState::Present,
            interface_index: Some(7),
            interface_name: Some("tailscale0".into()),
            addresses,
        }]);
    }

    let source = if name == "tailscale-only" {
        "zone:tailscale"
    } else if name == "loopback" {
        "cidr:127.0.0.1/32"
    } else {
        "cidr:8.8.8.8/32"
    };
    let mut policy_text = format!(
        "version = 1\ndefault_action = \"deny\"\n\n[[rules]]\nid = \"allow-web\"\nsource = \"{source}\"\ndestination = \"docker:demo/web\"\nports = [8080]\nprotocol = \"tcp\"\naction = \"allow\"\npriority = 100\n"
    );
    if name == "tailscale-only" {
        policy_text.push_str("\n[zones.tailscale]\ninterfaces = [\"tailscale0\"]\n");
    } else if name == "dual-stack" {
        policy_text.push_str(
                "\n[[rules]]\nid = \"allow-web-v6\"\nsource = \"cidr:2001:db8::/64\"\ndestination = \"docker:demo/web\"\nports = [8080]\nprotocol = \"tcp\"\naction = \"allow\"\npriority = 100\n",
            );
    }
    let policy = crate::parse_and_normalize(&policy_text).unwrap().policy;
    let snapshot = snapshot::ObservationSnapshot::compose(docker_observation, host_observation);
    (policy, snapshot)
}

#[test]
fn public_loopback_tailscale_and_dual_stack_reports_match_goldens() {
    for name in ["public-bind", "loopback", "tailscale-only", "dual-stack"] {
        let (policy, snapshot) = golden_scenario(name);
        audit_golden(name, &policy, &snapshot);
    }
}

#[test]
fn complete_empty_snapshot_is_a_valid_report_and_never_safe() {
    let report = evaluate(
        &policy(),
        &snapshot::ObservationSnapshot::compose(
            docker(docker::CollectionOutcome::Complete),
            host(Vec::new()),
        ),
    )
    .expect("report");
    assert_eq!(report.version, AUDIT_REPORT_VERSION);
    assert!(report.findings.is_empty());
    assert!(!report.json().unwrap().contains("Safe"));
    assert_eq!(report.json().unwrap(), report.json().unwrap());
}

#[test]
fn unavailable_source_emits_unknown_incomplete_finding() {
    let report = evaluate(
        &policy(),
        &snapshot::ObservationSnapshot::compose(
            docker(docker::CollectionOutcome::Unavailable),
            host(Vec::new()),
        ),
    )
    .expect("partial reports remain valid");
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.category == "IncompleteObservation")
        .expect("incomplete finding");
    assert_eq!(finding.assessment, Assessment::Unknown);
    assert_eq!(finding.severity, AuditSeverity::Medium);
}

#[test]
fn incomplete_non_listener_host_sources_emit_findings_without_endpoints() {
    let mut host_observation = host(Vec::new());
    host_observation.addresses.completeness = host::Completeness::Unavailable;
    host_observation.addresses.outcome = host::CollectionOutcome::Unavailable;
    host_observation.addresses.limitations = vec![host::Limitation::ProcfsUnavailable];
    let report = evaluate(
        &policy(),
        &snapshot::ObservationSnapshot::compose(
            docker(docker::CollectionOutcome::Complete),
            host_observation,
        ),
    )
    .unwrap();
    let finding = report
        .findings
        .iter()
        .find(|finding| {
            finding.category == "IncompleteObservation" && finding.subject == "host_addresses"
        })
        .unwrap();

    assert_eq!(finding.assessment, Assessment::Unknown);
    assert_eq!(finding.coverage[0].status, "unavailable");
    assert!(
        finding
            .limitations
            .contains(&"ProcfsUnavailable".to_owned())
    );
}

#[test]
fn standalone_host_listener_is_not_reported_as_observed_exposure() {
    let listener = host::SocketListener {
        protocol: host::TransportProtocol::Tcp,
        family: host::IpFamily::Ipv4,
        address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        wildcard: true,
        port: 8080,
        interface_index: None,
        interface_name: None,
        owner: host::SocketOwner::Unknown,
    };
    let report = evaluate(
        &policy(),
        &snapshot::ObservationSnapshot::compose(
            docker(docker::CollectionOutcome::Complete),
            host(vec![listener]),
        ),
    )
    .unwrap();
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.category == "HostListener")
        .unwrap();

    assert_eq!(finding.assessment, Assessment::Unknown);
    assert!(
        finding
            .severity_factors
            .justification
            .contains("not proof of external reachability")
    );
}

fn docker_published_port_fixture() -> (crate::NormalizedPolicy, snapshot::ObservationSnapshot) {
    let endpoint = docker::ObservedPublishedEndpoint {
        instance_id: "instance-1".into(),
        host: docker::HostBinding {
            address: Some("192.0.2.10".parse().unwrap()),
            port: 8080,
        },
        container_port: 80,
        container_addresses: vec![docker::ContainerAddress {
            network: "bridge".into(),
            address: "172.20.0.3".parse().unwrap(),
            provenance: docker::FieldProvenance::DockerInspection,
        }],
        protocol: docker::TransportProtocol::Tcp,
        family: docker::IpFamily::Ipv4,
        network_mode: docker::NetworkMode::Bridge,
        mechanism: docker::PublicationMechanism::Nat,
        provenance: docker::FieldProvenance::PortBinding,
    };
    let mut second_target = endpoint.clone();
    second_target.container_addresses = vec![docker::ContainerAddress {
        network: "custom".into(),
        address: "10.20.0.4".parse().unwrap(),
        provenance: docker::FieldProvenance::DockerInspection,
    }];
    let mut provenance_variant = endpoint.clone();
    provenance_variant.provenance = docker::FieldProvenance::DockerInspection;
    let mut docker_observation = docker(docker::CollectionOutcome::Complete);
    docker_observation
        .containers
        .push(docker::ContainerObservation {
            netns: None,
            netns_gap: None,
            names: Vec::new(),
            addresses: Vec::new(),
            logical_identity: Some(docker::LogicalIdentity {
                value: "docker:demo/api".into(),
                source: docker::IdentitySource::ComposeLabels,
            }),
            instance: docker::ContainerInstance {
                id: "instance-1".into(),
                replica_key: "api".into(),
            },
            lifecycle: docker::LifecycleState::Running,
            operational_status: docker::OperationalStatus::Running,
            network_mode: docker::NetworkMode::Bridge,
            configured_publications: Vec::new(),
            observed_endpoints: vec![endpoint, second_target, provenance_variant],
        });
    let listener = host::SocketListener {
        protocol: host::TransportProtocol::Tcp,
        family: host::IpFamily::Ipv4,
        address: "192.0.2.10".parse().unwrap(),
        wildcard: false,
        port: 8080,
        interface_index: Some(2),
        interface_name: Some("eth0".into()),
        owner: host::SocketOwner::Unknown,
    };
    let mut host_observation = host(vec![listener]);
    host_observation
        .addresses
        .records
        .push(host::InterfaceAddress {
            interface_index: Some(2),
            interface_name: Some("eth0".into()),
            address: "192.0.2.10".parse().unwrap(),
            prefix_length: Some(24),
            scope: host::AddressScope::Global,
        });
    host_observation.routes.records.push(host::NetworkRoute {
        family: host::IpFamily::Ipv4,
        destination: "192.0.2.0".parse().unwrap(),
        prefix_length: 24,
        gateway: None,
        interface_index: Some(2),
        interface_name: Some("eth0".into()),
        table: Some(254),
        metric: Some(10),
        route_type: host::RouteType::Unicast,
    });
    let snapshot = snapshot::ObservationSnapshot::compose(docker_observation, host_observation);
    let policy = crate::parse_and_normalize(
        r#"
version = 1
default_action = "deny"
[[rules]]
id = "service-port-80"
source = "cidr:192.0.2.0/24"
destination = "docker:demo/api"
ports = [80]
protocol = "tcp"
action = "allow"
priority = 10
"#,
    )
    .unwrap()
    .policy;
    (policy, snapshot)
}

#[test]
fn docker_policy_matches_container_port_for_every_published_target() {
    let (policy, snapshot) = docker_published_port_fixture();
    let report = evaluate(&policy, &snapshot).unwrap();
    let published = report
        .findings
        .iter()
        .filter(|finding| finding.category == "PublishedPort")
        .collect::<Vec<_>>();

    assert_eq!(published.len(), 3);
    assert!(published.iter().all(|finding| {
        finding.policy.matching_rule_ids == vec!["service-port-80".to_owned()]
            && finding.policy.declared == "allow"
            && finding.assessment == Assessment::PotentialExposure
    }));
    let explanation = crate::explain::explain(&policy, &snapshot, "demo/api").unwrap();
    assert_eq!(explanation.paths.len(), 3);
    assert!(explanation.paths.iter().all(|path| {
        path.host_port == 8080
            && path.container_port == 80
            && path.policy.matching_rule_count == 1
            && path.policy.declared_action == "allow"
            && path.conclusion == crate::explain::PathConclusion::PotentialPath
    }));
    assert!(explanation.human().contains("gateway=None"));
    assert!(explanation.human().contains("type=Unicast"));
}

#[test]
fn docker_published_ports_are_unknown_when_listeners_are_partial() {
    let (policy, snapshot) = docker_published_port_fixture();
    let mut uncertain_host = snapshot.host();
    uncertain_host.listeners.completeness = host::Completeness::Partial;
    uncertain_host.listeners.outcome = host::CollectionOutcome::Partial;
    uncertain_host.listeners.limitations = vec![host::Limitation::PermissionDenied];
    let uncertain_snapshot =
        snapshot::ObservationSnapshot::compose(snapshot.docker(), uncertain_host);
    let uncertain_report = evaluate(&policy, &uncertain_snapshot).unwrap();
    assert!(
        uncertain_report
            .findings
            .iter()
            .filter(|finding| finding.category == "PublishedPort")
            .all(|finding| finding.assessment == Assessment::Unknown)
    );
}

#[test]
fn docker_published_ports_are_unknown_when_routes_are_partial() {
    let (policy, snapshot) = docker_published_port_fixture();
    let mut uncertain_route_host = snapshot.host();
    uncertain_route_host.routes.completeness = host::Completeness::Partial;
    uncertain_route_host.routes.outcome = host::CollectionOutcome::Partial;
    uncertain_route_host.routes.limitations = vec![host::Limitation::PolicyRoutingIncomplete];
    let uncertain_route_snapshot =
        snapshot::ObservationSnapshot::compose(snapshot.docker(), uncertain_route_host);
    let edge_statuses = uncertain_route_snapshot
        .correlations()
        .edges
        .iter()
        .map(|edge| edge.status)
        .collect::<Vec<_>>();
    assert!(edge_statuses.contains(&snapshot::CorrelationEdgeStatus::Confirmed));
    assert!(edge_statuses.contains(&snapshot::CorrelationEdgeStatus::Potential));
    assert!(edge_statuses.contains(&snapshot::CorrelationEdgeStatus::Unknown));
    let uncertain_route_report = evaluate(&policy, &uncertain_route_snapshot).unwrap();
    assert!(
        uncertain_route_report
            .findings
            .iter()
            .filter(|finding| finding.category == "PublishedPort")
            .all(|finding| finding.assessment == Assessment::Unknown)
    );
}

#[test]
fn docker_published_target_addresses_remain_distinct_in_findings_and_json() {
    let (policy, snapshot) = docker_published_port_fixture();
    let report = evaluate(&policy, &snapshot).unwrap();
    let published = report
        .findings
        .iter()
        .filter(|finding| finding.category == "PublishedPort")
        .collect::<Vec<_>>();

    assert_eq!(
        published
            .iter()
            .map(|finding| finding.id.as_str())
            .collect::<BTreeSet<_>>()
            .len(),
        3
    );
    let mut duplicate_finding_report = report.clone();
    duplicate_finding_report.findings.push(published[0].clone());
    assert!(matches!(
        validate_report(&duplicate_finding_report),
        Err(AuditError::InvalidReport(_))
    ));
    let json = report.json().unwrap();
    assert!(json.contains("bridge:172.20.0.3"));
    assert!(json.contains("custom:10.20.0.4"));
}

#[test]
fn docker_policy_on_host_port_does_not_match_container_port_rules() {
    let (policy, snapshot) = docker_published_port_fixture();
    let mut host_port_policy = policy.clone();
    host_port_policy.rules[0].ports = crate::PortScope::Specific(vec![crate::PortRange {
        start: 8080,
        end: 8080,
    }]);
    let host_port_report = evaluate(&host_port_policy, &snapshot).unwrap();
    assert!(
        host_port_report
            .findings
            .iter()
            .filter(|finding| { finding.category == "PublishedPort" })
            .all(|finding| finding.policy.matching_rule_ids.is_empty())
    );
}

#[test]
fn docker_published_findings_are_stable_across_endpoint_order() {
    let (policy, snapshot) = docker_published_port_fixture();
    let report = evaluate(&policy, &snapshot).unwrap();
    let json = report.json().unwrap();
    let mut reversed_docker = snapshot.docker();
    reversed_docker.containers[0].observed_endpoints.reverse();
    let reversed_snapshot =
        snapshot::ObservationSnapshot::compose(reversed_docker, snapshot.host());
    assert_eq!(
        json,
        evaluate(&policy, &reversed_snapshot)
            .unwrap()
            .json()
            .unwrap()
    );
}

#[test]
fn host_listener_findings_are_stable_across_input_order() {
    let listener = |address: &str, port| host::SocketListener {
        protocol: host::TransportProtocol::Tcp,
        family: host::IpFamily::Ipv4,
        address: address.parse().unwrap(),
        wildcard: false,
        port,
        interface_index: Some(2),
        interface_name: Some("eth0".into()),
        owner: host::SocketOwner::Unknown,
    };
    let first = listener("192.0.2.10", 8080);
    let second = listener("192.0.2.11", 8081);
    let mut wildcard_variant = first.clone();
    wildcard_variant.wildcard = true;
    let mut reindexed = first.clone();
    reindexed.interface_index = Some(99);

    let snapshot = snapshot::ObservationSnapshot::compose(
        docker(docker::CollectionOutcome::Complete),
        host(vec![
            first.clone(),
            second,
            first,
            wildcard_variant,
            reindexed,
        ]),
    );
    let report = evaluate(&policy(), &snapshot).unwrap();
    let listener_findings = report
        .findings
        .iter()
        .filter(|finding| finding.category == "HostListener")
        .collect::<Vec<_>>();
    assert_eq!(listener_findings.len(), 3);
    assert_eq!(
        listener_findings
            .iter()
            .map(|finding| finding.id.as_str())
            .collect::<BTreeSet<_>>()
            .len(),
        3
    );

    let mut reordered_host = snapshot.host();
    reordered_host.listeners.records.reverse();
    let reordered_snapshot =
        snapshot::ObservationSnapshot::compose(snapshot.docker(), reordered_host);
    assert_eq!(
        report.json().unwrap(),
        evaluate(&policy(), &reordered_snapshot)
            .unwrap()
            .json()
            .unwrap()
    );
}

#[test]
fn failed_collection_outcome_cannot_be_reported_as_complete_coverage() {
    let mut host_observation = host(Vec::new());
    host_observation.listeners.outcome = host::CollectionOutcome::Unavailable;
    let mut docker_observation = docker(docker::CollectionOutcome::Complete);
    docker_observation.outcome = docker::CollectionOutcome::PermissionDenied;
    docker_observation
        .containers
        .push(docker::ContainerObservation {
            netns: None,
            netns_gap: None,
            names: Vec::new(),
            addresses: Vec::new(),
            logical_identity: None,
            instance: docker::ContainerInstance {
                id: "retained-instance".into(),
                replica_key: "retained-instance".into(),
            },
            lifecycle: docker::LifecycleState::Running,
            operational_status: docker::OperationalStatus::Running,
            network_mode: docker::NetworkMode::Bridge,
            configured_publications: Vec::new(),
            observed_endpoints: Vec::new(),
        });

    let report = evaluate(
        &policy(),
        &snapshot::ObservationSnapshot::compose(docker_observation, host_observation),
    )
    .unwrap();

    let coverage = report
        .findings
        .iter()
        .find(|finding| {
            finding.category == "IncompleteObservation" && finding.subject == "host_listeners"
        })
        .unwrap();
    assert_eq!(coverage.coverage[0].status, "unavailable");
    assert!(report.findings.iter().any(|finding| {
        finding.category == "IncompleteObservation"
            && finding.subject == "docker"
            && finding.coverage[0].status == "unavailable"
    }));
}

#[test]
fn endpoint_assessment_is_deterministic_and_sanitized() {
    let mut d = docker(docker::CollectionOutcome::Complete);
    d.containers.push(docker::ContainerObservation {
        netns: None,
        netns_gap: None,
        names: Vec::new(),
        addresses: Vec::new(),
        logical_identity: Some(docker::LogicalIdentity {
            value: "docker:public/service secret".into(),
            source: docker::IdentitySource::ManyfwLabel,
        }),
        instance: docker::ContainerInstance {
            id: "opaque-instance".into(),
            replica_key: "replica".into(),
        },
        lifecycle: docker::LifecycleState::Running,
        operational_status: docker::OperationalStatus::Running,
        network_mode: docker::NetworkMode::Bridge,
        configured_publications: Vec::new(),
        observed_endpoints: vec![docker::ObservedPublishedEndpoint {
            instance_id: "opaque-instance".into(),
            host: docker::HostBinding {
                address: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                port: 8080,
            },
            container_port: 80,
            container_addresses: Vec::new(),
            protocol: docker::TransportProtocol::Tcp,
            family: docker::IpFamily::Ipv4,
            network_mode: docker::NetworkMode::Bridge,
            mechanism: docker::PublicationMechanism::Nat,
            provenance: docker::FieldProvenance::PortBinding,
        }],
    });
    let report = evaluate(
        &policy(),
        &snapshot::ObservationSnapshot::compose(d, host(Vec::new())),
    )
    .expect("report");
    assert_eq!(
        report.findings[0].assessment,
        Assessment::NoObservedExposure
    );
    assert!(!report.human().contains("secret"));
}

#[test]
fn non_delivering_route_does_not_hide_a_confirmed_listener() {
    // Issue #63 review: the published address also lies in a blackhole route
    // (an Unknown edge since #63). The confirmed listener edge still exposes
    // the endpoint, so the exposure findings are reported as on main (where
    // that route edge was Potential and the assessment PotentialExposure).
    let (_, snapshot) = docker_published_port_fixture();
    let mut host_observation = snapshot.host();
    host_observation.routes.records[0].route_type = host::RouteType::Blackhole;
    let blackhole = snapshot::ObservationSnapshot::compose(snapshot.docker(), host_observation);
    let statuses = blackhole
        .correlations()
        .edges
        .iter()
        .map(|edge| edge.status)
        .collect::<Vec<_>>();
    assert!(statuses.contains(&snapshot::CorrelationEdgeStatus::Confirmed));
    assert!(statuses.contains(&snapshot::CorrelationEdgeStatus::Unknown));
    let policy_with = |ports: &str, action: &str| {
        crate::parse_and_normalize(&format!(
            "version = 1\ndefault_action = \"deny\"\n[[rules]]\nid = \"r\"\nsource = \"cidr:192.0.2.0/24\"\ndestination = \"docker:demo/api\"\nports = [{ports}]\nprotocol = \"tcp\"\naction = \"{action}\"\npriority = 10\n"
        ))
        .unwrap()
        .policy
    };
    let assessments = |report: &AuditReport| {
        report
            .findings
            .iter()
            .filter(|finding| finding.category == "PublishedPort")
            .map(|finding| finding.assessment)
            .collect::<Vec<_>>()
    };
    for (policy, category) in [
        (policy_with("443", "allow"), "UnexpectedExposure"),
        (policy_with("80", "deny"), "PolicyMismatch"),
    ] {
        let report = evaluate(&policy, &blackhole).unwrap();
        // The same assessment as with the delivering (unicast) route.
        let baseline = evaluate(&policy, &snapshot).unwrap();
        assert_eq!(assessments(&report), assessments(&baseline));
        assert!(
            assessments(&report)
                .iter()
                .all(|assessment| *assessment == Assessment::PotentialExposure),
            "{:#?}",
            report.findings
        );
        assert_eq!(
            report
                .findings
                .iter()
                .filter(|finding| finding.category == category)
                .count(),
            3,
            "{category}: {:#?}",
            report.findings
        );
    }
    // Without the listener the blackhole route is the only path evidence
    // beside the address: the endpoint stays unknown, with no finding.
    let mut no_listener = blackhole.host();
    no_listener.listeners.records.clear();
    let unknown = snapshot::ObservationSnapshot::compose(blackhole.docker(), no_listener);
    let report = evaluate(&policy_with("443", "allow"), &unknown).unwrap();
    assert!(
        report
            .findings
            .iter()
            .filter(|finding| finding.category == "PublishedPort")
            .all(|finding| finding.assessment == Assessment::Unknown)
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.category == "UnexpectedExposure")
    );
}
