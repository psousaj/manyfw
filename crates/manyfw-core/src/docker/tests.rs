use super::*;

struct Fake {
    result: Result<ContainerList, TransportError>,
}
impl DockerTransport for Fake {
    fn list_containers(&self) -> Result<ContainerList, TransportError> {
        self.result.clone()
    }
    fn list_networks(&self) -> Option<Result<Vec<NetworkRecord>, TransportError>> {
        Some(Ok(Vec::new()))
    }
}
struct T(u64);
impl Clock for T {
    fn now(&self) -> u64 {
        self.0
    }
}
struct Times(std::sync::Mutex<Vec<u64>>);
impl Clock for Times {
    fn now(&self) -> u64 {
        self.0.lock().unwrap().remove(0)
    }
}

fn record(id: &str, labels: &[(&str, &str)]) -> ContainerRecord {
    let mut identity_labels = IdentityLabels::default();
    for (key, value) in labels {
        match *key {
            "com.manyfw.service-id" => identity_labels.manyfw_service_id = Some((*value).into()),
            "com.docker.compose.project" => identity_labels.compose_project = Some((*value).into()),
            "com.docker.compose.service" => identity_labels.compose_service = Some((*value).into()),
            _ => {}
        }
    }
    ContainerRecord {
        netns: None,
        netns_gap: None,
        names: Vec::new(),
        network_addresses: Vec::new(),
        id: id.into(),
        labels: identity_labels,
        state: "running".into(),
        network_mode: "bridge".into(),
        configured_ports: vec![ConfiguredPortRecord {
            container_port: 8080,
            protocol: "tcp".into(),
            host_bindings: Vec::new(),
        }],
        bindings: vec![BindingRecord {
            host_address: Some("127.0.0.1".into()),
            host_port: 18080,
            container_port: 8080,
            container_addresses: Vec::new(),
            protocol: "tcp".into(),
            mechanism: "nat".into(),
        }],
        observed_at: 10,
    }
}
fn discovery(records: Vec<ContainerRecord>) -> DockerDiscovery {
    DockerDiscovery::new(
        Fake {
            result: Ok(ContainerList {
                collected_at: 10,
                containers: records,
                inspection_failures: Vec::new(),
                inspected_at: Some(10),
            }),
        },
        T(10),
    )
}

#[test]
fn identity_precedence_and_replicas_are_preserved() {
    let mut first = record(
        "b",
        &[
            ("com.manyfw.service-id", "payments"),
            ("com.docker.compose.project", "wrong"),
            ("com.docker.compose.service", "wrong"),
        ],
    );
    first.state = "paused".into();
    let second = record(
        "a",
        &[
            ("com.docker.compose.project", "shop"),
            ("com.docker.compose.service", "api"),
        ],
    );
    let result = discovery(vec![first, second]).collect();
    assert_eq!(result.containers[0].instance.id, "b");
    assert_eq!(
        result.containers[0]
            .logical_identity
            .as_ref()
            .unwrap()
            .value,
        "docker:payments"
    );
    assert_eq!(
        result.containers[1]
            .logical_identity
            .as_ref()
            .unwrap()
            .value,
        "docker:shop/api"
    );
    assert_eq!(result.containers[0].lifecycle, LifecycleState::Paused);
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::DuplicateLogicalIdentity)
    );
}

#[test]
fn endpoint_normalization_keeps_family_and_protocol_distinct() {
    let mut value = record(
        "id",
        &[
            ("com.docker.compose.project", "p"),
            ("com.docker.compose.service", "s"),
        ],
    );
    value.bindings = vec![
        BindingRecord {
            host_address: Some("0.0.0.0".into()),
            host_port: 80,
            container_port: 80,
            container_addresses: Vec::new(),
            protocol: "tcp".into(),
            mechanism: "nat".into(),
        },
        BindingRecord {
            host_address: Some("2001:db8::1".into()),
            host_port: 81,
            container_port: 81,
            container_addresses: Vec::new(),
            protocol: "udp".into(),
            mechanism: "proxy".into(),
        },
    ];
    let endpoints = &discovery(vec![value]).collect().containers[0].observed_endpoints;
    assert_eq!(endpoints[0].family, IpFamily::Ipv4);
    assert_eq!(endpoints[0].protocol, TransportProtocol::Tcp);
    assert_eq!(endpoints[0].network_mode, NetworkMode::Bridge);
    assert_eq!(endpoints[0].mechanism, PublicationMechanism::Nat);
    assert_eq!(endpoints[1].family, IpFamily::Ipv6);
    assert_eq!(endpoints[1].protocol, TransportProtocol::Udp);
    assert_eq!(endpoints[1].mechanism, PublicationMechanism::UserlandProxy);
    assert!(
        endpoints
            .iter()
            .all(|endpoint| endpoint.container_addresses.is_empty())
    );

    let mut duplicate = record("id", &[("com.manyfw.service-id", "svc")]);
    duplicate.bindings.push(BindingRecord {
        host_address: Some("127.0.0.1".into()),
        host_port: 18080,
        container_port: 8080,
        container_addresses: Vec::new(),
        protocol: "tcp".into(),
        mechanism: "proxy".into(),
    });
    let endpoints = &discovery(vec![duplicate]).collect().containers[0].observed_endpoints;
    assert_eq!(endpoints.len(), 2);
}

#[test]
fn older_snapshot_endpoints_default_new_binding_details_to_empty() {
    let configured: ConfiguredPublication = serde_json::from_value(serde_json::json!({
        "container_port": 5432,
        "protocol": "Tcp",
        "network_mode": "Bridge",
        "provenance": "ContainerConfiguration"
    }))
    .unwrap();
    let observed: ObservedPublishedEndpoint = serde_json::from_value(serde_json::json!({
        "instance_id": "instance",
        "host": {"address": null, "port": 15432},
        "container_port": 5432,
        "protocol": "Tcp",
        "family": "Ipv4",
        "network_mode": "Bridge",
        "mechanism": "Nat",
        "provenance": "PortBinding"
    }))
    .unwrap();

    assert!(configured.host_bindings.is_empty());
    assert!(observed.container_addresses.is_empty());
}

#[test]
fn container_network_addresses_keep_target_endpoints_distinct() {
    let mut container = record("instance", &[("com.manyfw.service-id", "service")]);
    container.bindings = vec![
        BindingRecord {
            host_address: Some("127.0.0.1".into()),
            host_port: 8080,
            container_port: 80,
            container_addresses: vec![ContainerAddressRecord {
                network: "bridge".into(),
                address: "172.17.0.2".into(),
            }],
            protocol: "tcp".into(),
            mechanism: "nat".into(),
        },
        BindingRecord {
            host_address: Some("127.0.0.1".into()),
            host_port: 8080,
            container_port: 80,
            container_addresses: vec![ContainerAddressRecord {
                network: "custom".into(),
                address: "10.20.0.3".into(),
            }],
            protocol: "tcp".into(),
            mechanism: "nat".into(),
        },
    ];

    let endpoints = discovery(vec![container])
        .collect()
        .containers
        .remove(0)
        .observed_endpoints;
    assert_eq!(endpoints.len(), 2);
    assert_ne!(
        endpoints[0].container_addresses,
        endpoints[1].container_addresses
    );
    assert!(endpoints.iter().any(|endpoint| {
        endpoint.container_addresses[0].network == "bridge"
            && endpoint.container_addresses[0].address == "172.17.0.2".parse::<IpAddr>().unwrap()
    }));
    assert!(endpoints.iter().any(|endpoint| {
        endpoint.container_addresses[0].network == "custom"
            && endpoint.container_addresses[0].address == "10.20.0.3".parse::<IpAddr>().unwrap()
    }));
}

#[test]
fn replicas_share_identity_without_being_duplicate_identity_errors() {
    let first = record("a", &[("com.manyfw.service-id", "payments")]);
    let second = record("b", &[("com.manyfw.service-id", "payments")]);
    let result = discovery(vec![first, second]).collect();
    assert_eq!(result.containers.len(), 2);
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == DiagnosticCode::DuplicateLogicalIdentity)
    );
}

#[test]
fn conflicting_identity_labels_are_reported_without_falling_back_to_an_instance() {
    let value = record(
        "id",
        &[
            ("com.manyfw.service-id", "payments"),
            ("com.docker.compose.project", "shop"),
            ("com.docker.compose.service", "api"),
        ],
    );
    let result = discovery(vec![value]).collect();
    assert_eq!(
        result.containers[0]
            .logical_identity
            .as_ref()
            .unwrap()
            .value,
        "docker:payments"
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == DiagnosticCode::IdentityConflict)
    );
}

#[test]
fn unknown_identity_is_explicit_and_prohibited_metadata_is_not_serialized() {
    let value = record(
        "id",
        &[
            ("name", "secret-looking-name"),
            ("image", "private/image"),
            ("com.docker.compose.project", "bad project"),
        ],
    );
    let result = discovery(vec![value]).collect();
    assert_eq!(result.containers[0].logical_identity, None);
    let json = serde_json::to_string(&result).unwrap();
    assert!(!json.contains("secret-looking-name"));
    assert!(!json.contains("private/image"));
    assert!(result.limitations.contains(&Limitation::IdentityUnresolved));
}

#[test]
fn failures_are_distinguished_from_zero_candidates() {
    let empty = discovery(Vec::new()).collect();
    assert_eq!(empty.outcome, CollectionOutcome::Complete);
    assert!(empty.containers.is_empty());
    let unavailable = DockerDiscovery::new(
        Fake {
            result: Err(TransportError::Unavailable),
        },
        T(10),
    )
    .collect();
    assert_eq!(unavailable.outcome, CollectionOutcome::Unavailable);
    assert_eq!(unavailable.completeness, Completeness::Unavailable);

    let permission_denied = DockerDiscovery::new(
        Fake {
            result: Err(TransportError::PermissionDenied),
        },
        T(10),
    )
    .collect();
    assert_eq!(
        permission_denied.outcome,
        CollectionOutcome::PermissionDenied
    );
    assert_eq!(permission_denied.completeness, Completeness::Unknown);
    assert_eq!(
        permission_denied.limitations,
        [Limitation::PermissionDenied]
    );
    assert_eq!(
        permission_denied.diagnostics[0].message,
        "Docker container listing failed: permission denied"
    );
    assert!(permission_denied.containers.is_empty());
}

#[test]
fn malformed_ports_are_quarantined_as_a_partial_snapshot() {
    let mut value = record("id", &[("com.manyfw.service-id", "svc")]);
    value.bindings[0].protocol = "sctp".into();
    let result = discovery(vec![value]).collect();
    assert_eq!(result.outcome, CollectionOutcome::Malformed);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == DiagnosticCode::MalformedContainer)
    );
    assert!(result.containers[0].observed_endpoints.is_empty());

    let mut value = record("id", &[("com.manyfw.service-id", "svc")]);
    value.bindings[0].host_address = Some("not-an-address".into());
    let result = discovery(vec![value]).collect();
    assert!(result.containers[0].observed_endpoints.is_empty());
}

#[test]
fn partial_inspection_keeps_valid_observations_and_sanitizes_errors() {
    let value = record("id", &[("com.manyfw.service-id", "svc")]);
    let result = DockerDiscovery::new(
        Fake {
            result: Ok(ContainerList {
                collected_at: 10,
                containers: vec![value],
                inspection_failures: vec![InspectionFailure {
                    instance_id: "other".into(),
                    kind: InspectionFailureKind::Failed,
                }],
                inspected_at: Some(10),
            }),
        },
        T(10),
    )
    .collect();
    assert_eq!(result.outcome, CollectionOutcome::Partial);
    assert_eq!(result.containers.len(), 1);
    assert_eq!(
        result.diagnostics[0].message,
        "Docker inspection failed for an allowlisted instance"
    );

    let result = DockerDiscovery::new(
        Fake {
            result: Ok(ContainerList {
                collected_at: 10,
                containers: vec![record("valid", &[("com.manyfw.service-id", "svc")])],
                inspection_failures: vec![InspectionFailure {
                    instance_id: "restricted-instance".into(),
                    kind: InspectionFailureKind::PermissionDenied,
                }],
                inspected_at: Some(10),
            }),
        },
        T(10),
    )
    .collect();
    assert_eq!(result.outcome, CollectionOutcome::Partial);
    assert_eq!(result.completeness, Completeness::Partial);
    assert_eq!(result.containers.len(), 1);
    assert!(result.limitations.contains(&Limitation::InspectionFailed));
    assert_eq!(
        result.diagnostics[0].message,
        "permission denied while inspecting a Docker container"
    );
    assert_eq!(
        result.diagnostics[0].instance_id.as_deref(),
        Some("restricted-instance")
    );
}

#[test]
fn malformed_inspection_failure_is_not_downgraded_to_partial() {
    let result = DockerDiscovery::new(
        Fake {
            result: Ok(ContainerList {
                collected_at: 10,
                containers: Vec::new(),
                inspection_failures: vec![InspectionFailure {
                    instance_id: "container".into(),
                    kind: InspectionFailureKind::Malformed,
                }],
                inspected_at: Some(10),
            }),
        },
        T(10),
    )
    .collect();
    assert_eq!(result.outcome, CollectionOutcome::Malformed);
    assert!(result.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == DiagnosticCode::MalformedContainer
            && diagnostic.message == "Docker returned malformed data for an allowlisted instance"
    }));
}

#[test]
fn lifecycle_network_and_temporal_outcomes_are_retained() {
    let mut value = record("id", &[("com.manyfw.service-id", "svc")]);
    value.state = "restarting".into();
    value.network_mode = "container:other".into();
    value.observed_at = 11;
    let result = DockerDiscovery::new(
        Fake {
            result: Ok(ContainerList {
                collected_at: 11,
                containers: vec![value],
                inspection_failures: Vec::new(),
                inspected_at: Some(11),
            }),
        },
        T(10),
    )
    .collect();
    assert_eq!(result.containers[0].lifecycle, LifecycleState::Restarting);
    assert_eq!(
        result.containers[0].network_mode,
        NetworkMode::Container("other".into())
    );
    assert_eq!(result.outcome, CollectionOutcome::TemporalInconsistency);

    let result = DockerDiscovery::new(
        Fake {
            result: Ok(ContainerList {
                collected_at: 9,
                containers: Vec::new(),
                inspection_failures: Vec::new(),
                inspected_at: None,
            }),
        },
        Times(std::sync::Mutex::new(vec![10, 9])),
    )
    .collect();
    assert_eq!(result.outcome, CollectionOutcome::TemporalInconsistency);
}

#[test]
fn short_selector_requires_one_observed_logical_identity() {
    let result = discovery(vec![record(
        "id",
        &[
            ("com.docker.compose.project", "shop"),
            ("com.docker.compose.service", "api"),
        ],
    )])
    .collect();
    assert_eq!(
        DockerDiscovery::resolve_short_selector(&result, "api").unwrap(),
        "docker:shop/api"
    );
    assert_eq!(
        DockerDiscovery::resolve_short_selector(&result, "missing"),
        Err(ShortSelectorError::Unresolved)
    );
}

#[test]
fn response_order_is_stable() {
    let a = record(
        "z",
        &[
            ("com.docker.compose.project", "p"),
            ("com.docker.compose.service", "z"),
        ],
    );
    let b = record(
        "a",
        &[
            ("com.docker.compose.project", "p"),
            ("com.docker.compose.service", "a"),
        ],
    );
    let left = discovery(vec![a.clone(), b.clone()]).collect();
    let right = discovery(vec![b, a]).collect();
    assert_eq!(left.containers, right.containers);
}

fn network(name: &str, id: &str, driver: &str, option: Option<&str>) -> NetworkRecord {
    NetworkRecord {
        name: name.into(),
        id: id.into(),
        driver: driver.into(),
        bridge_name_option: option.map(str::to_owned),
        ipam: Vec::new(),
    }
}

#[test]
fn network_bridges_resolve_from_docker_naming() {
    let resolved = |record: NetworkRecord| resolve_network(&record).bridge;
    // The default network names its bridge in its options; without the
    // option it is still docker0.
    assert_eq!(
        resolved(network("bridge", "f00dbabe", "bridge", Some("docker0"))),
        NetworkBridge::Interface("docker0".into())
    );
    assert_eq!(
        resolved(network("bridge", "f00dbabe", "bridge", None)),
        NetworkBridge::Interface("docker0".into())
    );
    // A user network: br- and the first twelve characters of its id, unless
    // `com.docker.network.bridge.name` overrides it.
    assert_eq!(
        resolved(network("app_net", "0123456789abcdef0123", "bridge", None)),
        NetworkBridge::Interface("br-0123456789ab".into())
    );
    assert_eq!(
        resolved(network(
            "app_net",
            "0123456789abcdef0123",
            "bridge",
            Some("appbr0")
        )),
        NetworkBridge::Interface("appbr0".into())
    );
    for driver in ["host", "null", "overlay", "macvlan", "ipvlan"] {
        assert_eq!(
            resolved(network("n", "0123456789ab", driver, None)),
            NetworkBridge::NotApplicable,
            "{driver}"
        );
    }
    // Unknown drivers, short or non-hex ids, and invalid names never resolve.
    for record in [
        network("n", "0123456789ab", "weave", None),
        network("n", "0123", "bridge", None),
        network("n", "zzzzzzzzzzzzzz", "bridge", None),
        network(
            "n",
            "0123456789ab",
            "bridge",
            Some("a name too long for linux"),
        ),
        network("n", "0123456789ab", "bridge", Some("br/0")),
    ] {
        assert!(
            matches!(resolved(record.clone()), NetworkBridge::Unresolved(_)),
            "{record:?}"
        );
    }
}

struct NetworkFake {
    networks: Option<Result<Vec<NetworkRecord>, TransportError>>,
}
impl DockerTransport for NetworkFake {
    fn list_containers(&self) -> Result<ContainerList, TransportError> {
        Ok(ContainerList {
            collected_at: 10,
            containers: Vec::new(),
            inspection_failures: Vec::new(),
            inspected_at: Some(10),
        })
    }
    fn list_networks(&self) -> Option<Result<Vec<NetworkRecord>, TransportError>> {
        self.networks.clone()
    }
}

#[test]
fn discovery_records_networks_only_when_the_transport_observes_them() {
    let collect = |networks| {
        DockerDiscovery::new(NetworkFake { networks }, T(10))
            .collect()
            .networks
    };
    // A transport that lists no networks leaves `networks` absent, and that
    // is never a Complete discovery (see the test below).
    assert_eq!(collect(None), None);
    let observed = collect(Some(Ok(vec![
        network("bridge", "f00dbabe", "bridge", Some("docker0")),
        network("app_net", "0123456789abcdef", "bridge", None),
        network("host", "aaaa", "host", None),
    ])))
    .unwrap();
    assert_eq!(observed.outcome, CollectionOutcome::Complete);
    assert_eq!(
        observed.bridges().unwrap(),
        vec!["br-0123456789ab".to_owned(), "docker0".to_owned()]
    );
    assert_eq!(
        observed.bridge_of("app_net"),
        Some("br-0123456789ab".into())
    );
    assert_eq!(observed.bridge_of("host"), None);
    // A failed listing is recorded, and its bridges are not trusted.
    let failed = collect(Some(Err(TransportError::PermissionDenied))).unwrap();
    assert_eq!(failed.outcome, CollectionOutcome::PermissionDenied);
    assert!(failed.bridges().is_err());
    assert_eq!(failed.bridge_of("bridge"), None);
    // One unresolved bridge makes the whole set unknown.
    let unresolved = collect(Some(Ok(vec![
        network("bridge", "f00dbabe", "bridge", Some("docker0")),
        network("plugin", "0123456789ab", "weave", None),
    ])))
    .unwrap();
    assert!(unresolved.bridges().unwrap_err().contains("plugin"));
}

/// Docker's container names are kept without the leading slash, sorted and
/// deduplicated, and only those the adapter can match exactly; they are what
/// `container:<name>` resolves against (never a label).
#[test]
fn container_names_lose_the_slash_and_unmatchable_names_are_dropped() {
    let names = [
        "/web-main",
        "web-main",
        "/b.c_d",
        "/a",
        "weird name",
        "/x/y",
        "",
    ]
    .map(String::from);
    assert_eq!(
        super::container_names(&names),
        vec!["a".to_owned(), "b.c_d".to_owned(), "web-main".to_owned()]
    );
    assert!(super::container_names(&[]).is_empty());
}

/// A transport that lists no networks is a defect, never a quiet absence:
/// the discovery is Partial with a diagnostic and the `NetworksNotObserved`
/// limitation, so a snapshot without `networks` can never be `Complete`
/// (a regression once dropped the live engine's listing and left exactly that,
/// refusing every Docker-dependent plan with a misleading reason).
#[test]
fn a_transport_that_lists_no_networks_is_never_a_complete_discovery() {
    let result = DockerDiscovery::new(NetworkFake { networks: None }, T(10)).collect();
    assert_eq!(result.networks, None);
    assert_eq!(result.outcome, CollectionOutcome::Partial);
    assert_ne!(result.completeness, Completeness::Complete);
    assert!(
        result
            .limitations
            .contains(&Limitation::NetworksNotObserved)
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.message.contains("networks were not observed")),
        "{:?}",
        result.diagnostics
    );
    // With the listing it is Complete, as ever.
    let result = DockerDiscovery::new(
        NetworkFake {
            networks: Some(Ok(Vec::new())),
        },
        T(10),
    )
    .collect();
    assert_eq!(result.outcome, CollectionOutcome::Complete);
    assert!(result.networks.is_some());
    assert!(
        !result
            .limitations
            .contains(&Limitation::NetworksNotObserved)
    );
}
