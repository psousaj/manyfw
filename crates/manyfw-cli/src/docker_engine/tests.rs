use super::*;
use manyfw_core::docker::{
    CollectionOutcome, DockerDiscovery, IdentitySource, NetworkMode, ObservedPublishedEndpoint,
};
use serde_json::json;
use std::collections::HashMap;

struct SystemClock;

impl manyfw_core::docker::Clock for SystemClock {
    fn now(&self) -> u64 {
        now_millis()
    }
}

#[derive(Default)]
struct FakeApi {
    summaries: Vec<ContainerSummary>,
    inspections: HashMap<String, Result<ContainerInspectResponse, DockerApiError>>,
    list_error: Option<DockerApiError>,
    firewall_mode: DockerFirewallMode,
    /// How many times the firewall mode (Docker's `version` and `/info`) was
    /// asked for.
    firewall_calls: std::sync::atomic::AtomicUsize,
    /// The ids inspected, in call order.
    inspected: std::sync::Mutex<Vec<String>>,
    /// How long each inspection takes, and the most that ran at once.
    inspect_delay: std::time::Duration,
    in_flight: std::sync::atomic::AtomicUsize,
    max_in_flight: std::sync::atomic::AtomicUsize,
    /// How long the container listing takes, and the time the bounded network
    /// listing was given.
    list_delay: std::time::Duration,
    networks_limit: std::sync::Mutex<Option<std::time::Duration>>,
}

impl DockerEngineApi for FakeApi {
    fn list_containers(&self) -> Result<Vec<ContainerSummary>, DockerApiError> {
        std::thread::sleep(self.list_delay);
        self.list_error
            .map_or_else(|| Ok(self.summaries.clone()), Err)
    }

    fn list_networks(&self) -> Option<Result<Vec<Network>, DockerApiError>> {
        Some(Ok(Vec::new()))
    }

    fn list_networks_bounded(
        &self,
        limits: &SyncLimits,
    ) -> Option<Result<Vec<Network>, DockerApiError>> {
        *self.networks_limit.lock().unwrap() = Some(limits.per_call);
        Some(Ok(Vec::new()))
    }

    fn inspect_container(&self, id: &str) -> Result<ContainerInspectResponse, DockerApiError> {
        use std::sync::atomic::Ordering;
        self.inspected.lock().unwrap().push(id.to_owned());
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(now, Ordering::SeqCst);
        std::thread::sleep(self.inspect_delay);
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        self.inspections
            .get(id)
            .cloned()
            .unwrap_or(Err(DockerApiError::Unavailable))
    }

    fn firewall_mode(&self) -> Result<DockerFirewallMode, DockerApiError> {
        self.firewall_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(self.firewall_mode)
    }
}

fn summary(id: &str) -> ContainerSummary {
    serde_json::from_value(json!({
        "Id": id,
        "Labels": {
            "com.manyfw.service-id": "inventory/postgres",
            "com.docker.compose.project": "inventory",
            "com.docker.compose.service": "postgres",
            "com.example.secret": "not-allowlisted"
        },
        "State": "running",
        "HostConfig": {"NetworkMode": "bridge"}
    }))
    .unwrap()
}

fn inspection(id: &str) -> ContainerInspectResponse {
    serde_json::from_value(json!({
        "Id": id,
        "State": {"Status": "running"},
        "HostConfig": {
            "NetworkMode": "bridge",
            "PortBindings": {
                "5432/tcp": [{"HostIp": "127.0.0.1", "HostPort": "5432"}]
            }
        },
        "Config": {
            "Labels": {
                "com.manyfw.service-id": "inventory/postgres",
                "com.docker.compose.project": "inventory",
                "com.docker.compose.service": "postgres",
                "com.example.secret": "not-allowlisted"
            },
            "ExposedPorts": {"5432/tcp": {}}
        },
        "NetworkSettings": {
            "Networks": {
                "bridge": {"IPAddress": "172.17.0.2", "GlobalIPv6Address": ""}
            },
            "Ports": {
                "5432/tcp": [
                    {"HostIp": "0.0.0.0", "HostPort": "15432"},
                    {"HostIp": "::", "HostPort": "15432"}
                ]
            }
        }
    }))
    .unwrap()
}

fn protocol_inspection(id: &str, network_mode: &str) -> ContainerInspectResponse {
    serde_json::from_value(json!({
        "Id": id,
        "State": {"Status": "running"},
        "HostConfig": {
            "NetworkMode": network_mode,
            "PortBindings": {
                "5432/tcp": [{"HostIp": "127.0.0.1", "HostPort": "25432"}],
                "5434/tcp": [{"HostIp": "0.0.0.0", "HostPort": "25434"}]
            }
        },
        "Config": {
            "Labels": {"com.manyfw.service-id": "inventory/postgres"},
            "ExposedPorts": {
                "5432/tcp": {},
                "5432/udp": {},
                "5433/udp": {}
            }
        },
        "NetworkSettings": {
            "Networks": {
                "custom-overlay": {
                    "IPAddress": "172.20.0.3",
                    "GlobalIPv6Address": "2001:db8::3"
                }
            },
            "Ports": {
                "5432/tcp": [
                    {"HostIp": "127.0.0.1", "HostPort": "15432"}
                ],
                "5432/udp": [
                    {"HostIp": "::", "HostPort": "15433"}
                ],
                "5433/udp": null
            }
        }
    }))
    .unwrap()
}

#[test]
fn discovery_projects_allowlisted_engine_data_and_preserves_dual_stack_bindings() {
    let api = FakeApi {
        summaries: vec![summary("container-1")],
        inspections: HashMap::from([("container-1".into(), Ok(inspection("container-1")))]),
        ..Default::default()
    };
    let result = DockerDiscovery::new(DockerEngineTransport::new(api), SystemClock).collect();

    assert_eq!(result.outcome, CollectionOutcome::Complete);
    assert_eq!(result.firewall_mode, DockerFirewallMode::Unknown);
    let container = &result.containers[0];
    assert_eq!(
        container.logical_identity.as_ref().unwrap().value,
        "docker:inventory/postgres"
    );
    assert_eq!(
        container.logical_identity.as_ref().unwrap().source,
        IdentitySource::ManyfwLabel
    );
    assert_eq!(container.network_mode, NetworkMode::Bridge);
    assert_eq!(container.configured_publications.len(), 1);
    assert_eq!(container.configured_publications[0].host_bindings.len(), 1);
    assert_eq!(
        container.configured_publications[0].host_bindings[0].port,
        docker::ConfiguredHostPort::Port(5432)
    );
    assert_eq!(
        container.configured_publications[0].host_bindings[0].address,
        docker::ConfiguredHostAddress::Address("127.0.0.1".parse().unwrap())
    );
    assert_eq!(container.observed_endpoints.len(), 2);
    assert!(container.observed_endpoints.iter().any(|endpoint| matches!(
        endpoint,
        ObservedPublishedEndpoint {
            family: manyfw_core::docker::IpFamily::Ipv4,
            ..
        }
    )));
    assert!(container.observed_endpoints.iter().any(|endpoint| matches!(
        endpoint,
        ObservedPublishedEndpoint {
            family: manyfw_core::docker::IpFamily::Ipv6,
            ..
        }
    )));
    let serialized = serde_json::to_string(&result).unwrap();
    assert!(!serialized.contains("not-allowlisted"));
}

/// Every network attachment is projected (#65 stage 5: a `docker:` source
/// is matched by these addresses), published or not, and an empty IPv6
/// address is not one.
#[test]
fn every_network_attachment_is_projected_published_or_not() {
    let mut unpublished = inspection("container-2");
    unpublished.network_settings.as_mut().unwrap().ports = None;
    unpublished.host_config.as_mut().unwrap().port_bindings = None;
    let api = FakeApi {
        summaries: vec![summary("container-1"), summary("container-2")],
        inspections: HashMap::from([
            (
                "container-1".into(),
                Ok(protocol_inspection("container-1", "custom-overlay")),
            ),
            ("container-2".into(), Ok(unpublished)),
        ]),
        ..Default::default()
    };
    let result = DockerDiscovery::new(DockerEngineTransport::new(api), SystemClock).collect();
    let attachments = |id: &str| {
        result
            .containers
            .iter()
            .find(|container| container.instance.id == id)
            .unwrap()
            .addresses
            .iter()
            .map(|address| (address.network.clone(), address.address.to_string()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        attachments("container-1"),
        vec![
            ("custom-overlay".to_owned(), "172.20.0.3".to_owned()),
            ("custom-overlay".to_owned(), "2001:db8::3".to_owned()),
        ]
    );
    assert_eq!(
        attachments("container-2"),
        vec![("bridge".to_owned(), "172.17.0.2".to_owned())]
    );
    let container = result
        .containers
        .iter()
        .find(|container| container.instance.id == "container-2")
        .unwrap();
    assert!(container.observed_endpoints.is_empty());
}

#[test]
fn docker_firewall_mode_comes_from_engine_info_and_unknowns_stay_unknown() {
    assert_eq!(
        versioned_info_endpoint("1.51").as_deref(),
        Some("/v1.51/info")
    );
    for malformed in ["", "1", "1.x", "1.50/../../evil", "1.2.3"] {
        assert_eq!(versioned_info_endpoint(malformed), None);
    }
    for (payload, expected) in [
        (
            br#"{"FirewallBackend":{"Driver":"iptables"}}"#.as_slice(),
            DockerFirewallMode::Iptables,
        ),
        (
            br#"{"FirewallBackend":{"Driver":"nftables"}}"#.as_slice(),
            DockerFirewallMode::NativeNftables,
        ),
        (br#"{}"#.as_slice(), DockerFirewallMode::Unknown),
        (
            br#"{"FirewallBackend":{"Driver":"other"}}"#.as_slice(),
            DockerFirewallMode::Unknown,
        ),
        (b"not-json".as_slice(), DockerFirewallMode::Unknown),
    ] {
        assert_eq!(parse_firewall_mode(payload), expected);
    }

    let result = DockerDiscovery::new(
        DockerEngineTransport::new(FakeApi {
            firewall_mode: DockerFirewallMode::Iptables,
            ..Default::default()
        }),
        SystemClock,
    )
    .collect();
    assert_eq!(result.firewall_mode, DockerFirewallMode::Iptables);
}

#[test]
fn configured_ports_and_observed_tcp_udp_endpoints_remain_distinct() {
    let api = FakeApi {
        summaries: vec![summary("container-1")],
        inspections: HashMap::from([(
            "container-1".into(),
            Ok(protocol_inspection("container-1", "custom-overlay")),
        )]),
        ..Default::default()
    };
    let result = DockerDiscovery::new(DockerEngineTransport::new(api), SystemClock).collect();
    let container = &result.containers[0];

    assert_eq!(container.configured_publications.len(), 4);
    assert_eq!(container.observed_endpoints.len(), 2);
    assert_eq!(
        container.network_mode,
        NetworkMode::Custom("custom-overlay".into())
    );
    assert!(
        container
            .configured_publications
            .iter()
            .any(|configured| configured.container_port == 5433)
    );
    let configured_tcp = container
        .configured_publications
        .iter()
        .find(|configured| {
            configured.container_port == 5432
                && configured.protocol == docker::TransportProtocol::Tcp
        })
        .unwrap();
    assert_eq!(configured_tcp.host_bindings.len(), 1);
    assert_eq!(
        configured_tcp.host_bindings[0].port,
        docker::ConfiguredHostPort::Port(25432)
    );
    let configured_only = container
        .configured_publications
        .iter()
        .find(|configured| configured.container_port == 5434)
        .unwrap();
    assert_eq!(
        configured_only.host_bindings[0].port,
        docker::ConfiguredHostPort::Port(25434)
    );
    assert!(
        !container
            .observed_endpoints
            .iter()
            .any(|endpoint| endpoint.container_port == 5433)
    );
    assert!(
        !container
            .observed_endpoints
            .iter()
            .any(|endpoint| endpoint.container_port == 5434)
    );

    let tcp = container
        .observed_endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == docker::TransportProtocol::Tcp)
        .unwrap();
    assert_eq!(tcp.family, docker::IpFamily::Ipv4);
    assert_eq!(tcp.host.address, Some("127.0.0.1".parse().unwrap()));
    assert_eq!(tcp.host.port, 15432);
    assert_eq!(
        tcp.mechanism,
        docker::PublicationMechanism::Unknown("unknown".into())
    );
    assert_eq!(tcp.provenance, docker::FieldProvenance::PortBinding);

    let udp = container
        .observed_endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == docker::TransportProtocol::Udp)
        .unwrap();
    assert_eq!(udp.family, docker::IpFamily::Ipv6);
    assert_eq!(udp.host.address, None);
    assert_eq!(udp.host.port, 15433);
    assert_eq!(
        udp.mechanism,
        docker::PublicationMechanism::Unknown("unknown".into())
    );
    assert_eq!(udp.provenance, docker::FieldProvenance::PortBinding);
    assert_eq!(tcp.container_port, 5432);
    assert_eq!(tcp.host.port, 15432);
    assert_eq!(tcp.container_addresses.len(), 2);
    assert!(tcp.container_addresses.iter().any(|address| {
        address.network == "custom-overlay"
            && address.address == "172.20.0.3".parse::<std::net::IpAddr>().unwrap()
    }));
    assert!(tcp.container_addresses.iter().any(|address| {
        address.network == "custom-overlay"
            && address.address == "2001:db8::3".parse::<std::net::IpAddr>().unwrap()
    }));
    assert_eq!(udp.container_port, 5432);
}

#[test]
fn malformed_observed_host_address_or_port_marks_collection_partial() {
    for (host_ip, host_port) in [("0.0.0.0", "not-a-port"), ("not-an-address", "15432")] {
        let inspection: ContainerInspectResponse = serde_json::from_value(json!({
            "Id": "container-1",
            "State": {"Status": "running"},
            "HostConfig": {"NetworkMode": "bridge"},
            "Config": {
                "Labels": {"com.manyfw.service-id": "inventory/postgres"},
                "ExposedPorts": {"5432/tcp": {}}
            },
            "NetworkSettings": {
                "Networks": {"bridge": {"IPAddress": "172.17.0.2"}},
                "Ports": {
                    "5432/tcp": [{"HostIp": host_ip, "HostPort": host_port}]
                }
            }
        }))
        .unwrap();
        let api = FakeApi {
            summaries: vec![summary("container-1")],
            inspections: HashMap::from([("container-1".into(), Ok(inspection))]),
            ..Default::default()
        };

        let result = DockerDiscovery::new(DockerEngineTransport::new(api), SystemClock).collect();
        assert_eq!(result.outcome, CollectionOutcome::Malformed);
        assert_eq!(result.completeness, docker::Completeness::Partial);
        assert!(
            result
                .limitations
                .contains(&docker::Limitation::MalformedContainer)
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == docker::DiagnosticCode::MalformedContainer)
        );
        assert!(result.containers[0].observed_endpoints.is_empty());
    }
}

#[test]
fn malformed_configured_host_binding_is_unknown_and_reported_partial() {
    let inspection: ContainerInspectResponse = serde_json::from_value(json!({
        "Id": "container-1",
        "State": {"Status": "running"},
        "HostConfig": {
            "NetworkMode": "bridge",
            "PortBindings": {
                "5432/tcp": [
                    {"HostIp": "", "HostPort": ""},
                    {"HostIp": "not-an-address", "HostPort": "not-a-port"}
                ]
            }
        },
        "Config": {
            "Labels": {"com.manyfw.service-id": "inventory/postgres"},
            "ExposedPorts": {"5432/tcp": {}}
        },
        "NetworkSettings": {
            "Networks": {"bridge": {"IPAddress": "not-an-address"}},
            "Ports": {
                "5432/tcp": [{"HostIp": "0.0.0.0", "HostPort": "15432"}]
            }
        }
    }))
    .unwrap();
    let api = FakeApi {
        summaries: vec![summary("container-1")],
        inspections: HashMap::from([("container-1".into(), Ok(inspection))]),
        ..Default::default()
    };

    let result = DockerDiscovery::new(DockerEngineTransport::new(api), SystemClock).collect();
    let configured = &result.containers[0].configured_publications[0].host_bindings;

    assert_eq!(result.outcome, CollectionOutcome::Malformed);
    assert!(
        result
            .limitations
            .contains(&docker::Limitation::MalformedContainer)
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == docker::DiagnosticCode::MalformedContainer })
    );
    assert!(configured.iter().any(|binding| {
        binding.address == docker::ConfiguredHostAddress::Unspecified
            && binding.port == docker::ConfiguredHostPort::Dynamic
    }));
    assert!(configured.iter().any(|binding| {
        binding.address == docker::ConfiguredHostAddress::Unknown
            && binding.port == docker::ConfiguredHostPort::Unknown
    }));
    assert_eq!(result.containers[0].observed_endpoints.len(), 1);
    assert!(
        result.containers[0].observed_endpoints[0]
            .container_addresses
            .is_empty()
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.message.contains("container network endpoint") })
    );
}

#[test]
fn host_network_configuration_does_not_invent_published_endpoints() {
    let inspection: ContainerInspectResponse = serde_json::from_value(json!({
        "Id": "container-1",
        "State": {"Status": "running"},
        "HostConfig": {"NetworkMode": "host"},
        "Config": {
            "Labels": {"com.manyfw.service-id": "inventory/postgres"},
            "ExposedPorts": {"5432/tcp": {}}
        },
        "NetworkSettings": {"Ports": {}}
    }))
    .unwrap();
    let api = FakeApi {
        summaries: vec![summary("container-1")],
        inspections: HashMap::from([("container-1".into(), Ok(inspection))]),
        ..Default::default()
    };
    let result = DockerDiscovery::new(DockerEngineTransport::new(api), SystemClock).collect();
    let container = &result.containers[0];

    assert_eq!(container.network_mode, NetworkMode::Host);
    assert_eq!(container.configured_publications.len(), 1);
    assert!(container.observed_endpoints.is_empty());
    assert!(
        result
            .limitations
            .contains(&docker::Limitation::HostNetworkRequiresHostDiscovery)
    );
}

#[test]
fn docker_permission_failure_is_explicit_and_partial_inspection_keeps_valid_records() {
    let unavailable = DockerDiscovery::new(
        DockerEngineTransport::new(FakeApi {
            list_error: Some(DockerApiError::PermissionDenied),
            ..Default::default()
        }),
        SystemClock,
    )
    .collect();
    assert_eq!(unavailable.outcome, CollectionOutcome::PermissionDenied);

    let partial = DockerDiscovery::new(
        DockerEngineTransport::new(FakeApi {
            summaries: vec![summary("container-1"), summary("container-2")],
            inspections: HashMap::from([
                ("container-1".into(), Ok(inspection("container-1"))),
                ("container-2".into(), Err(DockerApiError::PermissionDenied)),
            ]),
            ..Default::default()
        }),
        SystemClock,
    )
    .collect();
    assert_eq!(partial.outcome, CollectionOutcome::Partial);
    assert_eq!(partial.containers.len(), 1);
    assert_eq!(partial.diagnostics.len(), 1);
    assert!(partial.diagnostics[0].message.contains("permission denied"));
}

#[test]
fn unavailable_socket_and_malformed_api_response_have_distinct_statuses() {
    for (error, expected) in [
        (DockerApiError::Unavailable, CollectionOutcome::Unavailable),
        (DockerApiError::Malformed, CollectionOutcome::Malformed),
    ] {
        let result = DockerDiscovery::new(
            DockerEngineTransport::new(FakeApi {
                list_error: Some(error),
                ..Default::default()
            }),
            SystemClock,
        )
        .collect();
        assert_eq!(result.outcome, expected);
        assert!(!result.diagnostics.is_empty());
    }

    let malformed_inspection = DockerDiscovery::new(
        DockerEngineTransport::new(FakeApi {
            summaries: vec![summary("container-1")],
            inspections: HashMap::from([("container-1".into(), Err(DockerApiError::Malformed))]),
            ..Default::default()
        }),
        SystemClock,
    )
    .collect();
    assert_eq!(malformed_inspection.outcome, CollectionOutcome::Malformed);

    let incomplete_payload: ContainerInspectResponse =
        serde_json::from_value(json!({"Id": "container-1", "Config": {}})).unwrap();
    let malformed_payload = DockerDiscovery::new(
        DockerEngineTransport::new(FakeApi {
            summaries: vec![summary("container-1")],
            inspections: HashMap::from([("container-1".into(), Ok(incomplete_payload))]),
            ..Default::default()
        }),
        SystemClock,
    )
    .collect();
    assert_eq!(malformed_payload.outcome, CollectionOutcome::Malformed);
}

#[test]
fn bollard_errors_are_reduced_to_safe_categories() {
    assert_eq!(
        classify_bollard_error(BollardError::DockerResponseServerError {
            status_code: 403,
            message: "secret-bearing daemon response".into(),
        }),
        DockerApiError::PermissionDenied
    );
    assert_eq!(
        classify_bollard_error(BollardError::IOError {
            err: io::Error::new(io::ErrorKind::PermissionDenied, "sensitive path"),
        }),
        DockerApiError::PermissionDenied
    );
    assert_eq!(
        classify_bollard_error(BollardError::SocketNotFoundError(
            "/var/run/docker.sock".into()
        )),
        DockerApiError::Unavailable
    );
    assert_eq!(
        classify_bollard_error(BollardError::UnsupportedURISchemeError {
            uri: "secret remote endpoint".into(),
        }),
        DockerApiError::Unavailable
    );
}

struct NetworkApi(Option<Result<Vec<bollard::models::Network>, DockerApiError>>);

impl DockerEngineApi for NetworkApi {
    fn list_containers(&self) -> Result<Vec<ContainerSummary>, DockerApiError> {
        Ok(Vec::new())
    }
    fn inspect_container(&self, _: &str) -> Result<ContainerInspectResponse, DockerApiError> {
        Err(DockerApiError::Unavailable)
    }
    fn list_networks(&self) -> Option<Result<Vec<bollard::models::Network>, DockerApiError>> {
        self.0.clone()
    }
}

#[test]
fn network_listing_projects_only_the_bridge_resolution_fields() {
    let networks: Vec<bollard::models::Network> = serde_json::from_value(json!([
        {"Name":"bridge","Id":"f00dbabe","Driver":"bridge",
         "Options":{"com.docker.network.bridge.name":"docker0","com.docker.network.bridge.enable_icc":"true"},
         "Labels":{"secret":"not-allowlisted"}},
        {"Name":"app_net","Id":"0123456789abcdef","Driver":"bridge"}
    ]))
    .unwrap();
    let transport = DockerEngineTransport::new(NetworkApi(Some(Ok(networks))));
    let records = transport.list_networks().unwrap().unwrap();
    assert_eq!(
        records,
        vec![
            NetworkRecord {
                name: "bridge".into(),
                id: "f00dbabe".into(),
                driver: "bridge".into(),
                bridge_name_option: Some("docker0".into()),
                ipam: Vec::new(),
            },
            NetworkRecord {
                name: "app_net".into(),
                id: "0123456789abcdef".into(),
                driver: "bridge".into(),
                bridge_name_option: None,
                ipam: Vec::new(),
            },
        ]
    );
    // A network without its id is malformed: the listing is refused whole.
    let malformed: Vec<bollard::models::Network> =
        serde_json::from_value(json!([{"Name":"x","Driver":"bridge"}])).unwrap();
    assert!(matches!(
        DockerEngineTransport::new(NetworkApi(Some(Ok(malformed))))
            .list_networks()
            .unwrap(),
        Err(TransportError::Malformed(_))
    ));
    assert!(matches!(
        DockerEngineTransport::new(NetworkApi(Some(Err(DockerApiError::PermissionDenied))))
            .list_networks()
            .unwrap(),
        Err(TransportError::PermissionDenied)
    ));
    // An API that does not list networks observes none.
    assert!(
        DockerEngineTransport::new(NetworkApi(None))
            .list_networks()
            .is_none()
    );
}

/// A container's names (the inspection's `/name` and every name the listing
/// shows) are collected without the slash, for `--network container:<name>`.
#[test]
fn container_names_come_from_the_inspection_and_the_listing() {
    let mut named = inspection("container-1");
    named.name = Some("/web-main".into());
    let mut listed = summary("container-1");
    listed.names = Some(vec!["/web-main".into(), "/alias".into()]);
    let api = FakeApi {
        summaries: vec![listed],
        inspections: HashMap::from([("container-1".into(), Ok(named))]),
        ..Default::default()
    };
    let result = DockerDiscovery::new(DockerEngineTransport::new(api), SystemClock).collect();
    let container = &result.containers[0];
    assert_eq!(
        container.names,
        vec!["alias".to_owned(), "web-main".to_owned()]
    );
}

// ---- docker-sync's own collection (#65 stage 5): narrower and bounded. ----

fn summary_in(id: &str, state: &str) -> ContainerSummary {
    let mut summary = summary(id);
    summary.state = Some(state.to_owned());
    summary
}

fn sync_limits(concurrency: usize, per_call_ms: u64, budget_ms: u64) -> SyncLimits {
    SyncLimits {
        concurrency,
        per_call: std::time::Duration::from_millis(per_call_ms),
        budget: std::time::Duration::from_millis(budget_ms),
    }
}

/// A fake API the test keeps a handle on after discovery owns the transport.
struct SharedApi(std::sync::Arc<FakeApi>);

impl DockerEngineApi for SharedApi {
    fn list_containers(&self) -> Result<Vec<ContainerSummary>, DockerApiError> {
        self.0.list_containers()
    }
    fn inspect_container(&self, id: &str) -> Result<ContainerInspectResponse, DockerApiError> {
        self.0.inspect_container(id)
    }
    fn firewall_mode(&self) -> Result<DockerFirewallMode, DockerApiError> {
        self.0.firewall_mode()
    }
    fn list_networks(&self) -> Option<Result<Vec<Network>, DockerApiError>> {
        self.0.list_networks()
    }
    fn list_networks_bounded(
        &self,
        limits: &SyncLimits,
    ) -> Option<Result<Vec<Network>, DockerApiError>> {
        self.0.list_networks_bounded(limits)
    }
}

fn collect_sync(
    api: FakeApi,
    limits: SyncLimits,
) -> (
    manyfw_core::docker::DockerDiscoveryResult,
    std::sync::Arc<FakeApi>,
) {
    let api = std::sync::Arc::new(api);
    let transport = DockerEngineTransport::for_sync(SharedApi(api.clone()), limits);
    let result = DockerDiscovery::new(transport, SystemClock).collect();
    (result, api)
}

/// docker-sync asks Docker for no firewall mode (no `version`, no `/info`),
/// inspects only what can hold an address (running, paused, restarting; one
/// that names no state is inspected too), and ignores every exited, created,
/// dead, or removing container however many there are. The planner's and
/// Apply's discovery keeps asking for the mode and inspecting everything.
#[test]
fn the_sync_collection_skips_the_firewall_mode_and_inspects_only_active_containers() {
    use std::sync::atomic::Ordering;
    let mut api = FakeApi::default();
    let mut expected = Vec::new();
    for (index, state) in ["running", "paused", "restarting"].into_iter().enumerate() {
        let id = format!("active-{index}");
        api.summaries.push(summary_in(&id, state));
        api.inspections.insert(id.clone(), Ok(inspection(&id)));
        expected.push(id);
    }
    // A summary that names no state is inspected (unknown is not skipped).
    let mut unknown = summary("unknown-state");
    unknown.state = None;
    api.summaries.push(unknown);
    api.inspections
        .insert("unknown-state".into(), Ok(inspection("unknown-state")));
    expected.push("unknown-state".into());
    // Many containers that cannot hold an address: never inspected.
    for index in 0..60 {
        let state = ["exited", "created", "dead", "removing"][index % 4];
        let id = format!("idle-{index}");
        api.summaries.push(summary_in(&id, state));
        api.inspections.insert(id.clone(), Ok(inspection(&id)));
    }
    let (result, api) = collect_sync(api, SYNC_LIMITS);
    assert_eq!(result.outcome, CollectionOutcome::Complete);
    assert_eq!(api.firewall_calls.load(Ordering::SeqCst), 0);
    let mut inspected = api.inspected.lock().unwrap().clone();
    inspected.sort();
    expected.sort();
    assert_eq!(inspected, expected);
    assert_eq!(result.containers.len(), 4);
    // The full discovery is untouched: the mode is asked, every container is
    // inspected.
    let mut full = FakeApi::default();
    for (index, state) in ["running", "exited", "created"].into_iter().enumerate() {
        let id = format!("any-{index}");
        full.summaries.push(summary_in(&id, state));
        full.inspections.insert(id.clone(), Ok(inspection(&id)));
    }
    let full = std::sync::Arc::new(full);
    let transport = DockerEngineTransport::new(SharedApi(full.clone()));
    let result = DockerDiscovery::new(transport, SystemClock).collect();
    assert_eq!(result.containers.len(), 3);
    assert_eq!(full.firewall_calls.load(Ordering::SeqCst), 1);
    assert_eq!(full.inspected.lock().unwrap().len(), 3);
}

/// Inspections run concurrently, never more than the bound at once, and every
/// result is kept in its container's place.
#[test]
fn the_sync_collection_inspects_concurrently_within_the_bound() {
    use std::sync::atomic::Ordering;
    let mut api = FakeApi {
        inspect_delay: std::time::Duration::from_millis(25),
        ..FakeApi::default()
    };
    for index in 0..24 {
        let id = format!("c-{index:02}");
        api.summaries.push(summary_in(&id, "running"));
        api.inspections.insert(id.clone(), Ok(inspection(&id)));
    }
    let (result, api) = collect_sync(api, sync_limits(8, 2_000, 5_000));
    assert_eq!(result.outcome, CollectionOutcome::Complete);
    assert_eq!(result.containers.len(), 24);
    let peak = api.max_in_flight.load(Ordering::SeqCst);
    assert!(peak <= 8, "{peak} inspections at once, bound 8");
    assert!(peak >= 2, "inspections ran one at a time ({peak})");
    // A bound of one is serial.
    let mut serial = FakeApi {
        inspect_delay: std::time::Duration::from_millis(5),
        ..FakeApi::default()
    };
    for index in 0..6 {
        let id = format!("s-{index}");
        serial.summaries.push(summary_in(&id, "running"));
        serial.inspections.insert(id.clone(), Ok(inspection(&id)));
    }
    let (_, serial) = collect_sync(serial, sync_limits(1, 2_000, 5_000));
    assert_eq!(serial.max_in_flight.load(Ordering::SeqCst), 1);
}

/// A slow or failing inspection is an evidence gap (an `InspectionFailed`
/// diagnostic, a Partial collection), never an absence: the container is not
/// observed and the observation says it could not inspect something.
#[test]
fn a_slow_or_failing_sync_inspection_is_an_evidence_gap_never_an_absence() {
    let mut api = FakeApi::default();
    for id in ["fine", "broken", "slow"] {
        api.summaries.push(summary_in(id, "running"));
    }
    api.inspections
        .insert("fine".into(), Ok(inspection("fine")));
    api.inspections
        .insert("broken".into(), Err(DockerApiError::Unavailable));
    api.inspections
        .insert("slow".into(), Ok(inspection("slow")));
    // Every call takes 120 ms against a per-call bound of 60 ms: all three
    // time out here; the failing one fails first.
    api.inspect_delay = std::time::Duration::from_millis(120);
    let (result, _) = collect_sync(api, sync_limits(3, 60, 5_000));
    assert_eq!(result.outcome, CollectionOutcome::Partial);
    assert!(
        result.containers.is_empty(),
        "a timed-out inspection is not an observation"
    );
    let failed = result
        .diagnostics
        .iter()
        .filter(|diagnostic| {
            diagnostic.code == manyfw_core::docker::DiagnosticCode::InspectionFailed
        })
        .count();
    assert_eq!(failed, 3, "{:?}", result.diagnostics);
    // Within the bound, the failure alone is the gap and the others are seen.
    let mut api = FakeApi::default();
    for id in ["fine", "broken"] {
        api.summaries.push(summary_in(id, "running"));
    }
    api.inspections
        .insert("fine".into(), Ok(inspection("fine")));
    api.inspections
        .insert("broken".into(), Err(DockerApiError::Unavailable));
    let (result, _) = collect_sync(api, SYNC_LIMITS);
    assert_eq!(result.outcome, CollectionOutcome::Partial);
    assert_eq!(result.containers.len(), 1);
    assert_eq!(result.diagnostics.len(), 1);
    assert_eq!(result.diagnostics[0].instance_id.as_deref(), Some("broken"));
}

/// The whole collection has a budget: inspections not started in time are
/// timeouts (gaps), so a slow Docker costs a step's admissions, never an
/// observation older than the age bound.
#[test]
fn the_sync_collection_budget_turns_late_inspections_into_gaps() {
    let mut api = FakeApi {
        inspect_delay: std::time::Duration::from_millis(40),
        ..FakeApi::default()
    };
    for index in 0..12 {
        let id = format!("c-{index:02}");
        api.summaries.push(summary_in(&id, "running"));
        api.inspections.insert(id.clone(), Ok(inspection(&id)));
    }
    // One worker, 40 ms each, a 100 ms budget: a few finish, the rest never
    // start.
    let started = std::time::Instant::now();
    let (result, api) = collect_sync(api, sync_limits(1, 2_000, 100));
    assert!(
        started.elapsed() < std::time::Duration::from_millis(400),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(result.outcome, CollectionOutcome::Partial);
    assert!(!result.containers.is_empty() && result.containers.len() < 12);
    assert_eq!(
        result.containers.len() + result.diagnostics.len(),
        12,
        "every container is either observed or a reported gap"
    );
    assert!(
        api.inspected.lock().unwrap().len() < 12,
        "late inspections were not even started"
    );
}

/// A container listed as exited is not observed (a container that restarts
/// within the step is admitted by the next one, from a fresh observation, never
/// from stale data), and one listed as running that exited before its
/// inspection is projected from that current inspection (not running).
#[test]
fn a_container_that_changes_state_within_the_step_is_never_admitted_from_stale_data() {
    let mut api = FakeApi::default();
    // Listed exited (restarted a moment later): skipped, never inspected.
    api.summaries.push(summary_in("was-exited", "exited"));
    api.inspections
        .insert("was-exited".into(), Ok(inspection("was-exited")));
    // Listed running, exited before the inspection.
    api.summaries.push(summary_in("died-after-list", "running"));
    let mut dead = inspection("died-after-list");
    dead.state = Some(serde_json::from_value(json!({"Status": "exited"})).unwrap());
    api.inspections.insert("died-after-list".into(), Ok(dead));
    let (result, api) = collect_sync(api, SYNC_LIMITS);
    assert_eq!(
        *api.inspected.lock().unwrap(),
        vec!["died-after-list".to_owned()]
    );
    assert_eq!(result.containers.len(), 1);
    assert_eq!(result.containers[0].instance.id, "died-after-list");
    assert_ne!(
        result.containers[0].lifecycle,
        manyfw_core::docker::LifecycleState::Running
    );
    assert_ne!(
        result.containers[0].operational_status,
        manyfw_core::docker::OperationalStatus::Running
    );
}

// ---- Exact network namespace identity (round 6). ----

/// The successive reads of one `/proc` file.
type Reads = Vec<io::Result<String>>;

/// A fake `/proc`: each file's successive reads (the last repeats), and the
/// namespace of each pid.
#[derive(Default)]
struct FakeProc {
    files: std::sync::Mutex<HashMap<(i64, String), Reads>>,
    namespaces: HashMap<i64, io::Result<(u64, u64)>>,
}

impl FakeProc {
    fn process(mut self, pid: i64, container: &str, start: u64, namespace: (u64, u64)) -> Self {
        self.set(
            pid,
            "cgroup",
            vec![Ok(format!("0::/system.slice/docker-{container}.scope\n"))],
        );
        self.set(pid, "stat", vec![Ok(stat(pid, start))]);
        self.namespaces.insert(pid, Ok(namespace));
        self
    }
    fn set(&mut self, pid: i64, name: &str, reads: Vec<io::Result<String>>) {
        self.files
            .lock()
            .unwrap()
            .insert((pid, name.to_owned()), reads);
    }
}

impl ProcFs for FakeProc {
    fn read(&self, pid: i64, name: &str) -> io::Result<String> {
        let mut files = self.files.lock().unwrap();
        let reads = files
            .get_mut(&(pid, name.to_owned()))
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        if reads.len() > 1 {
            reads.remove(0)
        } else {
            match &reads[0] {
                Ok(text) => Ok(text.clone()),
                Err(error) => Err(io::Error::from(error.kind())),
            }
        }
    }
    fn netns(&self, pid: i64) -> io::Result<(u64, u64)> {
        match self.namespaces.get(&pid) {
            Some(Ok(identity)) => Ok(*identity),
            Some(Err(error)) => Err(io::Error::from(error.kind())),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }
}

/// A `/proc/<pid>/stat` line whose command name holds spaces and parentheses.
fn stat(pid: i64, start: u64) -> String {
    format!(
        "{pid} (we ird) name) S 1 {pid} {pid} 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 1 0 {start} 1000 100 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n"
    )
}

const CONTAINER_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn a_process_start_time_is_field_22_after_the_last_parenthesis() {
    assert_eq!(process_start_time(&stat(4242, 987_654)), Some(987_654));
    assert_eq!(process_start_time("1 (x) S"), None);
    assert_eq!(process_start_time("no parentheses"), None);
}

/// The identity is the namespace's device and inode: the same for two
/// containers whose processes share a namespace, different otherwise, with no
/// reference to any network mode.
#[test]
fn the_namespace_identity_is_the_inode_of_the_process_namespace() {
    let proc = FakeProc::default()
        .process(100, CONTAINER_ID, 5_000, (4, 4026532001))
        .process(200, CONTAINER_ID, 5_100, (4, 4026532001))
        .process(300, CONTAINER_ID, 5_200, (4, 4026532077));
    let source = ProcNamespaces::over(proc);
    let first = source.identify(100, CONTAINER_ID).unwrap();
    assert_eq!(first, source.identify(200, CONTAINER_ID).unwrap());
    assert_ne!(first, source.identify(300, CONTAINER_ID).unwrap());
    assert_eq!(
        first,
        NetnsIdentity {
            dev: 4,
            ino: 4026532001
        }
    );
}

/// Every way the namespace cannot be established is a reason, never an
/// identity: no pid, `/proc` unreadable, a process that is not the container's
/// (a reused pid), a start time that changes during the read.
#[test]
fn an_unreadable_or_mismatched_process_is_a_gap_never_an_identity() {
    let source =
        ProcNamespaces::over(FakeProc::default().process(100, CONTAINER_ID, 5_000, (4, 1)));
    // Pid 0 and negative pids.
    for pid in [0, -1] {
        let reason = source.identify(pid, CONTAINER_ID).unwrap_err();
        assert!(reason.contains("no process"), "{reason}");
    }
    // No /proc entry at all.
    assert!(
        source
            .identify(999, CONTAINER_ID)
            .unwrap_err()
            .contains("unreadable")
    );
    // Permission denied on the namespace link.
    let mut denied = FakeProc::default().process(100, CONTAINER_ID, 5_000, (4, 1));
    denied
        .namespaces
        .insert(100, Err(io::Error::from(io::ErrorKind::PermissionDenied)));
    let reason = ProcNamespaces::over(denied)
        .identify(100, CONTAINER_ID)
        .unwrap_err();
    assert!(reason.contains("ns/net is unreadable"), "{reason}");
    // PID reuse: the process now at the pid is not in the container's cgroup.
    let reused = FakeProc::default().process(100, "ffff0000", 5_000, (4, 1));
    let reason = ProcNamespaces::over(reused)
        .identify(100, CONTAINER_ID)
        .unwrap_err();
    assert!(reason.contains("not in the container's cgroup"), "{reason}");
    // PID reuse during the read: the start time changes between the two reads.
    let mut racing = FakeProc::default().process(100, CONTAINER_ID, 5_000, (4, 1));
    racing.set(
        100,
        "stat",
        vec![Ok(stat(100, 5_000)), Ok(stat(100, 9_999))],
    );
    let reason = ProcNamespaces::over(racing)
        .identify(100, CONTAINER_ID)
        .unwrap_err();
    assert!(
        reason.contains("changed while its namespace was read"),
        "{reason}"
    );
    // The cgroup changes during the read (the process left the container).
    let mut leaving = FakeProc::default().process(100, CONTAINER_ID, 5_000, (4, 1));
    leaving.set(
        100,
        "cgroup",
        vec![
            Ok(format!("0::/docker-{CONTAINER_ID}\n")),
            Ok("0::/user.slice/other\n".into()),
        ],
    );
    assert!(
        ProcNamespaces::over(leaving)
            .identify(100, CONTAINER_ID)
            .is_err()
    );
    // A stat without a start time.
    let mut broken = FakeProc::default().process(100, CONTAINER_ID, 5_000, (4, 1));
    broken.set(100, "stat", vec![Ok("100 (x) S 1".into())]);
    assert!(
        ProcNamespaces::over(broken)
            .identify(100, CONTAINER_ID)
            .unwrap_err()
            .contains("no start time")
    );
    // The ordinary case still identifies.
    assert!(source.identify(100, CONTAINER_ID).is_ok());
}

/// A namespace source that answers from a table.
struct TableNamespaces(
    HashMap<String, Result<NetnsIdentity, String>>,
    std::sync::Mutex<Vec<String>>,
);

impl NamespaceSource for TableNamespaces {
    fn identify(&self, pid: i64, container_id: &str) -> Result<NetnsIdentity, String> {
        self.1.lock().unwrap().push(format!("{container_id}:{pid}"));
        self.0
            .get(container_id)
            .cloned()
            .unwrap_or_else(|| Err("not in the table".into()))
    }
}

fn with_pid(
    mut inspection: ContainerInspectResponse,
    status: &str,
    pid: i64,
) -> ContainerInspectResponse {
    inspection.state = Some(serde_json::from_value(json!({"Status": status, "Pid": pid})).unwrap());
    inspection
}

/// Both collection paths (the planner's and Apply's discovery, and
/// docker-sync's) attach the namespace identity of every running or paused
/// container, and a reason for one that could not be identified; a restarting,
/// stopped, or host-networked container holds no namespace of its own and is
/// not asked. The collection stays Complete (a namespace gap is the namespace
/// analysis's, not a diagnostic).
#[test]
fn both_collection_paths_attach_the_namespace_identity() {
    let identity = |ino| Ok(NetnsIdentity { dev: 4, ino });
    let table = || {
        TableNamespaces(
            HashMap::from([
                ("running".to_owned(), identity(11)),
                ("paused".to_owned(), identity(12)),
                (
                    "unreadable".to_owned(),
                    Err("/proc/9/ns/net is unreadable (Permission denied)".to_owned()),
                ),
            ]),
            std::sync::Mutex::new(Vec::new()),
        )
    };
    let build = || {
        let mut api = FakeApi::default();
        for (id, state, pid) in [
            ("running", "running", 11),
            ("paused", "paused", 12),
            ("unreadable", "running", 9),
            ("restarting", "restarting", 0),
            ("exited", "exited", 0),
            ("host", "running", 13),
        ] {
            api.summaries.push(summary_in(id, state));
            let mut inspected = with_pid(inspection(id), state, pid);
            if id == "host" {
                inspected.host_config.as_mut().unwrap().network_mode = Some("host".into());
            }
            api.inspections.insert(id.into(), Ok(inspected));
        }
        std::sync::Arc::new(api)
    };
    for sync in [false, true] {
        let api = build();
        let source = std::sync::Arc::new(table());
        struct Shared(std::sync::Arc<TableNamespaces>);
        impl NamespaceSource for Shared {
            fn identify(&self, pid: i64, id: &str) -> Result<NetnsIdentity, String> {
                self.0.identify(pid, id)
            }
        }
        let collection = if sync {
            Collection::Sync(SYNC_LIMITS)
        } else {
            Collection::Discovery
        };
        let transport = DockerEngineTransport::with_namespaces(
            SharedApi(api),
            collection,
            Box::new(Shared(source.clone())),
        );
        let result = DockerDiscovery::new(transport, SystemClock).collect();
        assert_eq!(result.outcome, CollectionOutcome::Complete, "sync {sync}");
        let by_id = |id: &str| result.containers.iter().find(|c| c.instance.id == id);
        assert_eq!(
            by_id("running").unwrap().netns,
            Some(NetnsIdentity { dev: 4, ino: 11 }),
            "sync {sync}"
        );
        assert_eq!(
            by_id("paused").unwrap().netns,
            Some(NetnsIdentity { dev: 4, ino: 12 })
        );
        let unreadable = by_id("unreadable").unwrap();
        assert_eq!(unreadable.netns, None);
        assert!(
            unreadable
                .netns_gap
                .as_deref()
                .unwrap()
                .contains("Permission denied")
        );
        // Not asked for these: restarting, host-networked, and (in the
        // planner's discovery, where they are inspected) stopped ones.
        let asked = source.1.lock().unwrap().clone();
        for id in ["restarting", "exited", "host"] {
            assert!(
                !asked.iter().any(|call| call.starts_with(&format!("{id}:"))),
                "sync {sync}: asked about {id}: {asked:?}"
            );
            if let Some(container) = by_id(id) {
                assert_eq!((container.netns, container.netns_gap.clone()), (None, None));
            }
        }
        // The pid Docker reported is what is read.
        assert!(asked.contains(&"running:11".to_owned()));
        assert!(asked.contains(&"unreadable:9".to_owned()));
    }
}

/// docker-sync's deadline covers the network listing too: it gets what is
/// left of the container collection's budget (at most the per-call bound),
/// and a collection that used it all lists no networks (a timeout, a gap).
#[test]
fn the_sync_budget_covers_the_network_listing() {
    let sleeping = |ms: u64| FakeApi {
        list_delay: std::time::Duration::from_millis(ms),
        summaries: vec![summary_in("c-1", "running")],
        inspections: HashMap::from([(
            "c-1".to_owned(),
            Ok(with_pid(inspection("c-1"), "running", 7)),
        )]),
        ..FakeApi::default()
    };
    // Plenty of budget: the network listing gets the per-call bound.
    let (result, api) = collect_sync(sleeping(0), sync_limits(2, 300, 1_000));
    assert_eq!(
        result.networks.as_ref().unwrap().outcome,
        CollectionOutcome::Complete
    );
    assert_eq!(
        *api.networks_limit.lock().unwrap(),
        Some(std::time::Duration::from_millis(300))
    );
    // A listing that took 150 ms of a 400 ms budget leaves under 250 ms.
    let (_, api) = collect_sync(sleeping(150), sync_limits(2, 300, 400));
    let given = api.networks_limit.lock().unwrap().unwrap();
    assert!(
        given <= std::time::Duration::from_millis(250) && !given.is_zero(),
        "{given:?}"
    );
    // A budget the container collection used up: no network listing at all.
    let (result, api) = collect_sync(sleeping(120), sync_limits(2, 300, 100));
    assert_eq!(*api.networks_limit.lock().unwrap(), None);
    assert_ne!(
        result.networks.as_ref().unwrap().outcome,
        CollectionOutcome::Complete
    );
}

/// Each worker builds its own state and drops it when its work is done, with
/// no thread-local left behind; no more workers than the bound.
#[test]
fn every_worker_owns_its_state_and_drops_it() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Worker<'a>(&'a AtomicUsize);
    impl Drop for Worker<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let made = AtomicUsize::new(0);
    let dropped = AtomicUsize::new(0);
    let ids = (0..20).map(|n| n.to_string()).collect::<Vec<_>>();
    let limits = sync_limits(4, 1_000, 5_000);
    let results = run_bounded(
        &ids,
        &limits,
        Instant::now() + std::time::Duration::from_secs(5),
        || {
            made.fetch_add(1, Ordering::SeqCst);
            Worker(&dropped)
        },
        |_, id, _| Ok(id.to_owned()),
    );
    assert_eq!(results.len(), 20);
    assert!(
        results
            .iter()
            .zip(&ids)
            .all(|(result, id)| result.as_ref().unwrap() == id)
    );
    let made = made.load(Ordering::SeqCst);
    assert!((1..=4).contains(&made), "{made} workers for a bound of 4");
    assert_eq!(dropped.load(Ordering::SeqCst), made, "every worker dropped");
}

// ---- The live engine, against a daemon on a real Unix socket (round 7). ----

/// A minimal Docker daemon on a Unix socket: containers, their inspections,
/// networks, `/info`. Every request path it served is recorded. Detached
/// threads end with the test process; the socket file is removed by the test.
struct FakeDaemon {
    path: PathBuf,
    served: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl FakeDaemon {
    fn start(
        containers: Vec<(ContainerSummary, ContainerInspectResponse)>,
        networks: serde_json::Value,
    ) -> Self {
        use std::io::{Read, Write};
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "manyfw-fake-docker-{}-{}.sock",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind fake docker");
        let served = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let state = std::sync::Arc::new((containers, networks));
        let log = served.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let state = state.clone();
                let log = log.clone();
                std::thread::spawn(move || {
                    let mut pending = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        while !pending.windows(4).any(|window| window == b"\r\n\r\n") {
                            match stream.read(&mut chunk) {
                                Ok(0) | Err(_) => return,
                                Ok(n) => pending.extend_from_slice(&chunk[..n]),
                            }
                        }
                        let end = pending.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                        let head = String::from_utf8_lossy(&pending[..end]).into_owned();
                        pending.drain(..end);
                        let target = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
                        let path = target.split('?').next().unwrap_or("/").to_owned();
                        log.lock().unwrap().push(path.clone());
                        // Strip the `/v1.NN` API version prefix.
                        let route = match path.strip_prefix("/v") {
                            Some(rest) => rest.find('/').map_or("/", |i| &rest[i..]).to_owned(),
                            None => path.clone(),
                        };
                        let body = if route == "/containers/json" {
                            serde_json::to_string(
                                &state.0.iter().map(|(s, _)| s).collect::<Vec<_>>(),
                            )
                        } else if route == "/networks" {
                            Ok(state.1.to_string())
                        } else if route == "/info" {
                            Ok("{}".to_owned())
                        } else if let Some(id) = route
                            .strip_prefix("/containers/")
                            .and_then(|rest| rest.strip_suffix("/json"))
                        {
                            state
                                .0
                                .iter()
                                .find(|(summary, _)| summary.id.as_deref() == Some(id))
                                .map_or_else(
                                    || Ok("{\"message\":\"no such container\"}".to_owned()),
                                    |(_, inspected)| serde_json::to_string(inspected),
                                )
                        } else {
                            Ok("{}".to_owned())
                        }
                        .unwrap();
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        if stream.write_all(response.as_bytes()).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Self { path, served }
    }

    fn served(&self, path: &str) -> bool {
        self.served
            .lock()
            .unwrap()
            .iter()
            .any(|served| served.ends_with(path))
    }
}

impl Drop for FakeDaemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The REAL engine (not a fake API) populates the network listing in BOTH
/// collection modes: the planner/Apply/forward-check discovery and
/// docker-sync's. A regression (the live engine lost its `list_networks`, and
/// every discovery was `Complete` with no `networks`, so every Docker plan
/// refused with "networks were not observed") is caught here, over the
/// engine's own socket client. Never Complete without networks.
#[test]
fn the_live_engine_lists_networks_in_both_collection_modes() {
    let networks = json!([
        {"Name": "bridge", "Id": "f00dbabe00000000", "Driver": "bridge",
         "Options": {"com.docker.network.bridge.name": "docker0"},
         "IPAM": {"Config": [{"Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1"}]}},
        {"Name": "web_net", "Id": "0123456789abcdef0123", "Driver": "bridge",
         "IPAM": {"Config": [{"Subnet": "172.21.0.0/16", "Gateway": "172.21.0.1"}]}}
    ]);
    for sync in [false, true] {
        let daemon = FakeDaemon::start(
            vec![(
                summary_in("c-1", "running"),
                with_pid(inspection("c-1"), "running", 7),
            )],
            networks.clone(),
        );
        let engine = LocalDockerEngine::connect_at(daemon.path.clone());
        let collection = if sync {
            Collection::Sync(SYNC_LIMITS)
        } else {
            Collection::Discovery
        };
        let transport = DockerEngineTransport::with_namespaces(
            engine,
            collection,
            Box::new(TableNamespaces(
                HashMap::from([("c-1".to_owned(), Ok(NetnsIdentity { dev: 4, ino: 9 }))]),
                std::sync::Mutex::new(Vec::new()),
            )),
        );
        let result = DockerDiscovery::new(transport, SystemClock).collect();
        assert!(
            daemon.served("/networks"),
            "sync {sync}: the daemon was never asked for networks"
        );
        let listed = result
            .networks
            .as_ref()
            .unwrap_or_else(|| panic!("sync {sync}: live discovery has no networks: {result:?}"));
        assert_eq!(listed.outcome, CollectionOutcome::Complete, "sync {sync}");
        assert_eq!(
            listed.bridge_of("web_net"),
            Some("br-0123456789ab".into()),
            "sync {sync}"
        );
        assert_eq!(
            listed.bridge_of("bridge"),
            Some("docker0".into()),
            "sync {sync}"
        );
        assert_eq!(
            result.outcome,
            CollectionOutcome::Complete,
            "sync {sync}: {:?}",
            result.diagnostics
        );
        assert_eq!(result.containers.len(), 1, "sync {sync}");
        assert_eq!(
            result.containers[0].netns,
            Some(NetnsIdentity { dev: 4, ino: 9 }),
            "sync {sync}"
        );
        // The serialized snapshot carries `networks` (what `observation.docker`
        // holds in a bundle).
        assert!(
            serde_json::to_value(&result)
                .unwrap()
                .get("networks")
                .is_some(),
            "sync {sync}: networks missing from the serialized discovery"
        );
    }
}

/// An API that observes no networks yields a Partial discovery with a
/// diagnostic and the limitation, never `Complete` without `networks`.
#[test]
fn an_engine_that_lists_no_networks_is_partial_never_complete() {
    struct NoNetworks;
    impl DockerEngineApi for NoNetworks {
        fn list_containers(&self) -> Result<Vec<ContainerSummary>, DockerApiError> {
            Ok(Vec::new())
        }
        fn inspect_container(&self, _: &str) -> Result<ContainerInspectResponse, DockerApiError> {
            Err(DockerApiError::Unavailable)
        }
        fn list_networks(&self) -> Option<Result<Vec<Network>, DockerApiError>> {
            None
        }
    }
    for sync in [false, true] {
        let transport = if sync {
            DockerEngineTransport::for_sync(NoNetworks, SYNC_LIMITS)
        } else {
            DockerEngineTransport::new(NoNetworks)
        };
        let result = DockerDiscovery::new(transport, SystemClock).collect();
        assert!(result.networks.is_none());
        assert_eq!(result.outcome, CollectionOutcome::Partial, "sync {sync}");
        assert!(
            result
                .limitations
                .contains(&manyfw_core::docker::Limitation::NetworksNotObserved)
        );
        assert!(!result.diagnostics.is_empty());
    }
}

// ---- Round 7: a state is required; the cgroup match is a whole component. ----

/// An inspection that does not say the container's state (no `State`, no
/// `Status`, an empty one) is Malformed, never completed from the listing or
/// read as "unknown": the state decides whether it holds an address and a
/// namespace. Both collection modes.
#[test]
fn an_inspection_without_a_state_is_malformed_in_both_modes() {
    let without = |mutate: &dyn Fn(&mut serde_json::Value)| {
        let mut value = serde_json::to_value(inspection("c-1")).unwrap();
        mutate(&mut value);
        serde_json::from_value::<ContainerInspectResponse>(value).unwrap()
    };
    let cases = [
        without(&|value| {
            value.as_object_mut().unwrap().remove("State");
        }),
        without(&|value| value["State"] = json!({})),
        without(&|value| value["State"] = json!({"Status": ""})),
    ];
    for (index, inspected) in cases.into_iter().enumerate() {
        for sync in [false, true] {
            let api = FakeApi {
                summaries: vec![summary_in("c-1", "running")],
                inspections: HashMap::from([("c-1".to_owned(), Ok(inspected.clone()))]),
                ..FakeApi::default()
            };
            let transport = if sync {
                DockerEngineTransport::for_sync(api, SYNC_LIMITS)
            } else {
                DockerEngineTransport::new(api)
            };
            let result = DockerDiscovery::new(transport, SystemClock).collect();
            assert!(result.containers.is_empty(), "case {index} sync {sync}");
            assert_eq!(
                result.outcome,
                CollectionOutcome::Malformed,
                "case {index} sync {sync}"
            );
        }
    }
}

/// The container's cgroup must have a WHOLE path component that is its full
/// ID (cgroupfs driver) or `docker-<id>.scope` (systemd driver).
#[test]
fn the_cgroup_must_name_the_container_by_a_whole_path_component() {
    let id = CONTAINER_ID;
    let short = &id[..12];
    for accepted in [
        format!("0::/system.slice/docker-{id}.scope\n"),
        format!("0::/docker/{id}\n"),
        format!("12:cpu,cpuacct:/docker/{id}\n11:memory:/docker/{id}\n"),
        format!("0::/docker/{id}/init.scope\n"),
        // Any one of several lines.
        format!("0::/user.slice\n1:name=systemd:/docker/{id}\n"),
    ] {
        assert!(cgroup_names_container(&accepted, id), "{accepted}");
    }
    for refused in [
        // A substring of a component is not the component.
        format!("0::/docker/x{id}\n"),
        format!("0::/docker/{id}x\n"),
        format!("0::/system.slice/docker-{id}x.scope\n"),
        format!("0::/system.slice/xdocker-{id}.scope\n"),
        format!("0::/system.slice/docker-{id}.scopes\n"),
        // The ID as a prefix of the component, or only a short ID.
        format!("0::/docker/{short}\n"),
        format!("0::/system.slice/docker-{short}.scope\n"),
        // Another container, a user slice, nothing.
        format!("0::/docker/{}\n", "f".repeat(64)),
        "0::/user.slice/user-1000.slice\n".to_owned(),
        String::new(),
        // The ID in the controller field, not the path.
        format!("1:{id}:/docker\n"),
    ] {
        assert!(!cgroup_names_container(&refused, id), "{refused}");
    }
    assert!(!cgroup_names_container("0::/docker/\n", ""));
}
