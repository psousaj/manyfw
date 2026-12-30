use super::*;

fn snapshot_for_identities(identities: &[&str]) -> snapshot::ObservationSnapshot {
    let docker = docker::DockerDiscoveryResult {
        collected_at: docker::CollectionInterval {
            started_at: 1,
            finished_at: 2,
        },
        containers: identities
            .iter()
            .enumerate()
            .map(|(index, identity)| docker::ContainerObservation {
                netns: None,
                netns_gap: None,
                names: Vec::new(),
                addresses: Vec::new(),
                logical_identity: Some(docker::LogicalIdentity {
                    value: (*identity).into(),
                    source: docker::IdentitySource::ComposeLabels,
                }),
                instance: docker::ContainerInstance {
                    id: format!("instance-{index}"),
                    replica_key: format!("replica-{index}"),
                },
                lifecycle: docker::LifecycleState::Running,
                operational_status: docker::OperationalStatus::Running,
                network_mode: docker::NetworkMode::Bridge,
                configured_publications: Vec::new(),
                observed_endpoints: Vec::new(),
            })
            .collect(),
        provenance: docker::Provenance {
            source: "fixture".into(),
            operation: "read".into(),
        },
        ..crate::fixtures::docker_result()
    };
    fn dimension<T>(records: Vec<T>) -> crate::host::DimensionObservation<T> {
        crate::host::DimensionObservation {
            records,
            interval: crate::host::CollectionInterval {
                started_at: 1,
                finished_at: 2,
            },
            ..crate::fixtures::host_dimension(Vec::new())
        }
    }
    let host = crate::host::HostNetworkObservation {
        namespace: crate::host::NamespaceScope {
            kind: crate::host::NamespaceKind::CurrentNetworkNamespace,
            description: "fixture".into(),
        },
        collected_at: crate::host::CollectionInterval {
            started_at: 1,
            finished_at: 2,
        },
        interfaces: dimension(Vec::<crate::host::NetworkInterface>::new()),
        addresses: dimension(Vec::<crate::host::InterfaceAddress>::new()),
        listeners: dimension(Vec::<crate::host::SocketListener>::new()),
        routes: dimension(Vec::<crate::host::NetworkRoute>::new()),
        tailscale: dimension(Vec::<crate::host::TailscaleObservation>::new()),
        ..crate::fixtures::host_observation()
    };
    snapshot::ObservationSnapshot::compose(docker, host)
}

fn empty_policy() -> NormalizedPolicy {
    NormalizedPolicy {
        version: 1,
        default_action: Action::Deny,
        zones: Default::default(),
        rules: Vec::new(),
        nat: Vec::new(),
    }
}

fn explain_golden(name: &str, policy: &NormalizedPolicy, snapshot: &snapshot::ObservationSnapshot) {
    let actual = explain(policy, snapshot, "web")
        .expect("golden scenario should produce an explanation")
        .json()
        .unwrap();
    crate::test_support::assert_golden("explain", name, &actual);
}

fn explain_golden_scenario(name: &str) -> (NormalizedPolicy, snapshot::ObservationSnapshot) {
    use crate::docker::{
        ContainerAddress, ContainerInstance, ContainerObservation, FieldProvenance, HostBinding,
        IdentitySource, IpFamily, LifecycleState, LogicalIdentity, NetworkMode,
        ObservedPublishedEndpoint, OperationalStatus, PublicationMechanism, TransportProtocol,
    };
    use crate::host::{
        AddressScope, InterfaceAddress, InterfaceState, NetworkInterface, SocketListener,
        SocketOwner,
    };

    let mut endpoints = match name {
        "nat" | "conflicting-policies" => vec![("203.0.113.10", 8443, 8080)],
        "multiple-mappings" => vec![("203.0.113.10", 8443, 8080), ("203.0.113.10", 9443, 9443)],
        "host-network" => Vec::new(),
        "host-network-with-endpoint" => vec![("203.0.113.10", 8443, 8080)],
        _ => panic!("unknown explain golden scenario {name}"),
    };
    endpoints.sort();
    let network_mode = if name.starts_with("host-network") {
        NetworkMode::Host
    } else {
        NetworkMode::Bridge
    };
    let observed_endpoints = endpoints
        .iter()
        .map(
            |(address, host_port, container_port)| ObservedPublishedEndpoint {
                instance_id: "web-instance".into(),
                host: HostBinding {
                    address: Some(address.parse().unwrap()),
                    port: *host_port,
                },
                container_port: *container_port,
                container_addresses: if network_mode == NetworkMode::Host {
                    Vec::new()
                } else {
                    vec![ContainerAddress {
                        network: "bridge".into(),
                        address: "172.20.0.2".parse().unwrap(),
                        provenance: FieldProvenance::DockerInspection,
                    }]
                },
                protocol: TransportProtocol::Tcp,
                family: IpFamily::Ipv4,
                network_mode: network_mode.clone(),
                mechanism: if network_mode == NetworkMode::Host {
                    PublicationMechanism::Direct
                } else {
                    PublicationMechanism::Nat
                },
                provenance: FieldProvenance::PortBinding,
            },
        )
        .collect::<Vec<_>>();

    let mut docker = docker::DockerDiscoveryResult {
        collected_at: docker::CollectionInterval {
            started_at: 10,
            finished_at: 20,
        },
        containers: vec![ContainerObservation {
            netns: None,
            netns_gap: None,
            names: Vec::new(),
            addresses: Vec::new(),
            logical_identity: Some(LogicalIdentity {
                value: "docker:demo/web".into(),
                source: IdentitySource::ComposeLabels,
            }),
            instance: ContainerInstance {
                id: "web-instance".into(),
                replica_key: "demo/web".into(),
            },
            lifecycle: LifecycleState::Running,
            operational_status: OperationalStatus::Running,
            network_mode: network_mode.clone(),
            configured_publications: Vec::new(),
            observed_endpoints,
        }],
        provenance: docker::Provenance {
            source: "fixture".into(),
            operation: "read-only snapshot".into(),
        },
        ..crate::fixtures::docker_result()
    };

    let mut listeners = Vec::new();
    let mut interfaces = Vec::new();
    let mut addresses = Vec::new();
    if name.starts_with("host-network") {
        interfaces.push(NetworkInterface {
            master: None,
            index: 2,
            name: "eth0".into(),
            administrative_state: InterfaceState::Up,
            operational_state: InterfaceState::Up,
            kind: None,
        });
        addresses.push(InterfaceAddress {
            interface_index: Some(2),
            interface_name: Some("eth0".into()),
            address: "203.0.113.10".parse().unwrap(),
            prefix_length: Some(24),
            scope: AddressScope::Global,
        });
        listeners.push(SocketListener {
            protocol: crate::host::TransportProtocol::Tcp,
            family: crate::host::IpFamily::Ipv4,
            address: "0.0.0.0".parse().unwrap(),
            wildcard: true,
            port: 8080,
            interface_index: None,
            interface_name: None,
            owner: SocketOwner::Unknown,
        });
    }
    let host = crate::host::HostNetworkObservation {
        namespace: crate::host::NamespaceScope {
            kind: crate::host::NamespaceKind::CurrentNetworkNamespace,
            description: "fixture namespace".into(),
        },
        collected_at: crate::host::CollectionInterval {
            started_at: 10,
            finished_at: 20,
        },
        interfaces: golden_dimension(interfaces),
        addresses: golden_dimension(addresses),
        listeners: golden_dimension(listeners),
        routes: golden_dimension(Vec::<crate::host::NetworkRoute>::new()),
        tailscale: golden_dimension(Vec::<crate::host::TailscaleObservation>::new()),
        ..crate::fixtures::host_observation()
    };
    // Keep fixture construction explicit: the host-network listener cannot
    // be attributed to Docker without process-level ownership evidence.
    if name == "host-network" {
        docker.containers[0].observed_endpoints.clear();
    }

    let source = "cidr:203.0.113.0/24";
    let mut policy_text = format!(
        "version = 1\ndefault_action = \"deny\"\n\n[[rules]]\nid = \"allow-web\"\nsource = \"{source}\"\ndestination = \"docker:demo/web\"\nports = [8080, 9443]\nprotocol = \"tcp\"\naction = \"allow\"\npriority = 50\n"
    );
    if name == "conflicting-policies" {
        policy_text.push_str(
                "\n[[rules]]\nid = \"deny-web\"\nsource = \"cidr:203.0.113.0/24\"\ndestination = \"docker:demo/web\"\nports = [8080]\nprotocol = \"tcp\"\naction = \"deny\"\npriority = 100\n",
            );
    }
    let policy = crate::parse_and_normalize(&policy_text)
        .expect("fixture policy is structurally valid")
        .policy;
    (policy, snapshot::ObservationSnapshot::compose(docker, host))
}

fn golden_dimension<T>(records: Vec<T>) -> crate::host::DimensionObservation<T> {
    crate::host::DimensionObservation {
        records,
        interval: crate::host::CollectionInterval {
            started_at: 10,
            finished_at: 20,
        },
        provenance: vec![crate::host::Provenance {
            source: "fixture".into(),
            operation: "read-only".into(),
        }],
        ..crate::fixtures::host_dimension(Vec::new())
    }
}

#[test]
fn nat_host_network_multiple_mapping_and_conflicting_policy_goldens() {
    for name in [
        "nat",
        "host-network",
        "multiple-mappings",
        "conflicting-policies",
    ] {
        let (policy, snapshot) = explain_golden_scenario(name);
        let explanation = explain(&policy, &snapshot, "web").unwrap();
        explain_golden(name, &policy, &snapshot);
        match name {
            "nat" => {
                assert_eq!(explanation.paths.len(), 1);
                assert!(
                    explanation.paths[0]
                        .steps
                        .iter()
                        .any(|step| step.kind == PathStepKind::NatProxy)
                );
            }
            "host-network" => {
                assert!(explanation.paths.is_empty());
                assert!(explanation.unknowns.iter().any(|unknown| {
                    unknown.contains("host networking without Docker publication mappings")
                        && unknown.contains("process ownership correlation is unavailable")
                }));
                assert_eq!(explanation.runtime.status, RuntimeStatus::Unknown);
            }
            "multiple-mappings" => {
                let mut host_ports = explanation
                    .paths
                    .iter()
                    .map(|path| path.host_port)
                    .collect::<Vec<_>>();
                host_ports.sort_unstable();
                assert_eq!(host_ports, vec![8443, 9443]);
            }
            "conflicting-policies" => {
                let policy = &explanation.paths[0].policy;
                assert_eq!(policy.matching_rule_count, 2);
                assert_eq!(policy.declared_action, "allow");
                assert_eq!(policy.precedence, vec![50, 100]);
                assert_eq!(policy.runtime_enforcement, "unverified");
            }
            _ => unreachable!("the scenario list is exhaustive"),
        }
    }
    let (policy, snapshot) = explain_golden_scenario("host-network-with-endpoint");
    let explanation = explain(&policy, &snapshot, "web").unwrap();
    assert_eq!(explanation.paths.len(), 1);
    assert_eq!(explanation.paths[0].conclusion, PathConclusion::Unknown);
    assert!(
        explanation.paths[0]
            .steps
            .iter()
            .all(|step| step.kind != PathStepKind::HostListener)
    );
}

#[test]
fn published_nat_explanation_reports_docker_firewall_mode_and_path() {
    let mut baseline_conclusion = None;
    for (mode, expected) in [
        (
            docker::DockerFirewallMode::Iptables,
            "iptables; the published NAT path is DNAT then FORWARD",
        ),
        (
            docker::DockerFirewallMode::NativeNftables,
            "native nftables; the published NAT path is DNAT then FORWARD",
        ),
        (
            docker::DockerFirewallMode::Unknown,
            "Docker firewall mode is unknown",
        ),
    ] {
        let (policy, snapshot) = explain_golden_scenario("nat");
        let mut docker = snapshot.docker();
        docker.firewall_mode = mode;
        let snapshot = snapshot::ObservationSnapshot::compose(docker, snapshot.host());
        let explanation = explain(&policy, &snapshot, "web").unwrap();
        let step = explanation.paths[0]
            .steps
            .iter()
            .find(|step| step.kind == PathStepKind::DockerFirewallPath)
            .unwrap();
        assert!(step.detail.contains(expected), "{}", step.detail);
        assert!(
            step.detail.contains("DOCKER-USER"),
            "mode explanation omits DOCKER-USER status: {}",
            step.detail
        );
        assert_eq!(
            step.status,
            if mode == docker::DockerFirewallMode::Unknown {
                StepStatus::Unknown
            } else {
                StepStatus::Observed
            }
        );
        if let Some(conclusion) = baseline_conclusion {
            assert_eq!(
                explanation.paths[0].conclusion, conclusion,
                "firewall-mode knowledge is explanatory and must not alter path conclusions"
            );
        } else {
            baseline_conclusion = Some(explanation.paths[0].conclusion);
        }
    }
}

#[test]
fn identity_resolution_rejects_ambiguous_short_selector_and_groups_replicas() {
    let ambiguous = explain(
        &empty_policy(),
        &snapshot_for_identities(&["docker:team-a/api", "docker:team-b/api"]),
        "api",
    )
    .unwrap();
    assert_eq!(
        ambiguous.identity,
        IdentityResolution::AmbiguousIdentity {
            candidates: vec!["docker:team-a/api".into(), "docker:team-b/api".into()]
        }
    );
    assert!(ambiguous.paths.is_empty());
    assert_eq!(ambiguous.runtime.status, RuntimeStatus::Unknown);

    let resolved = explain(
        &empty_policy(),
        &snapshot_for_identities(&["docker:team-a/api", "docker:team-a/api"]),
        "api",
    )
    .unwrap();
    let IdentityResolution::Resolved { replicas, .. } = resolved.identity else {
        panic!("unique logical identity should resolve")
    };
    assert_eq!(replicas.len(), 2);
    assert_ne!(replicas[0].instance_id, replicas[1].instance_id);
}

fn explanation_fixture() -> Explanation {
    Explanation {
            version: EXPLANATION_VERSION,
            snapshot_version: snapshot::OBSERVATION_SNAPSHOT_VERSION,
            subject: Subject {
                selector: "demo".into(),
            },
            identity: IdentityResolution::UnresolvedIdentity {
                candidates: Vec::new(),
            },
            identity_evidence: vec!["evidence-1".into()],
            paths: vec![ObservedPath {
                id: "path-1".into(),
                instance_id: "replica-1".into(),
                family: "ipv4".into(),
                protocol: "tcp".into(),
                host_binding: docker::HostBinding {
                    address: Some("192.0.2.1".parse().unwrap()),
                    port: 8080,
                },
                container_addresses: Vec::new(),
                host_port: 8080,
                container_port: 80,
                lifecycle: "running".into(),
                operational_status: "running".into(),
                steps: Vec::new(),
                evidence: vec!["evidence-1".into()],
                policy: PolicyEvaluation {
                    matching_rule_count: 1,
                    declared_action: "allow".into(),
                    precedence: vec![100],
                    static_conclusion: "policy_match_only".into(),
                    runtime_enforcement: "unverified".into(),
                    evidence: vec!["policy-evidence".into()],
                },
                conclusion: PathConclusion::PotentialPath,
            }],
            policy: PolicyEvaluation {
                matching_rule_count: 0,
                declared_action: "default_deny".into(),
                precedence: Vec::new(),
                static_conclusion: "identity_unresolved".into(),
                runtime_enforcement: "unverified".into(),
                evidence: vec!["policy-evidence".into()],
            },
            runtime: RuntimeConclusion {
                status: RuntimeStatus::Unknown,
                statement: "the runtime path remains unknown".into(),
                evidence: Vec::new(),
            },
            evidence: vec![
                ExplanationEvidence {
                    id: "evidence-1".into(),
                    source: "docker_identity".into(),
                    resource: "service selector (redacted)".into(),
                    interval: Some(snapshot::ObservationInterval {
                        started_at: 1,
                        finished_at: 2,
                    }),
                    limitations: Vec::new(),
                },
                ExplanationEvidence {
                    id: "policy-evidence".into(),
                    source: "policy_evaluation".into(),
                    resource: "declared policy outcome".into(),
                    interval: None,
                    limitations: vec!["static policy".into()],
                },
            ],
            unknowns: vec![
                "service identity could not be uniquely resolved".into(),
                "host firewall state and external reachability are unknown: upstream NAT, cloud security groups, host proxies, and effective firewall enforcement were not inspected".into(),
            ],
            limitations: Vec::new(),
        }
}

#[test]
fn sensitive_identifiers_are_redacted_before_rendering() {
    assert_eq!(display_identity("docker:team/api"), "docker:team/api");
    assert_eq!(
        display_identity("arbitrary-secret-value-not-keyword"),
        "[redacted]"
    );
    assert_eq!(
        display_identity("docker:prod-api-password123"),
        "[redacted]"
    );
    assert_eq!(
        display_identity("docker:team/0123456789abcdef0123456789abcdef"),
        "[redacted]"
    );
    assert_eq!(
        display_identity("docker:team/abcdefghijklmnopqrstuvwxyz0123456789"),
        "[redacted]"
    );
}

#[test]
fn ipv6_host_bindings_are_bracketed_in_terminal_details() {
    assert_eq!(
        format_host_binding_parts(Some("2001:db8::1".parse().unwrap()), "ipv6", 8080),
        "[2001:db8::1]:8080"
    );
    assert_eq!(format_host_binding_parts(None, "ipv6", 8080), "[::]:8080");
    assert_eq!(format_ip_port("::1".parse().unwrap(), 5432), "[::1]:5432");
}

#[test]
fn non_running_container_never_produces_an_observed_runtime_path() {
    let container_for = |lifecycle, operational_status| docker::ContainerObservation {
        netns: None,
        netns_gap: None,
        names: Vec::new(),
        addresses: Vec::new(),
        logical_identity: None,
        instance: docker::ContainerInstance {
            id: "instance-id".into(),
            replica_key: "replica".into(),
        },
        lifecycle,
        operational_status,
        network_mode: docker::NetworkMode::Bridge,
        configured_publications: Vec::new(),
        observed_endpoints: Vec::new(),
    };
    let confirmed_steps = [PathStep {
        kind: PathStepKind::DockerPublication,
        status: StepStatus::Observed,
        detail: "published endpoint".into(),
        evidence: vec!["evidence-1".into()],
    }];

    let running = container_for(
        docker::LifecycleState::Running,
        docker::OperationalStatus::Running,
    );
    assert_eq!(
        path_conclusion(&confirmed_steps, &running),
        PathConclusion::ObservedPath
    );

    for (lifecycle, operational_status) in [
        (
            docker::LifecycleState::Exited,
            docker::OperationalStatus::Stopped,
        ),
        (
            docker::LifecycleState::Restarting,
            docker::OperationalStatus::Restarting,
        ),
        (
            docker::LifecycleState::Running,
            docker::OperationalStatus::Unknown,
        ),
    ] {
        let container = container_for(lifecycle, operational_status);
        let conclusion = path_conclusion(&confirmed_steps, &container);
        assert_eq!(conclusion, PathConclusion::Unknown);
        let mut path = explanation_fixture().paths.remove(0);
        path.conclusion = conclusion;
        path.lifecycle = format!("{lifecycle:?}").to_lowercase();
        path.operational_status = format!("{operational_status:?}").to_lowercase();
        let runtime = runtime_conclusion(&[path]);
        assert_eq!(runtime.status, RuntimeStatus::Unknown);
    }
}

#[test]
fn endpoint_policy_uses_container_port_not_host_binding_port() {
    let endpoint = docker::ObservedPublishedEndpoint {
        instance_id: "instance".into(),
        host: docker::HostBinding {
            address: Some("192.0.2.10".parse().unwrap()),
            port: 8080,
        },
        container_port: 80,
        container_addresses: Vec::new(),
        protocol: docker::TransportProtocol::Tcp,
        family: docker::IpFamily::Ipv4,
        network_mode: docker::NetworkMode::Bridge,
        mechanism: docker::PublicationMechanism::Nat,
        provenance: docker::FieldProvenance::PortBinding,
    };
    let policy_for = |port| {
        crate::parse_and_normalize(&format!(
                "version = 1\ndefault_action = \"deny\"\n[[rules]]\nid = \"container-rule\"\nsource = \"cidr:192.0.2.0/24\"\ndestination = \"docker:demo/api\"\nports = [{port}]\nprotocol = \"tcp\"\naction = \"allow\"\npriority = 10\n"
            ))
            .unwrap()
            .policy
    };

    let container_port_policy = policy_for(80);
    let container_match =
        evaluate_policy_for_endpoint(&container_port_policy, Some("docker:demo/api"), &endpoint);
    assert_eq!(container_match.declared_action, "allow");
    assert_eq!(container_match.matching_rule_count, 1);

    let host_port_policy = policy_for(8080);
    let host_only_match =
        evaluate_policy_for_endpoint(&host_port_policy, Some("docker:demo/api"), &endpoint);
    assert_eq!(host_only_match.declared_action, "default_deny");
    assert_eq!(host_only_match.matching_rule_count, 0);
}

#[test]
fn endpoint_correlations_require_matching_container_targets_and_provenance() {
    let endpoint = docker::ObservedPublishedEndpoint {
        instance_id: "instance".into(),
        host: docker::HostBinding {
            address: Some("192.0.2.10".parse().unwrap()),
            port: 8080,
        },
        container_port: 80,
        container_addresses: vec![docker::ContainerAddress {
            network: "bridge".into(),
            address: "172.17.0.2".parse().unwrap(),
            provenance: docker::FieldProvenance::DockerInspection,
        }],
        protocol: docker::TransportProtocol::Tcp,
        family: docker::IpFamily::Ipv4,
        network_mode: docker::NetworkMode::Bridge,
        mechanism: docker::PublicationMechanism::Nat,
        provenance: docker::FieldProvenance::PortBinding,
    };
    let node_for =
        |endpoint: &docker::ObservedPublishedEndpoint| snapshot::CorrelationNode::DockerEndpoint {
            instance_id: endpoint.instance_id.clone(),
            host_address: endpoint.host.address,
            host_port: endpoint.host.port,
            container_port: endpoint.container_port,
            container_addresses: endpoint.container_addresses.clone(),
            protocol: endpoint.protocol,
            family: endpoint.family,
            network_mode: endpoint.network_mode.clone(),
            mechanism: endpoint.mechanism.clone(),
            provenance: endpoint.provenance.clone(),
        };

    let matching = node_for(&endpoint);
    assert!(same_endpoint(&matching, &endpoint));

    let mut different_target = endpoint.clone();
    different_target.container_addresses[0].address = "172.17.0.3".parse().unwrap();
    assert!(!same_endpoint(&matching, &different_target));

    let mut different_provenance = endpoint.clone();
    different_provenance.provenance = docker::FieldProvenance::DockerInspection;
    assert!(!same_endpoint(&matching, &different_provenance));
}

#[test]
fn human_and_json_render_policy_evidence_and_validate_references() {
    let explanation = explanation_fixture();
    validate_explanation(&explanation).unwrap();
    let human = explanation.human();
    let json = explanation.json().unwrap();
    assert!(human.contains("runtime=unverified evidence=policy-evidence"));
    assert!(human.contains("policy: allow (matching rules: 1) precedence=[100]"));
    let json_value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json_value["policy"]["evidence"][0], "policy-evidence");
    assert_eq!(json_value["paths"][0]["policy"]["declared_action"], "allow");
    assert!(human.contains("interval=not timestamped"));
    assert!(human.contains("unknowns:"));
    for unknown in [
        "host firewall state",
        "upstream NAT",
        "cloud security groups",
        "host proxies",
    ] {
        assert!(human.contains(unknown));
        assert!(json.contains(unknown));
    }

    let mut broken = explanation;
    broken.evidence.clear();
    assert!(matches!(
        validate_explanation(&broken),
        Err(ExplainError::InvalidExplanation(_))
    ));
}

#[test]
fn policy_summary_reports_distinct_endpoint_actions_instead_of_one_action() {
    let make_path = |action: &str, rule: &str| ObservedPath {
        id: format!("path-{rule}"),
        instance_id: "instance-1".into(),
        family: "ipv4".into(),
        protocol: "tcp".into(),
        host_binding: docker::HostBinding {
            address: Some("192.0.2.1".parse().unwrap()),
            port: 8080,
        },
        container_addresses: Vec::new(),
        host_port: 8080,
        container_port: 80,
        lifecycle: "running".into(),
        operational_status: "running".into(),
        steps: Vec::new(),
        evidence: Vec::new(),
        policy: PolicyEvaluation {
            matching_rule_count: 1,
            declared_action: action.into(),
            precedence: vec![if rule == "allow-rule" { 100 } else { 200 }],
            static_conclusion: "policy_match_only".into(),
            runtime_enforcement: "unverified".into(),
            evidence: vec!["evidence-1".into()],
        },
        conclusion: PathConclusion::Unknown,
    };
    let paths = vec![
        make_path("allow", "allow-rule"),
        make_path("deny", "deny-rule"),
    ];
    let summary = evaluate_policy(
        &NormalizedPolicy {
            version: 1,
            default_action: Action::Deny,
            zones: Default::default(),
            rules: Vec::new(),
            nat: Vec::new(),
        },
        Some("docker:demo/api"),
        &paths,
        "evidence-1".into(),
    );

    assert_eq!(summary.declared_action, "varies_by_path");
    assert_eq!(summary.matching_rule_count, 0);
    assert!(summary.precedence.is_empty());
    assert_eq!(summary.static_conclusion, "per_path_evaluation");
}

#[test]
fn only_delivering_routes_are_possible_paths() {
    // Issue #63: a route containing the published address is a possible
    // path only when its type can deliver unicast traffic there; any other
    // type is an explicit unknown step that names why, never a path.
    use crate::host::RouteType;
    for route_type in [
        RouteType::Unicast,
        RouteType::Local,
        RouteType::Broadcast,
        RouteType::Multicast,
        RouteType::Anycast,
        RouteType::Blackhole,
        RouteType::Unreachable,
        RouteType::Prohibit,
        RouteType::Throw,
        RouteType::Other,
    ] {
        let (policy, snapshot) = explain_golden_scenario("nat");
        let mut host = snapshot.host();
        host.routes.records = vec![crate::host::NetworkRoute {
            family: crate::host::IpFamily::Ipv4,
            destination: "203.0.113.0".parse().unwrap(),
            prefix_length: 24,
            gateway: None,
            interface_index: None,
            interface_name: None,
            table: Some(254),
            metric: None,
            route_type,
        }];
        let snapshot = snapshot::ObservationSnapshot::compose(snapshot.docker(), host);
        let explanation = explain(&policy, &snapshot, "web").unwrap();
        let path = &explanation.paths[0];
        let step = path
            .steps
            .iter()
            .find(|step| step.kind == PathStepKind::Route)
            .unwrap_or_else(|| panic!("{route_type:?}: no route step"));
        if matches!(route_type, RouteType::Unicast | RouteType::Local) {
            assert_eq!(step.status, StepStatus::Potential, "{route_type:?}");
            assert!(!step.detail.contains("deliver"), "{}", step.detail);
            assert_eq!(
                path.conclusion,
                PathConclusion::PotentialPath,
                "{route_type:?}"
            );
            assert_eq!(explanation.runtime.status, RuntimeStatus::Potential);
        } else {
            assert_eq!(step.status, StepStatus::Unknown, "{route_type:?}");
            let note = match route_type {
                RouteType::Throw => "does not deliver: a throw route continues the lookup",
                RouteType::Other => "route type not classified",
                RouteType::Broadcast | RouteType::Multicast | RouteType::Anycast => {
                    "not a unicast delivery route"
                }
                _ => "does not deliver: this route type discards matching traffic",
            };
            assert!(
                step.detail.contains(note),
                "{route_type:?}: {}",
                step.detail
            );
            assert_eq!(path.conclusion, PathConclusion::Unknown, "{route_type:?}");
            assert_eq!(explanation.runtime.status, RuntimeStatus::Unknown);
            assert_ne!(
                explanation.runtime.statement,
                "a possible local path was correlated"
            );
        }
    }
}

#[test]
fn legacy_snapshots_with_potential_non_delivering_routes_are_read_as_unknown() {
    // Issue #63 review: a snapshot written before #63 stored an edge to a
    // non-delivering route as Potential. Reading it applies today's rule, so
    // neither the graph nor Explain treats that route as a possible path.
    let (policy, snapshot) = explain_golden_scenario("nat");
    let mut host = snapshot.host();
    host.routes.records = vec![crate::host::NetworkRoute {
        family: crate::host::IpFamily::Ipv4,
        destination: "203.0.113.0".parse().unwrap(),
        prefix_length: 24,
        gateway: None,
        interface_index: None,
        interface_name: None,
        table: Some(254),
        metric: None,
        route_type: crate::host::RouteType::Blackhole,
    }];
    let current = snapshot::ObservationSnapshot::compose(snapshot.docker(), host);
    let mut legacy = serde_json::to_value(&current).unwrap();
    let mut rewritten = 0;
    for edge in legacy["correlations"]["edges"].as_array_mut().unwrap() {
        if edge["target"]["HostRoute"].is_object() {
            assert_eq!(edge["status"], "Unknown");
            edge["status"] = "Potential".into();
            rewritten += 1;
        }
    }
    assert_eq!(rewritten, 1, "the fixture has one route edge");
    let legacy: snapshot::ObservationSnapshot = serde_json::from_value(legacy).unwrap();
    assert_eq!(legacy.version(), 1);
    assert!(
        legacy
            .correlations()
            .edges
            .iter()
            .filter(|edge| matches!(
                edge.target,
                Some(snapshot::CorrelationNode::HostRoute { .. })
            ))
            .all(|edge| edge.status == snapshot::CorrelationEdgeStatus::Unknown)
    );
    let explanation = explain(&policy, &legacy, "web").unwrap();
    let step = explanation.paths[0]
        .steps
        .iter()
        .find(|step| step.kind == PathStepKind::Route)
        .unwrap();
    assert_eq!(step.status, StepStatus::Unknown);
    assert_eq!(explanation.paths[0].conclusion, PathConclusion::Unknown);
    assert_ne!(
        explanation.runtime.statement,
        "a possible local path was correlated"
    );
    // The normalized graph is what a re-written snapshot stores.
    let rewritten = serde_json::to_value(&legacy).unwrap();
    assert!(
        rewritten["correlations"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .all(|edge| edge["status"] != "Potential" || !edge["target"]["HostRoute"].is_object())
    );
}
