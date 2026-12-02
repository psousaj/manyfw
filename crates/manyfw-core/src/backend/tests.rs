
use super::*;
use crate::{
    Action, InterfaceSelector, NormalizedPolicy, PortScope, Protocol, Rule, Selector, Zone,
};
use crate::{docker, host, snapshot};
use std::collections::BTreeMap;

fn snapshot() -> snapshot::ObservationSnapshot {
    let interval = docker::CollectionInterval {
        started_at: 1,
        finished_at: 2,
    };
    let docker = docker::DockerDiscoveryResult {
        collected_at: interval,
        outcome: docker::CollectionOutcome::Complete,
        completeness: docker::Completeness::Complete,
        firewall_mode: docker::DockerFirewallMode::Unknown,
        containers: Vec::new(),
        diagnostics: Vec::new(),
        provenance: docker::Provenance {
            source: "test".into(),
            operation: "fixture".into(),
        },
        limitations: Vec::new(),
    };
    fn dimension<T>(interval: host::CollectionInterval) -> host::DimensionObservation<T> {
        host::DimensionObservation {
            records: Vec::new(),
            alternative_records: Vec::new(),
            completeness: host::Completeness::Complete,
            outcome: host::CollectionOutcome::Complete,
            interval,
            provenance: Vec::new(),
            alternative_provenance: Vec::new(),
            limitations: Vec::new(),
        }
    }
    let hi = host::CollectionInterval {
        started_at: 1,
        finished_at: 2,
    };
    let host = host::HostNetworkObservation {
        namespace: host::NamespaceScope {
            kind: host::NamespaceKind::CurrentNetworkNamespace,
            description: "test".into(),
        },
        collected_at: hi,
        interfaces: dimension(hi),
        addresses: dimension(hi),
        listeners: dimension(hi),
        routes: dimension(hi),
        tailscale: dimension(hi),
        diagnostics: Vec::new(),
    };
    snapshot::ObservationSnapshot::compose(docker, host)
}

fn input(capability: CapabilityState) -> PlannerInput {
    let policy = NormalizedPolicy {
        version: 1,
        default_action: Action::Deny,
        zones: BTreeMap::from([(
            "lan".into(),
            Zone {
                interfaces: vec![InterfaceSelector::Exact("eth0".into())],
                subnets: Vec::new(),
            },
        )]),
        rules: vec![Rule {
            id: "r1".into(),
            source: Selector::Zone("lan".into()),
            destination: Selector::Host("service".into()),
            protocol: Protocol::Tcp,
            ports: PortScope::Any,
            action: Action::Allow,
            priority: 10,
        }],
    };
    let observation = BackendObservation {
        backend: BackendKind::Nftables,
        mode: BackendMode::NativeNftables,
        identity: "nftables".into(),
        version: Some("1".into()),
        generation: 7,
        hooks: vec![HookObservation {
            hook: Hook::Input,
            priority: Some(0),
            present: CapabilityState::Supported,
        }],
        resources: vec![
            ResourceObservation {
                name: "manyfw-input-v4".into(),
                ownership: Ownership::Manyfw,
                path: PacketPath::Input,
                family: AddressFamily::Ipv4,
                hook: Some(Hook::Input),
            },
            ResourceObservation {
                name: "manyfw-input-v6".into(),
                ownership: Ownership::Manyfw,
                path: PacketPath::Input,
                family: AddressFamily::Ipv6,
                hook: Some(Hook::Input),
            },
        ],
        rules: Vec::new(),
        limitations: Vec::new(),
    };
    let capabilities = BackendCapabilities {
        backend: BackendKind::Nftables,
        mode: BackendMode::NativeNftables,
        ipv4: capability,
        ipv6: capability,
        input_hook: capability,
        forward_hook: capability,
        hook_priorities: capability,
        interface_matching: capability,
        actions: capability,
        dnat_original_destination: capability,
        conntrack: capability,
        docker_user: capability,
        ownership_boundary: capability,
    };
    PlannerInput {
        policy,
        observation: snapshot(),
        backend: BackendCapabilityObservation {
            observation,
            capabilities,
            family_limitations: BTreeMap::new(),
            nft_runtime: Some(NftRuntimeCapability {
                nf_tables: CapabilityState::Supported,
                nft_binary: CapabilityState::Supported,
                nft_version: Some("nftables v1.1.3 (stable)".into()),
                kernel_version: Some("6.8.0".into()),
            }),
        },
    }
}

fn observed_drop_rule(family: AddressFamily, priority: i32) -> ObservedFirewallRule {
    ObservedFirewallRule {
        family,
        table: "filter".into(),
        chain: "INPUT".into(),
        hook: Hook::Input,
        priority: Some(priority),
        handle: Some(42),
        owner: Ownership::Unknown,
        verdict: ObservedRuleVerdict::Drop,
        source_subnets: vec!["192.0.2.128/25".parse().unwrap()],
        destination_subnets: Vec::new(),
        protocol: Some(Protocol::Tcp),
        destination_ports: vec![PortRange {
            start: 65434,
            end: 65434,
        }],
        input_interfaces: vec!["eth0".into()],
        address_family: None,
        analyzable: true,
    }
}

#[test]
fn foreign_drop_blocks_allow_at_any_priority_with_actionable_location() {
    for priority in [-400, 1000] {
        let mut fixture = input(CapabilityState::Supported);
        fixture.policy.zones.get_mut("lan").unwrap().subnets =
            vec!["192.0.2.0/24".parse().unwrap()];
        fixture.backend.observation.rules = vec![observed_drop_rule(AddressFamily::Ipv4, priority)];

        let plan = Planner::plan(&fixture);
        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        let detail = plan
            .operations
            .iter()
            .find_map(|operation| match operation {
                PlanOperation::Diagnostic { code, detail } if code == "foreign_drop_conflict" => {
                    Some(detail)
                }
                _ => None,
            })
            .expect("allow/drop overlap is diagnosed");
        for expected in [
            "r1",
            "table filter",
            "chain INPUT",
            "hook Input",
            &format!("priority {priority}"),
            "handle 42",
            "owner unknown",
            "resolve the foreign rule in its owning tool",
        ] {
            assert!(detail.contains(expected), "{detail}");
        }
    }
}

#[test]
fn unanalyzable_foreign_drop_is_a_blocking_possible_conflict() {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy.zones.get_mut("lan").unwrap().subnets = vec!["192.0.2.0/24".parse().unwrap()];
    let mut foreign = observed_drop_rule(AddressFamily::Ipv4, 0);
    foreign.analyzable = false;
    fixture.backend.observation.rules = vec![foreign];

    let plan = Planner::plan(&fixture);
    assert!(matches!(
        plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::Diagnostic { code, detail }
            if code == "foreign_drop_possible_conflict"
                && detail.contains("cannot be fully analyzed")
    )));
}

#[test]
fn foreign_drop_conflicts_cover_ipv4_and_ipv6_and_refuse_the_whole_plan() {
    for (family, subnet, foreign_subnet) in [
        (AddressFamily::Ipv4, "192.0.2.0/24", "192.0.2.128/25"),
        (AddressFamily::Ipv6, "2001:db8:1::/64", "2001:db8:1::/80"),
    ] {
        let mut fixture = input(CapabilityState::Supported);
        fixture.policy.zones.get_mut("lan").unwrap().subnets = vec![subnet.parse().unwrap()];
        let mut second_rule = fixture.policy.rules[0].clone();
        second_rule.id = "r2".into();
        second_rule.priority = 20;
        fixture.policy.rules.push(second_rule);
        let mut foreign = observed_drop_rule(family, 500);
        foreign.source_subnets = vec![foreign_subnet.parse().unwrap()];
        fixture.backend.observation.rules = vec![foreign];

        let plan = Planner::plan(&fixture);
        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        let planned_rules = plan
            .operations
            .iter()
            .filter(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
            .count();
        assert_eq!(
            planned_rules, 2,
            "conflict must not delete unrelated operations"
        );
        assert!(plan.operations.iter().any(|operation| matches!(
            operation,
            PlanOperation::Diagnostic { code, .. } if code == "foreign_drop_conflict"
        )));
    }
}

#[test]
fn unknown_foreign_hook_is_a_possible_conflict_not_a_clean_miss() {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy.zones.get_mut("lan").unwrap().subnets = vec!["192.0.2.0/24".parse().unwrap()];
    let mut foreign = observed_drop_rule(AddressFamily::Ipv4, 0);
    foreign.hook = Hook::Unknown;
    fixture.backend.observation.rules = vec![foreign];

    let plan = Planner::plan(&fixture);
    assert!(matches!(
        plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::Diagnostic { code, detail }
            if code == "foreign_drop_possible_conflict"
                && detail.contains("hook Unknown")
    )));
}

#[test]
fn prerouting_drop_conflicts_with_later_input_allow() {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy.zones.get_mut("lan").unwrap().subnets = vec!["192.0.2.0/24".parse().unwrap()];
    let mut foreign = observed_drop_rule(AddressFamily::Ipv4, -200);
    foreign.hook = Hook::Prerouting;
    fixture.backend.observation.rules = vec![foreign];

    let plan = Planner::plan(&fixture);
    assert!(matches!(
        plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::Diagnostic { code, detail }
            if code == "foreign_drop_conflict"
                && detail.contains("hook Prerouting")
    )));
}

#[test]
fn postrouting_drop_is_relevant_only_after_forward_allows() {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy.zones.get_mut("lan").unwrap().subnets = vec!["192.0.2.0/24".parse().unwrap()];
    let mut foreign = observed_drop_rule(AddressFamily::Ipv4, 100);
    foreign.hook = Hook::Postrouting;
    fixture.backend.observation.rules = vec![foreign.clone()];

    let input_plan = Planner::plan(&fixture);
    assert_eq!(input_plan.applicability, PlanApplicability::Applicable);

    let mut operations = input_plan.operations;
    let forward_allow = operations
        .iter_mut()
        .find(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
        .unwrap();
    if let PlanOperation::EnsureRule { path, .. } = forward_allow {
        *path = PacketPath::Forward;
    }
    let conflicts = analyze_foreign_rules(&operations, &[foreign]);
    assert_eq!(conflicts.blocking.len(), 1);
    assert_eq!(conflicts.blocking[0].code, "foreign_drop_conflict");
    assert!(conflicts.blocking[0].detail.contains("hook Postrouting"));
}

#[test]
fn disjoint_foreign_drop_does_not_block_and_matching_block_is_informational() {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy.zones.get_mut("lan").unwrap().subnets = vec!["192.0.2.0/24".parse().unwrap()];
    let mut foreign = observed_drop_rule(AddressFamily::Ipv4, 0);
    foreign.source_subnets = vec!["198.51.100.0/24".parse().unwrap()];
    fixture.backend.observation.rules = vec![foreign.clone()];
    assert_eq!(
        Planner::plan(&fixture).applicability,
        PlanApplicability::Applicable
    );

    fixture.policy.rules[0].action = Action::Deny;
    foreign.source_subnets = vec!["192.0.2.0/24".parse().unwrap()];
    fixture.backend.observation.rules = vec![foreign];
    let plan = Planner::plan(&fixture);
    assert_eq!(plan.applicability, PlanApplicability::Applicable);
    assert!(
        plan.explanations
            .iter()
            .any(|line| line.contains("redundant block rule r1"))
    );
}

#[test]
fn foreign_rules_change_the_planner_fingerprint() {
    let fixture = input(CapabilityState::Supported);
    let original = Planner::plan(&fixture);
    let mut changed = fixture;
    changed.backend.observation.rules = vec![observed_drop_rule(AddressFamily::Ipv4, 0)];
    let with_foreign_rule = Planner::plan(&changed);
    assert_ne!(
        original.preconditions.input_fingerprint,
        with_foreign_rule.preconditions.input_fingerprint
    );
}

#[test]
fn observed_local_host_binding_is_exact_and_missing_binding_blocks() {
    for address in ["192.0.2.1", "fd24:0::1"] {
        let address: IpAddr = address.parse().unwrap();
        let mut fixture = input(CapabilityState::Supported);
        fixture.policy.rules[0].destination = Selector::Host(format!("local-address:{address}"));
        let unresolved = Planner::plan(&fixture);
        assert!(matches!(
            unresolved.applicability,
            PlanApplicability::Blocked { .. }
        ));
        let mut host = fixture.observation.host();
        host.addresses.records.push(host::InterfaceAddress {
            interface_index: None,
            interface_name: None,
            address,
            prefix_length: Some(if address.is_ipv4() { 24 } else { 64 }),
            scope: host::AddressScope::Global,
        });
        fixture.observation =
            snapshot::ObservationSnapshot::compose(fixture.observation.docker(), host);
        let resolved = Planner::plan(&fixture);
        assert_eq!(resolved.applicability, PlanApplicability::Applicable);
        let bindings = resolved
            .operations
            .iter()
            .filter_map(|operation| match operation {
                PlanOperation::EnsureRule {
                    host_address,
                    family,
                    ..
                } => Some((**host_address, *family)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            bindings,
            vec![(
                Some(address),
                if address.is_ipv4() {
                    AddressFamily::Ipv4
                } else {
                    AddressFamily::Ipv6
                }
            )]
        );
        fixture.policy.rules[0].destination = Selector::Host("local-address:not-an-address".into());
        assert!(matches!(
            Planner::plan(&fixture).applicability,
            PlanApplicability::Blocked { .. }
        ));
    }
}

#[test]
fn nft_runtime_capability_refuses_each_missing_or_old_component() {
    let mut fixture = input(CapabilityState::Supported);
    let healthy = fixture.backend.nft_runtime.clone().unwrap();
    assert!(healthy.blocking_diagnostics().is_empty());
    let healthy_plan = Planner::plan(&fixture);
    assert!(healthy_plan.explanations.iter().any(|line| {
        line.contains("nft_version=nftables v1.1.3")
            && line.contains("kernel_version=6.8.0")
            && line.contains("nf_tables=Supported")
    }));
    assert!(
        NftRuntimeCapability {
            nft_version: Some("nftables v1.0.9-rc1".into()),
            ..healthy.clone()
        }
        .blocking_diagnostics()
        .iter()
        .any(|message| message.contains("nft version"))
    );
    for (capability, expected) in [
        (
            NftRuntimeCapability {
                nf_tables: CapabilityState::Unsupported,
                ..healthy.clone()
            },
            "nf_tables",
        ),
        (
            NftRuntimeCapability {
                nft_binary: CapabilityState::Unsupported,
                ..healthy.clone()
            },
            "nft executable",
        ),
        (
            NftRuntimeCapability {
                nft_version: Some("1.0.8".into()),
                ..healthy.clone()
            },
            "nft version",
        ),
        (
            NftRuntimeCapability {
                kernel_version: Some("5.9.0".into()),
                ..healthy.clone()
            },
            "kernel version",
        ),
    ] {
        fixture.backend.nft_runtime = Some(capability);
        let plan = Planner::plan(&fixture);
        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(format!("{:?}", plan.applicability).contains(expected));
        assert!(
            plan.explanations
                .iter()
                .any(|text| text.contains("nftables"))
        );
    }
    fixture.backend.nft_runtime = None;
    assert!(matches!(
        Planner::plan(&fixture).applicability,
        PlanApplicability::Blocked { .. }
    ));
}

fn attach_docker_endpoint(input: &mut PlannerInput, mechanism: docker::PublicationMechanism) {
    let mut docker_observation = input.observation.docker();
    docker_observation
        .containers
        .push(docker::ContainerObservation {
            logical_identity: Some(docker::LogicalIdentity {
                value: "docker:web".into(),
                source: docker::IdentitySource::ManyfwLabel,
            }),
            instance: docker::ContainerInstance {
                id: "container-1".into(),
                replica_key: "web".into(),
            },
            lifecycle: docker::LifecycleState::Running,
            operational_status: docker::OperationalStatus::Running,
            network_mode: docker::NetworkMode::Bridge,
            configured_publications: Vec::new(),
            observed_endpoints: vec![planner_endpoint(
                docker::IpFamily::Ipv4,
                mechanism,
                "192.0.2.20",
                18080,
                8080,
                "172.18.0.20",
            )],
        });
    input.observation =
        snapshot::ObservationSnapshot::compose(docker_observation, input.observation.host());
}

fn planner_golden_input(name: &str) -> PlannerInput {
    let mut input = input(if name == "unknown-capability" {
        CapabilityState::Unknown
    } else {
        CapabilityState::Supported
    });
    match name {
        "nft-runtime-missing-nf-tables" => {
            input.backend.nft_runtime.as_mut().unwrap().nf_tables = CapabilityState::Unsupported;
        }
        "nft-runtime-missing-binary" => {
            input.backend.nft_runtime.as_mut().unwrap().nft_binary = CapabilityState::Unsupported;
        }
        "nft-runtime-old" => {
            input.backend.nft_runtime.as_mut().unwrap().nft_version = Some("1.0.8".into());
        }
        "host-only" => {}
        "docker-iptables"
        | "docker-iptables-without-docker-user"
        | "docker-native-nftables"
        | "docker-unknown-firewall-mode"
        | "docker-userland-proxy" => {
            let iptables = name.starts_with("docker-iptables");
            let userland_proxy = name == "docker-userland-proxy";
            input.policy.rules[0].destination = Selector::Docker("web".into());
            if !userland_proxy {
                input.policy.rules[0].action = Action::Deny;
            }
            let mut docker_observation = input.observation.docker();
            docker_observation.firewall_mode = match name {
                "docker-iptables" | "docker-iptables-without-docker-user" => {
                    docker::DockerFirewallMode::Iptables
                }
                "docker-native-nftables" | "docker-userland-proxy" => {
                    docker::DockerFirewallMode::NativeNftables
                }
                _ => docker::DockerFirewallMode::Unknown,
            };
            docker_observation
                .containers
                .push(docker::ContainerObservation {
                    logical_identity: Some(docker::LogicalIdentity {
                        value: "docker:web".into(),
                        source: docker::IdentitySource::ManyfwLabel,
                    }),
                    instance: docker::ContainerInstance {
                        id: "container-1".into(),
                        replica_key: "web".into(),
                    },
                    lifecycle: docker::LifecycleState::Running,
                    operational_status: docker::OperationalStatus::Running,
                    network_mode: docker::NetworkMode::Bridge,
                    configured_publications: Vec::new(),
                    observed_endpoints: if userland_proxy {
                        vec![planner_endpoint(
                            docker::IpFamily::Ipv4,
                            docker::PublicationMechanism::UserlandProxy,
                            "192.0.2.20",
                            18080,
                            8080,
                            "172.18.0.20",
                        )]
                    } else {
                        vec![
                            planner_endpoint(
                                docker::IpFamily::Ipv4,
                                docker::PublicationMechanism::Nat,
                                "192.0.2.20",
                                18080,
                                8080,
                                "172.18.0.20",
                            ),
                            planner_endpoint(
                                docker::IpFamily::Ipv6,
                                docker::PublicationMechanism::Nat,
                                "2001:db8::20",
                                18443,
                                8443,
                                "2001:db8:1::20",
                            ),
                        ]
                    },
                });
            input.observation = snapshot::ObservationSnapshot::compose(
                docker_observation,
                input.observation.host(),
            );
            let observation = &mut input.backend.observation;
            observation.backend = if iptables {
                BackendKind::Iptables
            } else {
                BackendKind::Nftables
            };
            observation.mode = if iptables {
                BackendMode::IptablesDocker
            } else {
                BackendMode::NativeNftables
            };
            input.backend.capabilities.backend = observation.backend;
            input.backend.capabilities.mode = observation.mode;
            if userland_proxy {
                observation.hooks = vec![HookObservation {
                    hook: Hook::Input,
                    priority: Some(0),
                    present: CapabilityState::Supported,
                }];
                observation.resources = vec![ResourceObservation {
                    name: "manyfw-input-v4".into(),
                    ownership: Ownership::Manyfw,
                    path: PacketPath::Input,
                    family: AddressFamily::Ipv4,
                    hook: Some(Hook::Input),
                }];
            } else {
                observation.hooks = vec![
                    HookObservation {
                        hook: Hook::Input,
                        priority: Some(-300),
                        present: CapabilityState::Supported,
                    },
                    HookObservation {
                        hook: Hook::Forward,
                        priority: Some(0),
                        present: CapabilityState::Supported,
                    },
                    HookObservation {
                        hook: Hook::Prerouting,
                        priority: Some(-100),
                        present: CapabilityState::Supported,
                    },
                ];
                observation.resources = vec![
                    ResourceObservation {
                        name: "manyfw-input-v4".into(),
                        ownership: Ownership::Manyfw,
                        path: PacketPath::Input,
                        family: AddressFamily::Ipv4,
                        hook: Some(Hook::Input),
                    },
                    ResourceObservation {
                        name: "manyfw-input-v6".into(),
                        ownership: Ownership::Manyfw,
                        path: PacketPath::Input,
                        family: AddressFamily::Ipv6,
                        hook: Some(Hook::Input),
                    },
                    ResourceObservation {
                        name: "manyfw-forward-v4".into(),
                        ownership: Ownership::Manyfw,
                        path: PacketPath::Forward,
                        family: AddressFamily::Ipv4,
                        hook: Some(Hook::Forward),
                    },
                    ResourceObservation {
                        name: "manyfw-forward-v6".into(),
                        ownership: Ownership::Manyfw,
                        path: PacketPath::Forward,
                        family: AddressFamily::Ipv6,
                        hook: Some(Hook::Forward),
                    },
                ];
            }
            if iptables && name == "docker-iptables" {
                observation.resources.extend([
                    ResourceObservation {
                        name: "DOCKER-USER".into(),
                        ownership: Ownership::Docker,
                        path: PacketPath::Forward,
                        family: AddressFamily::Ipv4,
                        hook: Some(Hook::Forward),
                    },
                    ResourceObservation {
                        name: "DOCKER-USER".into(),
                        ownership: Ownership::Docker,
                        path: PacketPath::Forward,
                        family: AddressFamily::Ipv6,
                        hook: Some(Hook::Forward),
                    },
                ]);
            } else {
                input.backend.capabilities.docker_user = CapabilityState::Unsupported;
            }
        }
        "mixed-managers" => {
            input
                .backend
                .observation
                .resources
                .push(ResourceObservation {
                    name: "ufw-user-input".into(),
                    ownership: Ownership::Ufw,
                    path: PacketPath::Input,
                    family: AddressFamily::Ipv4,
                    hook: Some(Hook::Input),
                });
        }
        "conflicting-hook-priorities" => {
            input.backend.observation.hooks.push(HookObservation {
                hook: Hook::Input,
                priority: Some(-10),
                present: CapabilityState::Supported,
            });
        }
        "unknown-capability" => {}
        "foreign-drop-v4-before"
        | "foreign-drop-v4-after"
        | "foreign-drop-v6"
        | "foreign-drop-possible"
        | "foreign-drop-redundant" => {
            let is_v6 = name == "foreign-drop-v6";
            let subnet = if is_v6 {
                "2001:db8:1::/64"
            } else {
                "192.0.2.0/24"
            };
            let foreign_subnet = if is_v6 {
                "2001:db8:1::/80"
            } else {
                "192.0.2.128/25"
            };
            input.policy.zones.get_mut("lan").unwrap().subnets = vec![subnet.parse().unwrap()];
            let family = if is_v6 {
                AddressFamily::Ipv6
            } else {
                AddressFamily::Ipv4
            };
            let priority = if name == "foreign-drop-v4-before" {
                -400
            } else if name == "foreign-drop-v4-after" {
                1000
            } else {
                0
            };
            let mut foreign = observed_drop_rule(family, priority);
            foreign.source_subnets = vec![foreign_subnet.parse().unwrap()];
            foreign.analyzable = name != "foreign-drop-possible";
            if name == "foreign-drop-redundant" {
                input.policy.rules[0].action = Action::Deny;
            }
            input.backend.observation.rules = vec![foreign];
        }
        _ => panic!("unknown planner golden scenario {name}"),
    }
    input
}

fn planner_endpoint(
    family: docker::IpFamily,
    mechanism: docker::PublicationMechanism,
    host_address: &str,
    host_port: u16,
    container_port: u16,
    container_address: &str,
) -> docker::ObservedPublishedEndpoint {
    docker::ObservedPublishedEndpoint {
        instance_id: "container-1".into(),
        host: docker::HostBinding {
            address: Some(host_address.parse().unwrap()),
            port: host_port,
        },
        container_port,
        container_addresses: vec![docker::ContainerAddress {
            network: "bridge".into(),
            address: container_address.parse().unwrap(),
            provenance: docker::FieldProvenance::DockerInspection,
        }],
        protocol: docker::TransportProtocol::Tcp,
        family,
        network_mode: docker::NetworkMode::Bridge,
        mechanism,
        provenance: docker::FieldProvenance::PortBinding,
    }
}

#[test]
fn unknown_capabilities_block_and_are_reported() {
    let result = Planner::plan(&input(CapabilityState::Unknown));
    assert!(matches!(
        result.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(!result.unknowns.is_empty());
}

#[test]
fn deterministic_output_is_independent_of_repeated_generation() {
    let input = input(CapabilityState::Supported);
    let result = Planner::plan(&input);
    assert!(matches!(
        result.applicability,
        PlanApplicability::Applicable
    ));
    assert_eq!(result, Planner::plan(&input));
}

#[test]
fn fingerprint_invalidates_on_policy_snapshot_backend_and_capability_changes() {
    let baseline = input(CapabilityState::Supported);
    let plan = Planner::plan(&baseline);
    assert!(plan.matches_input(&baseline));

    let mut changed = baseline.clone();
    changed.policy.default_action = Action::Reject;
    assert!(!plan.matches_input(&changed));

    let mut changed = baseline.clone();
    changed.backend.observation.generation += 1;
    assert!(!plan.matches_input(&changed));

    let mut changed = baseline.clone();
    let mut host = changed.observation.host();
    host.namespace.description = "different observation scope".into();
    changed.observation =
        snapshot::ObservationSnapshot::compose(changed.observation.docker(), host);
    assert!(!plan.matches_input(&changed));

    let mut changed = baseline.clone();
    changed.backend.capabilities.input_hook = CapabilityState::Unknown;
    assert!(!plan.matches_input(&changed));

    let mut changed = baseline;
    changed.backend.observation.resources[0].ownership = Ownership::Foreign;
    assert!(!plan.matches_input(&changed));
}

#[test]
fn unsupported_capability_blocks_without_fallback() {
    let mut input = input(CapabilityState::Supported);
    input.backend.capabilities.input_hook = CapabilityState::Unsupported;
    let result = Planner::plan(&input);
    assert!(matches!(
        result.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(
        result
            .operations
            .iter()
            .any(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
    );
}

#[test]
fn unknown_hook_semantics_block_applicability() {
    let mut input = input(CapabilityState::Supported);
    input.backend.observation.hooks.push(HookObservation {
        hook: Hook::Unknown,
        priority: None,
        present: CapabilityState::Unknown,
    });
    let plan = Planner::plan(&input);
    assert!(matches!(
        plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(
        plan.unknowns
            .iter()
            .any(|value| value.contains("hook semantics"))
    );
}

#[test]
fn observation_set_conversion_carries_partial_coverage_and_conservative_states() {
    let set = BackendObservationSet {
        observations: vec![BackendObservation {
            backend: BackendKind::Nftables,
            mode: BackendMode::Unknown,
            identity: "test".into(),
            version: None,
            generation: 0,
            hooks: vec![HookObservation {
                hook: Hook::Input,
                priority: Some(0),
                present: CapabilityState::Supported,
            }],
            resources: vec![ResourceObservation {
                name: "filter/input".into(),
                ownership: Ownership::Unknown,
                path: PacketPath::Input,
                family: AddressFamily::Ipv4,
                hook: Some(Hook::Input),
            }],
            rules: Vec::new(),
            limitations: vec![],
        }],
        complete: CapabilityState::Unknown,
        family_completeness: BTreeMap::from([
            (
                (BackendKind::Nftables, AddressFamily::Ipv4),
                CapabilityState::Supported,
            ),
            (
                (BackendKind::Nftables, AddressFamily::Ipv6),
                CapabilityState::Unknown,
            ),
        ]),
        family_limitations: BTreeMap::from([(
            (BackendKind::Nftables, AddressFamily::Ipv6),
            vec!["IPv6 source permission denied".into()],
        )]),
        limitations: Vec::new(),
        nft_runtime: None,
    };
    let candidate = set.capability_observations().pop().unwrap();
    assert_eq!(candidate.capabilities.ipv4, CapabilityState::Supported);
    assert_eq!(candidate.capabilities.ipv6, CapabilityState::Unknown);
    assert_eq!(
        candidate.capabilities.input_hook,
        CapabilityState::Supported
    );
    assert_eq!(
        candidate.capabilities.ownership_boundary,
        CapabilityState::Unknown
    );
    assert_eq!(candidate.observation.mode, BackendMode::Unknown);
    assert!(candidate.observation.limitations.is_empty());
}

#[test]
fn incomplete_collection_does_not_infer_family_support_from_partial_resources() {
    let set = BackendObservationSet {
        observations: vec![input(CapabilityState::Supported).backend.observation],
        complete: CapabilityState::Unknown,
        family_completeness: BTreeMap::new(),
        family_limitations: BTreeMap::new(),
        limitations: vec!["iptables IPv6 collection failed".into()],
        nft_runtime: None,
    };
    let candidate = set.capability_observations().pop().unwrap();
    assert_eq!(candidate.capabilities.ipv4, CapabilityState::Unknown);
    assert_eq!(candidate.capabilities.ipv6, CapabilityState::Unknown);
}

#[test]
fn same_text_in_global_and_family_limitations_keeps_global_blocker() {
    let detail = "IPv6 source permission denied".to_string();
    let set = BackendObservationSet {
        observations: vec![input(CapabilityState::Supported).backend.observation],
        complete: CapabilityState::Unknown,
        family_completeness: BTreeMap::from([(
            (BackendKind::Nftables, AddressFamily::Ipv4),
            CapabilityState::Supported,
        )]),
        family_limitations: BTreeMap::from([(
            (BackendKind::Nftables, AddressFamily::Ipv6),
            vec![detail.clone()],
        )]),
        limitations: vec![detail.clone()],
        nft_runtime: None,
    };
    let candidate = set.capability_observations().pop().unwrap();
    assert_eq!(candidate.observation.limitations, vec![detail]);
}

#[test]
fn complete_observations_distinguish_supported_and_absent_hooks() {
    let set = BackendObservationSet {
        observations: vec![BackendObservation {
            backend: BackendKind::Iptables,
            mode: BackendMode::Unknown,
            identity: "iptables-save".into(),
            version: None,
            generation: 0,
            hooks: vec![HookObservation {
                hook: Hook::Input,
                priority: Some(0),
                present: CapabilityState::Supported,
            }],
            resources: vec![ResourceObservation {
                name: "INPUT".into(),
                ownership: Ownership::Foreign,
                path: PacketPath::Input,
                family: AddressFamily::Ipv4,
                hook: Some(Hook::Input),
            }],
            rules: Vec::new(),
            limitations: Vec::new(),
        }],
        complete: CapabilityState::Supported,
        family_completeness: BTreeMap::new(),
        family_limitations: BTreeMap::new(),
        limitations: Vec::new(),
        nft_runtime: None,
    };
    let capabilities = set.capability_observations().pop().unwrap().capabilities;
    assert_eq!(capabilities.input_hook, CapabilityState::Supported);
    assert_eq!(capabilities.forward_hook, CapabilityState::Unknown);
    assert_eq!(capabilities.hook_priorities, CapabilityState::Supported);
    assert_eq!(capabilities.docker_user, CapabilityState::Unknown);
    assert_eq!(capabilities.ownership_boundary, CapabilityState::Unknown);
}

#[test]
fn docker_user_name_without_verified_owner_never_implies_usable_chain() {
    let mut candidate = input(CapabilityState::Supported).backend;
    candidate.observation.resources.push(ResourceObservation {
        name: "DOCKER-USER".into(),
        ownership: Ownership::Unknown,
        path: PacketPath::Forward,
        family: AddressFamily::Ipv4,
        hook: Some(Hook::Forward),
    });
    let set = BackendObservationSet {
        observations: vec![candidate.observation],
        complete: CapabilityState::Supported,
        family_completeness: BTreeMap::new(),
        family_limitations: BTreeMap::new(),
        limitations: Vec::new(),
        nft_runtime: None,
    };
    assert_eq!(
        set.capability_observations()[0].capabilities.docker_user,
        CapabilityState::Unknown
    );
}

#[test]
fn unavailable_ipv6_observation_does_not_taint_ipv4_capability() {
    let mut set = BackendObservationSet {
        observations: vec![input(CapabilityState::Supported).backend.observation],
        complete: CapabilityState::Unknown,
        family_completeness: BTreeMap::from([
            (
                (BackendKind::Nftables, AddressFamily::Ipv4),
                CapabilityState::Supported,
            ),
            (
                (BackendKind::Nftables, AddressFamily::Ipv6),
                CapabilityState::Unknown,
            ),
        ]),
        family_limitations: BTreeMap::from([(
            (BackendKind::Nftables, AddressFamily::Ipv6),
            vec!["IPv6 source permission denied".into()],
        )]),
        limitations: Vec::new(),
        nft_runtime: input(CapabilityState::Supported).backend.nft_runtime,
    };
    set.observations[0]
        .resources
        .retain(|resource| resource.family == AddressFamily::Ipv4);
    let candidate = set.capability_observations().pop().unwrap();
    assert_eq!(candidate.capabilities.ipv4, CapabilityState::Supported);
    assert_eq!(candidate.capabilities.ipv6, CapabilityState::Unknown);
    assert!(candidate.observation.limitations.is_empty());
    assert!(candidate.family_limitations[&AddressFamily::Ipv6][0].contains("permission denied"));

    let mut fixture = input(CapabilityState::Supported);
    fixture.policy.zones.get_mut("lan").unwrap().subnets = vec!["192.0.2.0/24".parse().unwrap()];
    let mut candidate = candidate;
    candidate.capabilities.actions = CapabilityState::Supported;
    candidate.capabilities.interface_matching = CapabilityState::Supported;
    fixture.backend = candidate;
    assert_eq!(
        Planner::plan(&fixture).applicability,
        PlanApplicability::Applicable
    );
}

#[test]
fn foreign_ownership_and_missing_priority_block() {
    let mut input = input(CapabilityState::Supported);
    input.backend.observation.hooks[0].priority = None;
    input
        .backend
        .observation
        .resources
        .push(ResourceObservation {
            name: "ufw-user-input".into(),
            ownership: Ownership::Ufw,
            path: PacketPath::Input,
            family: AddressFamily::Ipv4,
            hook: Some(Hook::Input),
        });
    let result = Planner::plan(&input);
    let reasons = match result.applicability {
        PlanApplicability::Blocked { reasons } => reasons,
        PlanApplicability::Applicable => panic!("expected blocked plan"),
    };
    assert!(
        reasons
            .iter()
            .any(|reason| matches!(reason, BlockReason::MissingPriority { .. }))
    );
    assert!(reasons.iter().any(|reason| matches!(
        reason,
        BlockReason::Ownership {
            resource,
            owner: Ownership::Ufw
        } if resource == "ufw-user-input"
    )));
    assert!(
        result
            .ownership
            .iter()
            .any(|boundary| boundary.resource == "ufw-user-input"
                && boundary.owner == Ownership::Ufw)
    );
}

#[test]
fn host_rules_do_not_require_dnat_or_conntrack() {
    let mut input = input(CapabilityState::Supported);
    input.backend.capabilities.conntrack = CapabilityState::Unsupported;

    assert_eq!(
        Planner::plan(&input).applicability,
        PlanApplicability::Applicable
    );
}

#[test]
fn default_action_without_rules_is_scoped_or_blocks_when_scope_is_unknown() {
    let mut input = input(CapabilityState::Supported);
    input.policy.rules.clear();
    let plan = Planner::plan(&input);
    assert_eq!(plan.applicability, PlanApplicability::Applicable);
    assert_eq!(plan.operations.len(), 2);
    assert!(plan.operations.iter().all(|operation| matches!(
        operation,
        PlanOperation::SetManagedDefault {
            action: Action::Deny,
            managed_resource: Some(_),
            ..
        }
    )));
    let explanation = plan
        .explanations
        .iter()
        .find(|explanation| explanation.starts_with("managed INPUT default-deny exceptions:"))
        .expect("plan explicitly lists managed default-deny exceptions");
    assert!(explanation.contains("established/related"));
    assert!(explanation.contains("loopback ingress"));
    assert!(explanation.contains("ICMPv6 neighbor discovery/router advertisements"));

    input.backend.observation.resources.clear();
    let plan = Planner::plan(&input);
    assert!(matches!(
        plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(
        plan.unknowns
            .iter()
            .any(|unknown| unknown.contains("default action scope"))
    );
    assert!(plan.operations.is_empty());
}

#[test]
fn native_nftables_docker_plan_requires_prerouting_but_not_docker_user() {
    let mut input = input(CapabilityState::Supported);
    input.policy.default_action = Action::Allow;
    input.policy.rules[0].destination = Selector::Docker("web".into());
    input.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
    input.backend.capabilities.docker_user = CapabilityState::Unsupported;
    input.backend.observation.hooks.extend([
        HookObservation {
            hook: Hook::Forward,
            priority: Some(0),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        },
    ]);
    input.backend.observation.resources = vec![
        ResourceObservation {
            name: "manyfw-input-v4".into(),
            ownership: Ownership::Manyfw,
            path: PacketPath::Input,
            family: AddressFamily::Ipv4,
            hook: Some(Hook::Input),
        },
        ResourceObservation {
            name: "manyfw-input-v6".into(),
            ownership: Ownership::Manyfw,
            path: PacketPath::Input,
            family: AddressFamily::Ipv6,
            hook: Some(Hook::Input),
        },
        ResourceObservation {
            name: "manyfw-forward-v4".into(),
            ownership: Ownership::Manyfw,
            path: PacketPath::Forward,
            family: AddressFamily::Ipv4,
            hook: Some(Hook::Forward),
        },
        ResourceObservation {
            name: "manyfw-forward-v6".into(),
            ownership: Ownership::Manyfw,
            path: PacketPath::Forward,
            family: AddressFamily::Ipv6,
            hook: Some(Hook::Forward),
        },
    ];

    let plan = Planner::plan(&input);
    assert_eq!(plan.applicability, PlanApplicability::Applicable);
    assert_eq!(
        plan.preconditions.required_hooks,
        vec![Hook::Forward, Hook::Prerouting]
    );
    assert_eq!(plan.operations.len(), 3);
    assert!(plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::EnsureRule {
            path: PacketPath::Forward,
            action: Action::Deny,
            ..
        }
    )));
    assert!(plan.operations.iter().all(|operation| {
        operation_scope(operation).is_none_or(|(path, _)| {
            path != PacketPath::Forward
                || operation_managed_resource(operation)
                    .is_some_and(|name| name.starts_with("manyfw-forward-"))
        })
    }));
    assert!(plan.explanations.iter().any(|explanation| {
        explanation.contains("priority -300")
            && explanation.contains("established/related exception")
    }));
}

#[test]
fn docker_nat_forward_allow_is_refused_with_drop_only_diagnostic() {
    let mut input = input(CapabilityState::Supported);
    input.policy.rules[0].destination = Selector::Docker("web".into());
    input.policy.rules[0].action = Action::Allow;
    attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
    let plan = Planner::plan(&input);

    assert!(matches!(
        plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(plan.unknowns.iter().any(|detail| {
        detail.contains("FORWARD allows are unsupported")
            && detail.contains("published-Docker drop rules")
    }));
    assert!(!plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::EnsureRule {
            path: PacketPath::Forward,
            action: Action::Allow,
            ..
        }
    )));
}

#[test]
fn docker_forward_drop_retains_but_does_not_block_on_known_foreign_metadata_limits() {
    let mut input = input(CapabilityState::Supported);
    input.policy.default_action = Action::Allow;
    input.policy.rules[0].destination = Selector::Docker("web".into());
    input.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
    input.backend.observation.limitations = vec![
        IPTABLES_OBSERVATION_METADATA_LIMITATION.into(),
        NFTABLES_OWNERSHIP_LIMITATION.into(),
    ];
    input.backend.observation.hooks.extend([
        HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Forward,
            priority: Some(0),
            present: CapabilityState::Supported,
        },
    ]);

    let plan = Planner::plan(&input);

    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "unknowns: {:?}",
        plan.unknowns
    );
    assert!(
        input
            .backend
            .observation
            .limitations
            .iter()
            .all(|detail| plan.unknowns.contains(detail))
    );
    assert!(plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::EnsureRule {
            path: PacketPath::Forward,
            action: Action::Deny,
            ..
        }
    )));
}

#[test]
fn docker_forward_drop_preserves_only_known_host_route_limitations() {
    let mut input = input(CapabilityState::Supported);
    input.policy.default_action = Action::Allow;
    input.policy.rules[0].destination = Selector::Docker("web".into());
    input.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
    input.backend.observation.hooks.extend([
        HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Forward,
            priority: Some(0),
            present: CapabilityState::Supported,
        },
    ]);
    let mut host = input.observation.host();
    host.routes.completeness = crate::host::Completeness::Partial;
    host.routes.outcome = crate::host::CollectionOutcome::Partial;
    host.routes.limitations = vec![
        crate::host::Limitation::CurrentNamespaceOnly,
        crate::host::Limitation::PolicyRoutingIncomplete,
        crate::host::Limitation::UnsupportedDimension,
    ];
    input.observation =
        crate::snapshot::ObservationSnapshot::compose(input.observation.docker(), host);

    let plan = Planner::plan(&input);

    assert_eq!(plan.applicability, PlanApplicability::Applicable);
    assert!(
        plan.unknowns
            .contains(&FORWARD_DROP_HOST_ROUTES_LIMITATION.into())
    );
    assert!(plan.explanations.iter().any(|explanation| {
        explanation.contains("does not infer packet reachability from incomplete host routes")
    }));

    let mut unclassified = input.clone();
    let mut host = unclassified.observation.host();
    host.routes
        .limitations
        .push(crate::host::Limitation::MalformedSource);
    unclassified.observation =
        crate::snapshot::ObservationSnapshot::compose(unclassified.observation.docker(), host);
    let blocked = Planner::plan(&unclassified);
    assert!(matches!(
        blocked.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(
        blocked
            .unknowns
            .iter()
            .any(|detail| detail == "host routes coverage is incomplete")
    );

    fn mark_partial<T>(observation: &mut crate::host::DimensionObservation<T>) {
        observation.completeness = crate::host::Completeness::Partial;
        observation.outcome = crate::host::CollectionOutcome::Partial;
        observation.limitations = vec![crate::host::Limitation::MalformedSource];
    }
    for dimension in ["interfaces", "addresses", "listeners"] {
        let mut incomplete_host = input.clone();
        let mut host = incomplete_host.observation.host();
        match dimension {
            "interfaces" => mark_partial(&mut host.interfaces),
            "addresses" => mark_partial(&mut host.addresses),
            "listeners" => mark_partial(&mut host.listeners),
            _ => unreachable!(),
        }
        incomplete_host.observation = crate::snapshot::ObservationSnapshot::compose(
            incomplete_host.observation.docker(),
            host,
        );
        assert!(matches!(
            Planner::plan(&incomplete_host).applicability,
            PlanApplicability::Blocked { .. }
        ));
    }
}

#[test]
fn docker_forward_drop_remains_blocked_by_malformed_backend_observation() {
    let mut input = input(CapabilityState::Supported);
    input.policy.default_action = Action::Allow;
    input.policy.rules[0].destination = Selector::Docker("web".into());
    input.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
    input.backend.observation.limitations = vec!["nftables ruleset response was malformed".into()];
    input.backend.observation.hooks.extend([
        HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Forward,
            priority: Some(0),
            present: CapabilityState::Supported,
        },
    ]);

    let plan = Planner::plan(&input);

    assert!(matches!(
        plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(
        plan.unknowns
            .iter()
            .any(|detail| detail == "nftables ruleset response was malformed")
    );
}

#[test]
fn docker_forward_drop_remains_blocked_by_unclassified_observation_limitations() {
    let mut input = input(CapabilityState::Supported);
    input.policy.default_action = Action::Allow;
    input.policy.rules[0].destination = Selector::Docker("web".into());
    input.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
    input.backend.observation.limitations =
        vec!["unclassified nftables observation limitation".into()];
    input.backend.observation.hooks.extend([
        HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Forward,
            priority: Some(0),
            present: CapabilityState::Supported,
        },
    ]);

    let plan = Planner::plan(&input);

    assert!(matches!(
        plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(
        plan.unknowns
            .iter()
            .any(|detail| { detail == "unclassified nftables observation limitation" })
    );
}

#[test]
fn docker_forward_drop_reports_but_does_not_block_on_an_unanalyzable_foreign_rule() {
    let mut input = input(CapabilityState::Supported);
    input.policy.default_action = Action::Allow;
    input.policy.rules[0].destination = Selector::Docker("web".into());
    input.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
    input.backend.observation.hooks.extend([
        HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Forward,
            priority: Some(0),
            present: CapabilityState::Supported,
        },
    ]);
    let mut foreign = observed_drop_rule(AddressFamily::Ipv4, -200);
    foreign.chain = "foreign-forward".into();
    foreign.hook = Hook::Forward;
    foreign.analyzable = false;
    foreign.verdict = ObservedRuleVerdict::Unknown;
    foreign.destination_subnets.clear();
    foreign.destination_ports.clear();
    foreign.protocol = None;
    input.backend.observation.rules.push(foreign);

    let plan = Planner::plan(&input);

    assert_eq!(plan.applicability, PlanApplicability::Applicable);
    assert!(plan.explanations.iter().any(|detail| {
        detail.contains("block rule r1 may overlap")
            && detail.contains("foreign-forward")
            && detail.contains("cannot be fully analyzed")
    }));
}

#[test]
fn docker_forward_drop_is_blocked_by_an_unknown_hook() {
    let mut input = input(CapabilityState::Supported);
    input.policy.default_action = Action::Allow;
    input.policy.rules[0].destination = Selector::Docker("web".into());
    input.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
    input.backend.observation.hooks.extend([
        HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Forward,
            priority: Some(0),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Unknown,
            priority: None,
            present: CapabilityState::Unknown,
        },
    ]);

    let plan = Planner::plan(&input);

    assert!(matches!(
        plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(
        plan.unknowns
            .iter()
            .any(|detail| detail == "backend hook semantics are unknown")
    );
}

#[test]
fn docker_forward_drop_plan_refreshes_ip_without_changing_stable_identity() {
    let mut original = input(CapabilityState::Supported);
    original.policy.rules[0].destination = Selector::Docker("web".into());
    original.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut original, docker::PublicationMechanism::Nat);
    let original_plan = Planner::plan(&original);

    let mut refreshed = original.clone();
    let mut docker_snapshot = refreshed.observation.docker();
    docker_snapshot.containers[0].observed_endpoints[0].container_addresses[0].address =
        "172.18.0.99".parse().unwrap();
    refreshed.observation =
        snapshot::ObservationSnapshot::compose(docker_snapshot, refreshed.observation.host());
    let refreshed_plan = Planner::plan(&refreshed);

    let planned_destination = |plan: &DiagnosticPlan| {
        plan.operations
            .iter()
            .find_map(|operation| match operation {
                PlanOperation::EnsureRule {
                    destination: Selector::Docker(identity),
                    container_targets,
                    path: PacketPath::Forward,
                    ..
                } => Some((identity.clone(), container_targets[0].address)),
                _ => None,
            })
    };
    assert_eq!(
        planned_destination(&original_plan),
        Some(("web".into(), "172.18.0.20".parse().unwrap()))
    );
    assert_eq!(
        planned_destination(&refreshed_plan),
        Some(("web".into(), "172.18.0.99".parse().unwrap()))
    );
    assert_ne!(
        original_plan.preconditions.input_fingerprint,
        refreshed_plan.preconditions.input_fingerprint,
        "an observed container address change invalidates the reviewed plan"
    );
}

#[test]
fn docker_forward_drop_can_create_the_first_owned_forward_chain() {
    let mut input = input(CapabilityState::Supported);
    input.policy.rules[0].destination = Selector::Docker("web".into());
    input.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
    input.backend.observation.hooks.extend([
        HookObservation {
            hook: Hook::Forward,
            priority: Some(-300),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        },
    ]);
    input.backend.observation.resources.retain(|resource| {
        !(resource.path == PacketPath::Forward && resource.ownership == Ownership::Manyfw)
    });
    input
        .backend
        .observation
        .resources
        .push(ResourceObservation {
            name: "foreign/forward".into(),
            ownership: Ownership::Unknown,
            path: PacketPath::Forward,
            family: AddressFamily::Ipv4,
            hook: Some(Hook::Forward),
        });

    let plan = Planner::plan(&input);

    assert_eq!(plan.applicability, PlanApplicability::Applicable);
    assert!(plan.ownership.iter().any(|boundary| {
        boundary.resource == "manyfw-forward-v4" && boundary.owner == Ownership::Manyfw
    }));
    assert!(plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::EnsureRule {
            path: PacketPath::Forward,
            action: Action::Deny,
            managed_resource: Some(name),
            ..
        } if name == "manyfw-forward-v4"
    )));
    assert!(
        crate::transaction::TransactionPlan::from_diagnostic_plan(
            &plan,
            "mfw-test-forward-plan".into(),
            "nft:inet:input".into(),
            "test-fingerprint".into(),
            60,
        )
        .is_ok(),
        "an applicable plan must bind its operation to the owned resource"
    );
}

#[test]
fn docker_forward_drop_without_an_owned_input_scope_is_blocked_before_conversion() {
    let mut input = input(CapabilityState::Supported);
    input.policy.default_action = Action::Allow;
    input.policy.rules[0].destination = Selector::Docker("web".into());
    input.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
    input.backend.observation.hooks.extend([
        HookObservation {
            hook: Hook::Forward,
            priority: Some(-300),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        },
    ]);
    input
        .backend
        .observation
        .resources
        .retain(|resource| resource.path == PacketPath::Forward);

    let plan = Planner::plan(&input);

    assert!(matches!(
        plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(
        plan.unknowns
            .iter()
            .any(|detail| { detail.contains("owner-bound INPUT Allow scope for Ipv4") }),
        "unknowns: {:?}",
        plan.unknowns
    );
    assert!(
        crate::transaction::TransactionPlan::from_diagnostic_plan(
            &plan,
            "mfw-test-forward-plan".into(),
            "nft:inet:input".into(),
            "test-fingerprint".into(),
            60,
        )
        .is_err(),
        "a plan without an owner-bound INPUT default must not reach transaction conversion"
    );

    let mut partial_input = self::input(CapabilityState::Supported);
    partial_input.policy.default_action = Action::Allow;
    partial_input.policy.rules[0].destination = Selector::Docker("web".into());
    partial_input.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut partial_input, docker::PublicationMechanism::Nat);
    partial_input.backend.observation.hooks.extend([
        HookObservation {
            hook: Hook::Forward,
            priority: Some(-300),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        },
    ]);
    partial_input
        .backend
        .observation
        .resources
        .retain(|resource| {
            resource.path == PacketPath::Forward
                || (resource.path == PacketPath::Input && resource.family == AddressFamily::Ipv4)
        });

    let partial_plan = Planner::plan(&partial_input);

    assert!(matches!(
        partial_plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(
        partial_plan
            .unknowns
            .iter()
            .any(|detail| { detail.contains("owner-bound INPUT Allow scope for Ipv6") })
    );
    assert!(
        crate::transaction::TransactionPlan::from_diagnostic_plan(
            &partial_plan,
            "mfw-test-forward-plan".into(),
            "nft:inet:input".into(),
            "test-fingerprint".into(),
            60,
        )
        .is_err(),
        "partial-family INPUT ownership must block before transaction conversion"
    );

    let mut conflicting_input = self::input(CapabilityState::Supported);
    conflicting_input.policy.default_action = Action::Allow;
    conflicting_input.policy.rules[0].destination = Selector::Docker("web".into());
    conflicting_input.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut conflicting_input, docker::PublicationMechanism::Nat);
    conflicting_input.backend.observation.hooks.extend([
        HookObservation {
            hook: Hook::Forward,
            priority: Some(-300),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        },
    ]);
    let mut duplicate = conflicting_input
        .backend
        .observation
        .resources
        .iter()
        .find(|resource| {
            resource.path == PacketPath::Input && resource.family == AddressFamily::Ipv4
        })
        .expect("IPv4 INPUT resource")
        .clone();
    duplicate.ownership = Ownership::Unknown;
    conflicting_input
        .backend
        .observation
        .resources
        .push(duplicate);

    let conflicting_plan = Planner::plan(&conflicting_input);

    assert!(matches!(
        conflicting_plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(
        conflicting_plan
            .unknowns
            .iter()
            .any(|detail| { detail.contains("owner-bound INPUT Allow scope for Ipv4") })
    );
}

#[test]
fn docker_forward_drop_accepts_one_shared_owned_input_chain_across_families() {
    let mut input = input(CapabilityState::Supported);
    input.policy.default_action = Action::Allow;
    input.policy.rules[0].destination = Selector::Docker("web".into());
    input.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
    input.backend.observation.hooks.extend([
        HookObservation {
            hook: Hook::Forward,
            priority: Some(-300),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        },
    ]);
    for resource in &mut input.backend.observation.resources {
        if resource.path == PacketPath::Input {
            resource.name = "manyfw/input".into();
        }
    }

    let plan = Planner::plan(&input);

    assert_eq!(plan.applicability, PlanApplicability::Applicable);
    let input_defaults = plan
        .operations
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::SetManagedDefault {
                action: Action::Allow,
                path: PacketPath::Input,
                family,
                managed_resource: Some(resource),
            } => Some((*family, resource.as_str())),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        input_defaults,
        BTreeSet::from([
            (AddressFamily::Ipv4, "manyfw/input"),
            (AddressFamily::Ipv6, "manyfw/input"),
        ])
    );

    let mut ambiguous = input;
    ambiguous
        .backend
        .observation
        .resources
        .push(ResourceObservation {
            name: "manyfw/input".into(),
            ownership: Ownership::Unknown,
            path: PacketPath::Input,
            family: AddressFamily::Ipv4,
            hook: Some(Hook::Input),
        });
    let ambiguous_plan = Planner::plan(&ambiguous);
    assert!(matches!(
        ambiguous_plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(
        ambiguous_plan
            .unknowns
            .iter()
            .any(|detail| { detail.contains("owner-bound INPUT Allow scope for Ipv4") })
    );
}

#[test]
fn docker_forward_drop_rejects_ambiguous_input_ownership_within_a_family() {
    let mut input = input(CapabilityState::Supported);
    input.policy.default_action = Action::Allow;
    input.policy.rules[0].destination = Selector::Docker("web".into());
    input.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
    input.backend.observation.hooks.extend([
        HookObservation {
            hook: Hook::Forward,
            priority: Some(-300),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        },
    ]);
    input
        .backend
        .observation
        .resources
        .push(ResourceObservation {
            name: "manyfw-input-v4".into(),
            ownership: Ownership::Unknown,
            path: PacketPath::Input,
            family: AddressFamily::Ipv4,
            hook: Some(Hook::Input),
        });

    let plan = Planner::plan(&input);

    assert!(matches!(
        plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(
        plan.unknowns
            .iter()
            .any(|detail| { detail.contains("owner-bound INPUT Allow scope for Ipv4") })
    );
}

#[test]
fn unknown_docker_firewall_mode_is_reported_without_blocking_on_mode_alone() {
    let input = planner_golden_input("docker-unknown-firewall-mode");
    let plan = Planner::plan(&input);
    assert_eq!(plan.applicability, PlanApplicability::Applicable);
    assert!(plan.explanations.iter().any(|explanation| {
        explanation.contains("Docker firewall mode is unknown")
            && explanation.contains("DOCKER-USER availability are not inferred")
    }));
}

#[test]
fn planner_explains_each_distinct_docker_publication_path() {
    let mut input = planner_golden_input("docker-native-nftables");
    let mut docker = input.observation.docker();
    docker.containers[0]
        .observed_endpoints
        .push(planner_endpoint(
            docker::IpFamily::Ipv4,
            docker::PublicationMechanism::UserlandProxy,
            "192.0.2.20",
            18081,
            8081,
            "172.18.0.20",
        ));
    input.observation = snapshot::ObservationSnapshot::compose(docker, input.observation.host());

    let plan = Planner::plan(&input);
    assert!(plan.explanations.iter().any(|line| {
        line.contains("Docker destination web")
            && line.contains("published NAT path is DNAT then FORWARD")
    }));
    assert!(plan.explanations.iter().any(|line| {
        line.contains("Docker destination web")
            && line.contains("userland-proxy traffic traverses INPUT")
    }));
}

#[test]
fn docker_plan_without_prerouting_is_blocked_without_fallback() {
    let mut input = input(CapabilityState::Supported);
    input.policy.rules[0].destination = Selector::Docker("web".into());
    input.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
    input
        .backend
        .observation
        .hooks
        .retain(|hook| hook.hook != Hook::Prerouting);

    let plan = Planner::plan(&input);
    assert!(matches!(
        plan.applicability,
        PlanApplicability::Blocked { ref reasons }
            if reasons.iter().any(|reason| matches!(
                reason,
                BlockReason::MissingHook { hook: Hook::Prerouting }
            ))
    ));
    assert!(
        !plan
            .explanations
            .iter()
            .any(|line| { line.contains("independent ManyFW-owned insertion point") })
    );
}

#[test]
fn docker_forward_drop_accepts_verified_nat_on_custom_bridge_networks() {
    let mut input = input(CapabilityState::Supported);
    input.policy.rules[0].destination = Selector::Docker("web".into());
    input.policy.rules[0].action = Action::Deny;
    attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
    let mut docker_observation = input.observation.docker();
    docker_observation.containers[0].observed_endpoints[0].network_mode =
        docker::NetworkMode::Custom("issue51-test-bridge".into());
    input.observation =
        crate::snapshot::ObservationSnapshot::compose(docker_observation, input.observation.host());
    input.backend.observation.backend = BackendKind::Iptables;
    input.backend.observation.mode = BackendMode::IptablesDocker;
    input.backend.capabilities.backend = BackendKind::Iptables;
    input.backend.capabilities.mode = BackendMode::IptablesDocker;
    input.backend.observation.hooks.extend([
        HookObservation {
            hook: Hook::Forward,
            priority: Some(0),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        },
    ]);
    input.backend.observation.resources.extend([
        ResourceObservation {
            name: "manyfw-forward-v4".into(),
            ownership: Ownership::Manyfw,
            path: PacketPath::Forward,
            family: AddressFamily::Ipv4,
            hook: Some(Hook::Forward),
        },
        ResourceObservation {
            name: "manyfw-forward-v6".into(),
            ownership: Ownership::Manyfw,
            path: PacketPath::Forward,
            family: AddressFamily::Ipv6,
            hook: Some(Hook::Forward),
        },
        ResourceObservation {
            name: "DOCKER-USER".into(),
            ownership: Ownership::Docker,
            path: PacketPath::Forward,
            family: AddressFamily::Ipv4,
            hook: Some(Hook::Forward),
        },
        ResourceObservation {
            name: "DOCKER-USER".into(),
            ownership: Ownership::Docker,
            path: PacketPath::Forward,
            family: AddressFamily::Ipv6,
            hook: Some(Hook::Forward),
        },
    ]);

    let plan = Planner::plan(&input);
    assert_eq!(plan.applicability, PlanApplicability::Applicable);
    assert!(plan.ownership.iter().any(|boundary| {
        boundary.resource == "DOCKER-USER" && boundary.owner == Ownership::Docker
    }));
    assert!(
        plan.operations
            .iter()
            .any(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
    );
}

#[test]
fn planner_scenarios_match_versioned_golden_artifacts() {
    for name in [
        "host-only",
        "nft-runtime-missing-nf-tables",
        "nft-runtime-missing-binary",
        "nft-runtime-old",
        "docker-iptables",
        "docker-iptables-without-docker-user",
        "docker-native-nftables",
        "docker-unknown-firewall-mode",
        "docker-userland-proxy",
        "mixed-managers",
        "conflicting-hook-priorities",
        "unknown-capability",
        "foreign-drop-v4-before",
        "foreign-drop-v4-after",
        "foreign-drop-v6",
        "foreign-drop-possible",
        "foreign-drop-redundant",
    ] {
        let input = planner_golden_input(name);
        let plan = Planner::plan(&input);
        match name {
            "host-only"
            | "docker-iptables"
            | "docker-iptables-without-docker-user"
            | "docker-native-nftables"
            | "docker-unknown-firewall-mode"
            | "docker-userland-proxy"
            | "foreign-drop-redundant" => {
                assert_eq!(plan.applicability, PlanApplicability::Applicable);
            }
            "mixed-managers"
            | "conflicting-hook-priorities"
            | "unknown-capability"
            | "nft-runtime-missing-nf-tables"
            | "nft-runtime-missing-binary"
            | "nft-runtime-old" => {
                assert!(matches!(
                    plan.applicability,
                    PlanApplicability::Blocked { .. }
                ));
            }
            "foreign-drop-v4-before"
            | "foreign-drop-v4-after"
            | "foreign-drop-v6"
            | "foreign-drop-possible" => {
                assert!(matches!(
                    plan.applicability,
                    PlanApplicability::Blocked { .. }
                ));
            }
            _ => unreachable!("scenario list is exhaustive"),
        }
        if name == "docker-native-nftables" {
            assert!(plan.operations.iter().any(|operation| matches!(
                    operation,
                    PlanOperation::EnsureRule {
                        path: PacketPath::Forward,
                        family: AddressFamily::Ipv4,
                        requires_dnat_original_destination: false,
                        requires_conntrack: true,
                        host_port: Some(18080),
                        host_address,
                        container_port: Some(8080),
                        publication: Some(docker::PublicationMechanism::Nat),
                        container_targets,
                        ..
                    } if host_address.as_ref().is_some_and(|address| address.to_string() == "192.0.2.20")
                        && container_targets.iter().any(|target| target.address.to_string() == "172.18.0.20")
                        && container_targets.iter().all(|target| target.address.is_ipv4())
                )));
        }
        if name == "host-only" {
            assert!(plan.operations.iter().any(|operation| matches!(
                operation,
                PlanOperation::EnsureRule {
                    source_interfaces,
                    ..
                } if source_interfaces == &[InterfaceSelector::Exact("eth0".into())]
            )));
        }
        if name == "docker-userland-proxy" {
            assert!(plan.operations.iter().any(|operation| matches!(
                    operation,
                    PlanOperation::EnsureRule {
                        path: PacketPath::Input,
                        family: AddressFamily::Ipv4,
                        requires_dnat_original_destination: false,
                        requires_conntrack: false,
                        host_port: Some(18080),
                        host_address,
                        container_port: Some(8080),
                        publication: Some(docker::PublicationMechanism::UserlandProxy),
                        ..
                    } if host_address.as_ref().is_some_and(|address| address.to_string() == "192.0.2.20")
                )));
        }
        if name == "docker-iptables" {
            assert!(plan.explanations.iter().any(|line| {
                line.contains("iptables")
                    && line.contains("DNAT then FORWARD")
                    && line.contains("DOCKER-USER")
            }));
        } else if name == "docker-native-nftables" {
            assert!(plan.explanations.iter().any(|line| {
                line.contains("native nftables")
                    && line.contains("DNAT then FORWARD")
                    && line.contains("DOCKER-USER is absent")
            }));
        } else if name == "docker-unknown-firewall-mode" {
            assert!(plan.explanations.iter().any(|line| {
                line.contains("Docker firewall mode is unknown")
                    && line.contains("DOCKER-USER availability are not inferred")
            }));
        }
        let actual = serde_json::to_string_pretty(&plan).unwrap() + "\n";
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/planner")
            .join(format!("{name}.json"));
        if std::env::var_os("UPDATE_PLANNER_GOLDENS").is_some() {
            std::fs::write(path, &actual).expect("write planner golden");
            continue;
        }
        let expected = match name {
            "host-only" => include_str!("../../tests/golden/planner/host-only.json"),
            "nft-runtime-missing-nf-tables" => {
                include_str!("../../tests/golden/planner/nft-runtime-missing-nf-tables.json")
            }
            "nft-runtime-missing-binary" => {
                include_str!("../../tests/golden/planner/nft-runtime-missing-binary.json")
            }
            "nft-runtime-old" => include_str!("../../tests/golden/planner/nft-runtime-old.json"),
            "docker-iptables" => {
                include_str!("../../tests/golden/planner/docker-iptables.json")
            }
            "docker-iptables-without-docker-user" => {
                include_str!("../../tests/golden/planner/docker-iptables-without-docker-user.json")
            }
            "docker-native-nftables" => {
                include_str!("../../tests/golden/planner/docker-native-nftables.json")
            }
            "docker-unknown-firewall-mode" => {
                include_str!("../../tests/golden/planner/docker-unknown-firewall-mode.json")
            }
            "docker-userland-proxy" => {
                include_str!("../../tests/golden/planner/docker-userland-proxy.json")
            }
            "mixed-managers" => {
                include_str!("../../tests/golden/planner/mixed-managers.json")
            }
            "conflicting-hook-priorities" => {
                include_str!("../../tests/golden/planner/conflicting-hook-priorities.json")
            }
            "unknown-capability" => {
                include_str!("../../tests/golden/planner/unknown-capability.json")
            }
            "foreign-drop-v4-before" => {
                include_str!("../../tests/golden/planner/foreign-drop-v4-before.json")
            }
            "foreign-drop-v4-after" => {
                include_str!("../../tests/golden/planner/foreign-drop-v4-after.json")
            }
            "foreign-drop-v6" => {
                include_str!("../../tests/golden/planner/foreign-drop-v6.json")
            }
            "foreign-drop-possible" => {
                include_str!("../../tests/golden/planner/foreign-drop-possible.json")
            }
            "foreign-drop-redundant" => {
                include_str!("../../tests/golden/planner/foreign-drop-redundant.json")
            }
            _ => unreachable!("scenario list is exhaustive"),
        };
        assert_eq!(actual, expected, "planner golden changed: {name}");
    }
}

#[test]
fn plan_is_read_only_with_respect_to_input_fixture() {
    let input = input(CapabilityState::Supported);
    let before = input.clone();
    let _ = Planner::plan(&input);
    assert_eq!(input, before);
}
