use super::*;
use crate::{
    Action, InterfaceSelector, NormalizedPolicy, PortScope, Protocol, Rule, Selector, Zone,
};
use crate::{docker, host, snapshot};
use std::collections::BTreeMap;

fn snapshot() -> snapshot::ObservationSnapshot {
    crate::fixtures::empty_snapshot()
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
        nat: Vec::new(),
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
        ruleset: None,
        limitations: Vec::new(),
    };
    let capabilities = crate::fixtures::capabilities(capability);
    PlannerInput {
        policy,
        observation: snapshot(),
        backend: BackendCapabilityObservation {
            observation,
            capabilities,
            family_limitations: BTreeMap::new(),
            nft_runtime: Some(crate::fixtures::healthy_nft_runtime()),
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
    // Before and after ManyFW's chain, before the srcnat priority 100.
    for priority in [-400, 50] {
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
fn flat_source_match_after_srcnat_is_never_proof_of_a_difference() {
    // Issue #55: a flat observation does not show source translations. After
    // the srcnat priority an INPUT chain may see a translated source, so its
    // source match proves neither a difference nor, partly, an overlap.
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy.zones.get_mut("lan").unwrap().subnets = vec!["192.0.2.0/24".parse().unwrap()];
    for (foreign_source, before) in [("192.0.2.128/25", 100), ("198.51.100.0/24", 100)] {
        let mut foreign = observed_drop_rule(AddressFamily::Ipv4, before);
        foreign.source_subnets = vec![foreign_source.parse().unwrap()];
        foreign.priority = Some(1000);
        fixture.backend.observation.rules = vec![foreign];
        let plan = Planner::plan(&fixture);
        assert!(
            plan.operations.iter().any(|operation| matches!(
                operation,
                PlanOperation::Diagnostic { code, detail }
                    if code == "foreign_drop_possible_conflict" && detail.contains("priority 1000")
            )),
            "{foreign_source}: {:#?}",
            plan.operations
        );
    }
    // At the srcnat priority itself the order is unspecified: still no
    // proof of a difference.
    let mut foreign = observed_drop_rule(AddressFamily::Ipv4, 100);
    foreign.source_subnets = vec!["198.51.100.0/24".parse().unwrap()];
    fixture.backend.observation.rules = vec![foreign.clone()];
    assert!(matches!(
        Planner::plan(&fixture).applicability,
        PlanApplicability::Blocked { .. }
    ));
    // Before srcnat the comparison stays exact: disjoint, no refusal.
    foreign.priority = Some(50);
    fixture.backend.observation.rules = vec![foreign];
    assert_eq!(
        Planner::plan(&fixture).applicability,
        PlanApplicability::Applicable
    );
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
        let mut foreign = observed_drop_rule(family, 50);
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
fn postrouting_drop_is_relevant_to_forward_and_locally_generated_input_allows() {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy.zones.get_mut("lan").unwrap().subnets = vec!["192.0.2.0/24".parse().unwrap()];
    let mut foreign = observed_drop_rule(AddressFamily::Ipv4, 100);
    foreign.hook = Hook::Postrouting;
    fixture.backend.observation.rules = vec![foreign.clone()];
    // Without the local routing table this host's sources are unknown:
    // every allowed source may be local.
    assert!(matches!(
        Planner::plan(&fixture).applicability,
        PlanApplicability::Blocked { .. }
    ));
    // The local table holds only loopback: no address of this host is an
    // allowed source, so no allowed traffic is locally generated and the
    // POSTROUTING drop is off its path.
    let mut host = fixture.observation.host();
    host.routes.records.push(crate::host::NetworkRoute {
        family: crate::host::IpFamily::Ipv4,
        destination: "127.0.0.0".parse().unwrap(),
        prefix_length: 8,
        gateway: None,
        interface_index: None,
        interface_name: Some("lo".into()),
        table: Some(255),
        metric: None,
        route_type: crate::host::RouteType::Local,
    });
    // Non-local bind is off for both families.
    host.nonlocal_bind = nonlocal_bind("0", "0");
    fixture.observation =
        snapshot::ObservationSnapshot::compose(fixture.observation.docker(), host.clone());
    assert_eq!(
        Planner::plan(&fixture).applicability,
        PlanApplicability::Applicable
    );
    // Issue #63: the planner applies Apply's per-family rule. With IPv4
    // non-local bind on, or the sysctl not observed (an older snapshot), the
    // IPv4 local sources are unknown: the drop is back on the path, and the
    // refusal and the plan's unknowns say why. IPv6 does not bound IPv4.
    for (bind, expected) in [
        (
            nonlocal_bind("1", "0"),
            "/proc/sys/net/ipv4/ip_nonlocal_bind is 1",
        ),
        (
            crate::host::NonlocalBindObservation::default(),
            "/proc/sys/net/ipv4/ip_nonlocal_bind was not observed",
        ),
    ] {
        let mut unknown = fixture.clone();
        let mut host = host.clone();
        host.nonlocal_bind = bind;
        unknown.observation =
            snapshot::ObservationSnapshot::compose(unknown.observation.docker(), host);
        let plan = Planner::plan(&unknown);
        let PlanApplicability::Blocked { reasons } = &plan.applicability else {
            panic!("{:?}", plan.applicability);
        };
        assert!(
            reasons.iter().any(|reason| matches!(
                reason,
                BlockReason::Unknown { detail } if detail.contains(&format!(
                    "this host's IPv4 local sources are unknown: {expected}"
                ))
            )),
            "{reasons:?}"
        );
        assert!(
            plan.unknowns.iter().any(|detail| detail
                .starts_with("plan-time IPv4 local sources are unknown: ")
                && detail.contains(expected)),
            "{:?}",
            plan.unknowns
        );
    }
    let mut ipv6_only = fixture.clone();
    let mut ipv6_host = host.clone();
    ipv6_host.nonlocal_bind = nonlocal_bind("0", "1");
    ipv6_only.observation =
        snapshot::ObservationSnapshot::compose(ipv6_only.observation.docker(), ipv6_host);
    let plan = Planner::plan(&ipv6_only);
    assert_eq!(plan.applicability, PlanApplicability::Applicable);
    // No planned allow is IPv6, so no unknown is reported for it.
    assert!(
        !plan
            .unknowns
            .iter()
            .any(|detail| detail.contains("local sources")),
        "{:?}",
        plan.unknowns
    );
    // This host holds an allowed source address.
    let mut host = fixture.observation.host();
    host.addresses.records.push(crate::host::InterfaceAddress {
        interface_index: None,
        interface_name: None,
        address: "192.0.2.10".parse().unwrap(),
        prefix_length: Some(24),
        scope: crate::host::AddressScope::Global,
    });
    fixture.observation =
        snapshot::ObservationSnapshot::compose(fixture.observation.docker(), host);

    // Issue #55 limit 2: locally generated traffic crosses POSTROUTING before
    // it is looped back to INPUT, so the drop may defeat the INPUT allow.
    let input_plan = Planner::plan(&fixture);
    assert!(matches!(
        input_plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(input_plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::Diagnostic { code, detail }
            if code == "foreign_drop_possible_conflict" && detail.contains("hook Postrouting")
    )));
    // A flat observation hides source translations, and a POSTROUTING chain
    // may run before one: its source match never proves a difference.
    let mut other_source = foreign.clone();
    other_source.source_subnets = vec!["198.51.100.0/24".parse().unwrap()];
    fixture.backend.observation.rules = vec![other_source];
    assert!(matches!(
        Planner::plan(&fixture).applicability,
        PlanApplicability::Blocked { .. }
    ));
    // Another protocol is never translated: that drop is off the path.
    let mut other_protocol = foreign.clone();
    other_protocol.protocol = Some(Protocol::Udp);
    fixture.backend.observation.rules = vec![other_protocol];
    assert_eq!(
        Planner::plan(&fixture).applicability,
        PlanApplicability::Applicable
    );

    let mut operations = input_plan.operations;
    let forward_allow = operations
        .iter_mut()
        .find(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
        .unwrap();
    if let PlanOperation::EnsureRule { path, .. } = forward_allow {
        *path = PacketPath::Forward;
    }
    // Before srcnat a POSTROUTING chain sees the source FORWARD saw.
    let mut before_srcnat = foreign.clone();
    before_srcnat.priority = Some(50);
    let conflicts = analyze_foreign_rules(&operations, &[before_srcnat]);
    assert_eq!(conflicts.blocking.len(), 1);
    assert_eq!(conflicts.blocking[0].code, "foreign_drop_conflict");
    assert!(conflicts.blocking[0].detail.contains("hook Postrouting"));
    // From srcnat on it may see a translated one: still refused, possibly.
    let conflicts = analyze_foreign_rules(&operations, &[foreign]);
    assert_eq!(conflicts.blocking.len(), 1);
    assert_eq!(conflicts.blocking[0].code, "foreign_drop_possible_conflict");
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
fn foreign_interface_prefixes_may_conflict_with_an_exact_interface_allow() {
    let fixture = input(CapabilityState::Supported);
    let operations = Planner::plan(&fixture).operations;
    for (table, interface) in [("filter", "eth*"), ("iptables-legacy/filter", "eth+")] {
        let mut foreign = observed_drop_rule(AddressFamily::Ipv4, 0);
        foreign.table = table.into();
        foreign.source_subnets.clear();
        foreign.input_interfaces = vec![interface.into()];
        let conflicts = analyze_foreign_rules(&operations, &[foreign]);
        assert_eq!(conflicts.blocking.len(), 1, "{interface}");
        assert_eq!(conflicts.blocking[0].code, "foreign_drop_possible_conflict");
    }
}

#[test]
fn foreign_forward_policy_drop_conflicts_with_allows_but_does_not_make_denies_redundant() {
    let fixture = input(CapabilityState::Supported);
    let mut operations = Planner::plan(&fixture).operations;
    for operation in &mut operations {
        if let PlanOperation::EnsureRule { path, .. } = operation {
            *path = PacketPath::Forward;
        }
    }
    let policies =
        [("filter", Some(0)), ("iptables-legacy/filter", None)].map(|(table, priority)| {
            let mut foreign = observed_drop_rule(AddressFamily::Ipv4, 0);
            foreign.table = table.into();
            foreign.chain = "FORWARD".into();
            foreign.hook = Hook::Forward;
            foreign.priority = priority;
            foreign.handle = None;
            foreign.verdict = ObservedRuleVerdict::PolicyDrop;
            foreign.source_subnets.clear();
            foreign.protocol = None;
            foreign.destination_ports.clear();
            foreign.input_interfaces.clear();
            foreign
        });
    let allows = analyze_foreign_rules(&operations, &policies);
    assert_eq!(allows.blocking.len(), 2);
    assert!(
        allows
            .blocking
            .iter()
            .all(|conflict| conflict.code == "foreign_drop_conflict")
    );

    for operation in &mut operations {
        if let PlanOperation::EnsureRule { action, .. } = operation {
            *action = Action::Deny;
        }
    }
    let denies = analyze_foreign_rules(&operations, &policies);
    assert!(denies.blocking.is_empty());
    assert_eq!(denies.informational.len(), 2);
    assert!(
        denies
            .informational
            .iter()
            .all(|info| info.contains("may overlap") && !info.contains("redundant"))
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
            ruleset: None,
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
            ruleset: None,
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

fn docker_forward_drop_input() -> PlannerInput {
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
}

#[test]
fn docker_forward_drop_without_any_input_scope_is_blocked_before_conversion() {
    let mut input = docker_forward_drop_input();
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
}

#[test]
fn docker_forward_drop_with_only_ipv4_input_scope_is_blocked_before_conversion() {
    let mut partial_input = docker_forward_drop_input();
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
}

#[test]
fn docker_forward_drop_with_conflicting_ipv4_input_ownership_is_blocked() {
    let mut conflicting_input = docker_forward_drop_input();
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
        crate::test_support::assert_golden("planner", name, &actual);
    }
}

#[test]
fn plan_is_read_only_with_respect_to_input_fixture() {
    let input = input(CapabilityState::Supported);
    let before = input.clone();
    let _ = Planner::plan(&input);
    assert_eq!(input, before);
}

/// A plain Ubuntu 24.04 host's routes as the rtnetlink reader maps them (see
/// `the_general_route_reader_reads_real_dumps_completely` in manyfw-linux):
/// complete, every type classified.
fn real_host_routes() -> Vec<crate::host::NetworkRoute> {
    use crate::host::{IpFamily, NetworkRoute, RouteType};
    let route = |destination: &str,
                 prefix_length: u8,
                 gateway: Option<&str>,
                 table: u32,
                 metric: Option<u32>,
                 route_type: RouteType| {
        let destination: std::net::IpAddr = destination.parse().unwrap();
        NetworkRoute {
            family: if destination.is_ipv4() {
                IpFamily::Ipv4
            } else {
                IpFamily::Ipv6
            },
            destination,
            prefix_length,
            gateway: gateway.map(|value| value.parse().unwrap()),
            interface_index: Some(2),
            interface_name: Some("enp0s2".into()),
            table: Some(table),
            metric,
            route_type,
        }
    };
    vec![
        route(
            "0.0.0.0",
            0,
            Some("10.0.2.2"),
            254,
            Some(100),
            RouteType::Unicast,
        ),
        route("10.0.2.0", 24, None, 254, Some(100), RouteType::Unicast),
        route("172.17.0.0", 16, None, 254, None, RouteType::Unicast),
        route("10.0.2.15", 32, None, 255, None, RouteType::Local),
        route("10.0.2.255", 32, None, 255, None, RouteType::Broadcast),
        route("127.0.0.0", 8, None, 255, None, RouteType::Local),
        route("fec0::", 64, None, 254, Some(100), RouteType::Unicast),
        route("::", 0, Some("fe80::2"), 254, Some(100), RouteType::Unicast),
        route("::1", 128, None, 255, Some(0), RouteType::Local),
        route("fec0::", 128, None, 255, Some(0), RouteType::Anycast),
        route("ff00::", 8, None, 255, Some(256), RouteType::Multicast),
    ]
}

#[test]
fn complete_real_host_routes_give_the_plan_a_route_free_host_gives() {
    // The planner decides nothing from route records beyond their
    // completeness and, for the local-origin path, which prefixes are local:
    // a real host's complete routes change no decision.
    let baseline = input(CapabilityState::Supported);
    let mut real = baseline.clone();
    let mut host = real.observation.host();
    host.routes = crate::fixtures::host_dimension(real_host_routes());
    host.nonlocal_bind = nonlocal_bind("0", "0");
    real.observation =
        crate::snapshot::ObservationSnapshot::compose(real.observation.docker(), host);
    let (expected, plan) = (Planner::plan(&baseline), Planner::plan(&real));
    assert_eq!(plan.applicability, PlanApplicability::Applicable);
    assert_eq!(plan.applicability, expected.applicability);
    assert_eq!(plan.operations, expected.operations);
    // The real host's local sources are known; the route-free host has no
    // local table and no non-local bind observation, so its plan names both
    // families as unknown (issue #63).
    assert!(plan.unknowns.is_empty(), "{:?}", plan.unknowns);
    assert_eq!(
        expected
            .unknowns
            .iter()
            .map(|detail| detail.split(':').next().unwrap())
            .collect::<Vec<_>>(),
        [
            "plan-time IPv4 local sources are unknown",
            "plan-time IPv6 local sources are unknown"
        ]
    );

    // The same routes with one the reader cannot represent (a multipath
    // route marks the dimension partial): the plan is blocked, as before.
    let mut partial = real.clone();
    let mut host = partial.observation.host();
    host.routes.completeness = crate::host::Completeness::Partial;
    host.routes.outcome = crate::host::CollectionOutcome::Partial;
    host.routes.limitations = vec![
        crate::host::Limitation::CurrentNamespaceOnly,
        crate::host::Limitation::PolicyRoutingIncomplete,
        crate::host::Limitation::UnsupportedDimension,
    ];
    partial.observation =
        crate::snapshot::ObservationSnapshot::compose(partial.observation.docker(), host);
    let blocked = Planner::plan(&partial);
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
}

#[test]
fn plan_time_local_sources_follow_apply_per_family() {
    use crate::host::{IpFamily, NetworkRoute, RouteType};
    let route = |destination: &str, prefix_length: u8, route_type: RouteType| {
        let address: std::net::IpAddr = destination.parse().unwrap();
        NetworkRoute {
            family: if address.is_ipv4() {
                IpFamily::Ipv4
            } else {
                IpFamily::Ipv6
            },
            destination: address,
            prefix_length,
            gateway: None,
            interface_index: None,
            interface_name: None,
            table: Some(255),
            metric: None,
            route_type,
        }
    };
    let networks = |values: &[&str]| {
        values
            .iter()
            .map(|value| value.parse().unwrap())
            .collect::<Vec<ipnet::IpNet>>()
    };
    let mut host = crate::fixtures::host_observation();
    host.addresses.records.push(crate::host::InterfaceAddress {
        interface_index: None,
        interface_name: None,
        address: "::1".parse().unwrap(),
        prefix_length: Some(128),
        scope: crate::host::AddressScope::Host,
    });
    host.routes.records = vec![
        route("fd00::", 128, RouteType::Anycast),
        route("ff00::", 8, RouteType::Multicast),
        route("2001:db8::", 64, RouteType::Other),
        route("2001:db8:1::", 64, RouteType::Throw),
    ];
    host.nonlocal_bind = nonlocal_bind("0", "0");
    // Local-table evidence is per family, as at Apply: only IPv6 has it.
    let sources = super::plan_local_sources(&host, None);
    assert_eq!(
        sources.networks,
        networks(&["::1/128", "2001:db8::/64", "fd00::/128"])
    );
    assert_eq!(
        sources.unknown,
        vec![(
            AddressFamily::Ipv4,
            "the host routes show no local table".to_owned()
        )]
    );
    host.routes
        .records
        .push(route("127.0.0.0", 8, RouteType::Local));
    let sources = super::plan_local_sources(&host, None);
    assert!(sources.unknown.is_empty(), "{:?}", sources.unknown);
    assert!(sources.networks.contains(&"127.0.0.0/8".parse().unwrap()));
    // Non-local bind on, unreadable or not observed: that family unknown.
    for (bind, unknown) in [
        (nonlocal_bind("1", "0"), vec![AddressFamily::Ipv4]),
        (nonlocal_bind("0", "2"), vec![AddressFamily::Ipv6]),
        (
            crate::host::NonlocalBindObservation::default(),
            vec![AddressFamily::Ipv4, AddressFamily::Ipv6],
        ),
    ] {
        let mut host = host.clone();
        host.nonlocal_bind = bind;
        let sources = super::plan_local_sources(&host, None);
        assert_eq!(
            sources
                .unknown
                .iter()
                .map(|(family, _)| *family)
                .collect::<Vec<_>>(),
            unknown
        );
        // An unknown family contributes no networks.
        for family in unknown {
            assert!(
                !sources
                    .networks
                    .iter()
                    .any(|network| network.addr().is_ipv4() == (family == AddressFamily::Ipv4))
            );
        }
    }
    // Incomplete routes: both families unknown, saying why.
    let mut partial = host.clone();
    partial.routes.completeness = crate::host::Completeness::Partial;
    let sources = super::plan_local_sources(&partial, None);
    assert_eq!(sources.unknown.len(), 2);
    assert!(
        sources
            .unknown
            .iter()
            .all(|(_, reason)| reason == "the host route observation is incomplete")
    );
    // Supplied networks (the input's own claim) are ignored: the sources
    // are the snapshot's, never narrowed or widened by them.
    let snapshot_sources = super::plan_local_sources(&host, None);
    let mut claimed: super::LocalSources = networks(&["10.0.0.5/32", "2001:db8::5/128"]).into();
    assert_eq!(
        super::plan_local_sources(&host, Some(&claimed)),
        snapshot_sources
    );
    let mut bind_on = host.clone();
    bind_on.nonlocal_bind = nonlocal_bind("1", "0");
    let sources = super::plan_local_sources(&bind_on, Some(&claimed));
    assert!(
        !sources
            .networks
            .iter()
            .any(|network| network.addr().is_ipv4())
    );
    assert_eq!(
        sources.unknown,
        vec![(
            AddressFamily::Ipv4,
            "/proc/sys/net/ipv4/ip_nonlocal_bind is 1".to_owned()
        )]
    );
    // A snapshot without evidence (no routes, no sysctls): unknown whatever
    // is claimed.
    let unobserved =
        super::plan_local_sources(&crate::fixtures::host_observation(), Some(&claimed));
    assert!(unobserved.networks.is_empty());
    assert_eq!(unobserved.unknown.len(), 2);
    // A family the input itself marks unknown stays unknown.
    claimed.unknown = vec![(AddressFamily::Ipv6, "the route dump failed".into())];
    let sources = super::plan_local_sources(&host, Some(&claimed));
    assert!(!sources.networks.contains(&"10.0.0.5/32".parse().unwrap()));
    assert!(sources.unknown.iter().any(
        |(family, reason)| *family == AddressFamily::Ipv6 && reason == "the route dump failed"
    ));
}

#[test]
fn malformed_route_records_make_their_family_unknown() {
    // Issue #63 review: parity with Apply's reader, which makes a family
    // unknown on a malformed record. Every record is validated before it is
    // local-table evidence or filtered by type.
    use crate::host::{IpFamily, NetworkRoute, RouteType};
    let route = |family: IpFamily, destination: &str, prefix_length: u8, route_type: RouteType| {
        NetworkRoute {
            family,
            destination: destination.parse().unwrap(),
            prefix_length,
            gateway: None,
            interface_index: None,
            interface_name: None,
            table: Some(255),
            metric: None,
            route_type,
        }
    };
    let mut host = crate::fixtures::host_observation();
    host.nonlocal_bind = nonlocal_bind("0", "0");
    host.routes.records = vec![
        route(IpFamily::Ipv4, "127.0.0.0", 8, RouteType::Local),
        route(IpFamily::Ipv6, "::1", 128, RouteType::Local),
    ];
    assert!(super::plan_local_sources(&host, None).unknown.is_empty());
    for (malformed, family) in [
        // A prefix longer than the family allows, of any type.
        (
            route(IpFamily::Ipv4, "10.0.0.0", 33, RouteType::Unicast),
            AddressFamily::Ipv4,
        ),
        (
            route(IpFamily::Ipv6, "2001:db8::", 129, RouteType::Local),
            AddressFamily::Ipv6,
        ),
        // A destination of the other family.
        (
            route(IpFamily::Ipv4, "2001:db8::1", 128, RouteType::Local),
            AddressFamily::Ipv4,
        ),
        (
            route(IpFamily::Ipv6, "192.0.2.1", 32, RouteType::Broadcast),
            AddressFamily::Ipv6,
        ),
    ] {
        let mut host = host.clone();
        host.routes.records.push(malformed.clone());
        let sources = super::plan_local_sources(&host, None);
        assert_eq!(
            sources
                .unknown
                .iter()
                .map(|(family, _)| *family)
                .collect::<Vec<_>>(),
            vec![family],
            "{malformed:?}"
        );
        assert!(
            sources.unknown[0].1.contains("malformed"),
            "{:?}",
            sources.unknown
        );
    }
    // A malformed record cannot stand in as local-table evidence either.
    let mut host = host.clone();
    host.routes.records = vec![
        route(IpFamily::Ipv4, "2001:db8::1", 128, RouteType::Local),
        route(IpFamily::Ipv6, "::1", 128, RouteType::Local),
    ];
    let sources = super::plan_local_sources(&host, None);
    assert!(
        sources
            .unknown
            .iter()
            .any(|(family, reason)| *family == AddressFamily::Ipv4
                && reason.contains("malformed")
                && reason.contains("no local table"))
    );
}

/// An observation of both `ip_nonlocal_bind` sysctls.
fn nonlocal_bind(ipv4: &str, ipv6: &str) -> crate::host::NonlocalBindObservation {
    crate::host::NonlocalBindObservation {
        ipv4: crate::host::NonlocalBind::Value(ipv4.into()),
        ipv6: crate::host::NonlocalBind::Value(ipv6.into()),
    }
}

#[test]
fn refusal_names_every_note_whichever_finding_sorts_first() {
    // Issue #63: the first finding (here a remote-path one, without a note)
    // is reported with the notes of the whole analysis, once each.
    let finding = |detail: &str, notes: &[&str]| ConflictDiagnostic {
        code: "foreign_drop_conflict".into(),
        detail: detail.into(),
        notes: notes.iter().map(|note| (*note).to_owned()).collect(),
    };
    let analysis = ConflictAnalysis {
        blocking: vec![
            finding("a remote finding", &[]),
            finding("b local finding", &["IPv4 local sources are unknown"]),
            finding("c local finding", &["IPv4 local sources are unknown"]),
        ],
        informational: Vec::new(),
    };
    assert_eq!(
        analysis.refusal().as_deref(),
        Some("a remote finding [IPv4 local sources are unknown]")
    );
    assert_eq!(ConflictAnalysis::default().refusal(), None);
    // Without notes the refusal is the first finding's detail.
    let plain = ConflictAnalysis {
        blocking: vec![finding("a remote finding", &[])],
        informational: Vec::new(),
    };
    assert_eq!(plain.refusal().as_deref(), Some("a remote finding"));
}

#[test]
fn supplied_local_sources_never_replace_the_snapshot_evidence() {
    // Issue #63 review: a planner input whose structured ruleset already
    // carries loopback-only local sources. The snapshot's own evidence (its
    // local table and addresses, its non-local bind) decides; the supplied
    // list can only widen it.
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy.zones.get_mut("lan").unwrap().subnets = vec!["192.0.2.0/24".parse().unwrap()];
    let mut foreign = observed_drop_rule(AddressFamily::Ipv4, 100);
    foreign.hook = Hook::Postrouting;
    fixture.backend.observation.rules = vec![foreign];
    let mut ruleset = ForeignRuleset::from_flat(&fixture.backend.observation.rules);
    ruleset.local_sources = Some(
        vec![
            "127.0.0.0/8".parse::<ipnet::IpNet>().unwrap(),
            "::1/128".parse().unwrap(),
        ]
        .into(),
    );
    fixture.backend.observation.ruleset = Some(ruleset);
    let loopback_table = |host: &mut crate::host::HostNetworkObservation| {
        host.routes.records.push(crate::host::NetworkRoute {
            family: crate::host::IpFamily::Ipv4,
            destination: "127.0.0.0".parse().unwrap(),
            prefix_length: 8,
            gateway: None,
            interface_index: None,
            interface_name: Some("lo".into()),
            table: Some(255),
            metric: None,
            route_type: crate::host::RouteType::Local,
        });
    };
    let plan = |edit: &dyn Fn(&mut crate::host::HostNetworkObservation)| {
        let mut fixture = fixture.clone();
        let mut host = fixture.observation.host();
        edit(&mut host);
        fixture.observation =
            snapshot::ObservationSnapshot::compose(fixture.observation.docker(), host);
        Planner::plan(&fixture)
    };
    // The snapshot's local table holds only loopback and its non-local bind
    // is off: the claim agrees with it, and the drop is off the local path.
    assert_eq!(
        plan(&|host| {
            loopback_table(host);
            host.nonlocal_bind = nonlocal_bind("0", "0");
        })
        .applicability,
        PlanApplicability::Applicable
    );
    // The snapshot also observes this host's 192.0.2.10, an allowed source:
    // the loopback-only claim cannot narrow it away.
    assert_ne!(
        plan(&|host| {
            loopback_table(host);
            host.nonlocal_bind = nonlocal_bind("0", "0");
            host.addresses.records.push(crate::host::InterfaceAddress {
                interface_index: None,
                interface_name: None,
                address: "192.0.2.10".parse().unwrap(),
                prefix_length: Some(24),
                scope: crate::host::AddressScope::Global,
            });
        })
        .applicability,
        PlanApplicability::Applicable
    );
    // Without the snapshot's evidence (no local table, IPv4 non-local bind
    // on, or not observed) the family is unknown whatever is claimed.
    for edit in [
        &(|host: &mut crate::host::HostNetworkObservation| {
            host.nonlocal_bind = nonlocal_bind("0", "0");
        }) as &dyn Fn(&mut crate::host::HostNetworkObservation),
        &|host| {
            loopback_table(host);
            host.nonlocal_bind = nonlocal_bind("1", "0");
        },
        &|host| loopback_table(host),
    ] {
        let plan = plan(edit);
        assert_ne!(plan.applicability, PlanApplicability::Applicable);
        assert!(
            plan.unknowns
                .iter()
                .any(|detail| detail.starts_with("plan-time IPv4 local sources are unknown: ")),
            "{:?}",
            plan.unknowns
        );
    }
}

#[test]
fn only_the_planner_path_sets_aside_local_source_advisories() {
    // Issue #63: an allow planned on a snapshot without local-source
    // evidence carries the planner's typed advisories. The planner path,
    // which computes the plan itself, converts it; the raw converter, given
    // the same plan as data, refuses it.
    let input = input(CapabilityState::Supported);
    let plan = Planner::plan(&input);
    assert_eq!(plan.applicability, PlanApplicability::Applicable);
    assert!(!plan.local_source_advisories.is_empty());
    let (_, planned) = crate::transaction::TransactionPlan::from_planner_input(
        &input,
        "mfw-test".into(),
        "nft:inet:input".into(),
        "test-fingerprint".into(),
        60,
    )
    .expect("the planner's own advisories do not block");
    assert_eq!(planned, plan);
    assert!(crate::transaction::TransactionPlan::planner_refusal_reasons(&input).is_empty());
    assert!(matches!(
        crate::transaction::TransactionPlan::from_diagnostic_plan(
            &plan,
            "mfw-test".into(),
            "nft:inet:input".into(),
            "test-fingerprint".into(),
            60,
        ),
        Err(crate::transaction::TransactionError::InvalidState)
    ));
    // A planner path that hits a real unknown still refuses, saying which.
    let mut unknown = input.clone();
    let mut host = unknown.observation.host();
    host.routes.completeness = crate::host::Completeness::Partial;
    host.routes.outcome = crate::host::CollectionOutcome::Partial;
    unknown.observation =
        snapshot::ObservationSnapshot::compose(unknown.observation.docker(), host);
    assert!(
        crate::transaction::TransactionPlan::from_planner_input(
            &unknown,
            "mfw-test".into(),
            "nft:inet:input".into(),
            "test-fingerprint".into(),
            60,
        )
        .is_err()
    );
    assert!(
        crate::transaction::TransactionPlan::planner_refusal_reasons(&unknown)
            .iter()
            .any(|reason| reason.contains("host routes")),
        "{:?}",
        crate::transaction::TransactionPlan::planner_refusal_reasons(&unknown)
    );
}

#[test]
fn packet_suite_local_sources_note_matches_the_planner() {
    // The packet suite rebuilds the planner's note from the plan's typed
    // advisory to compare the plan's finding with Apply's exactly; this pins
    // its template to the planner's code.
    let script =
        include_str!("../../../../tests/integration/kvm/guest/issue24-linux-packet-guest.py");
    let line = script
        .lines()
        .find(|line| line.starts_with("LOCAL_SOURCES_NOTE = "))
        .expect("the guest script defines LOCAL_SOURCES_NOTE");
    let rendered = ConflictDiagnostic {
        code: String::new(),
        detail: String::new(),
        notes: vec![super::paths::local_sources_note("{family}", "{reason}")],
    }
    .rendered();
    assert_eq!(line, format!("LOCAL_SOURCES_NOTE = \"{rendered}\""));
    // The advisory's family as the script reads it from the plan's JSON.
    for (family, key) in [(AddressFamily::Ipv4, "ipv4"), (AddressFamily::Ipv6, "ipv6")] {
        let advisory = LocalSourceAdvisory {
            family,
            reason: String::new(),
        };
        assert_eq!(serde_json::to_value(&advisory).unwrap()["family"], key);
    }
    // End to end: a local-origin finding of a plan whose IPv4 local sources
    // are unknown is its detail followed by exactly the note built from the
    // plan's advisory, as the script builds it.
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy.zones.get_mut("lan").unwrap().subnets = vec!["192.0.2.0/24".parse().unwrap()];
    let mut foreign = observed_drop_rule(AddressFamily::Ipv4, 100);
    foreign.hook = Hook::Postrouting;
    fixture.backend.observation.rules = vec![foreign];
    let plan = Planner::plan(&fixture);
    let advisory = plan
        .local_source_advisories
        .iter()
        .find(|advisory| advisory.family == AddressFamily::Ipv4)
        .expect("the IPv4 allow carries an advisory");
    let note = format!(
        " [{}]",
        super::paths::local_sources_note("IPv4", &advisory.reason)
    );
    let detail = plan
        .operations
        .iter()
        .find_map(|operation| match operation {
            PlanOperation::Diagnostic { detail, .. } if detail.contains("hook Postrouting") => {
                Some(detail.clone())
            }
            _ => None,
        })
        .expect("the POSTROUTING drop is a finding");
    let base = detail
        .strip_suffix(&note)
        .unwrap_or_else(|| panic!("{detail}"));
    assert!(!base.contains(" ["), "{detail}");
}

// Policy schema v2, #65 stage 1: the planner blocks every v2-only shape and
// plans every v1-expressible v2 policy exactly like its v1 equivalent.

const PLANNER_GOLDEN_SCENARIOS: [&str; 17] = [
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
];

/// The plan without its input fingerprint, which covers the policy version.
fn without_fingerprint(plan: DiagnosticPlan) -> DiagnosticPlan {
    DiagnosticPlan {
        preconditions: Preconditions {
            input_fingerprint: String::new(),
            ..plan.preconditions
        },
        ..plan
    }
}

fn blocked_reasons(plan: &DiagnosticPlan) -> Vec<BlockReason> {
    match &plan.applicability {
        PlanApplicability::Applicable => Vec::new(),
        PlanApplicability::Blocked { reasons } => reasons.clone(),
    }
}

/// The input with every host id that schema v2 does not resolve renamed to
/// `host:self`, which v1 plans exactly like any other generic host id.
fn with_v2_host_ids(mut input: PlannerInput) -> PlannerInput {
    for rule in &mut input.policy.rules {
        if let Selector::Host(id) = &mut rule.destination {
            if !id.starts_with("local-address:") {
                *id = "self".into();
            }
        }
    }
    input
}

#[test]
fn v2_policies_with_v1_shapes_plan_exactly_like_v1() {
    let mut compared_applicable = 0;
    for name in PLANNER_GOLDEN_SCENARIOS {
        for default_action in [Action::Allow, Action::Deny] {
            let mut v1 = with_v2_host_ids(planner_golden_input(name));
            v1.policy.default_action = default_action;
            let mut v2 = v1.clone();
            v2.policy.version = 2;
            let v1_plan = Planner::plan(&v1);
            let v2_plan = Planner::plan(&v2);
            assert_ne!(
                v1_plan.preconditions.input_fingerprint, v2_plan.preconditions.input_fingerprint,
                "{name}: the fingerprint must cover the schema version"
            );
            if default_action == Action::Allow {
                if v1_plan.applicability == PlanApplicability::Applicable {
                    compared_applicable += 1;
                }
                assert_eq!(
                    without_fingerprint(v2_plan),
                    without_fingerprint(v1_plan),
                    "{name}"
                );
                continue;
            }
            // A v2 deny default also closes forwarded traffic: blocked. Its
            // default has no operation, because v1's INPUT-only default
            // operation under a v2 label would describe less than the policy
            // says; every rule operation is unchanged. Dropping the default
            // operations can only remove a reason the v1 plan derived from
            // them, never add one.
            let v2_reasons = blocked_reasons(&v2_plan);
            let stage_two = BlockReason::NotYetSupported {
                stage: 2,
                detail: "schema v2 default_action = \"deny\" also closes inbound forwarded traffic, which is not yet supported (#65 stage 2)".into(),
            };
            assert!(v2_reasons.contains(&stage_two), "{name}: {v2_reasons:?}");
            let v1_reasons = blocked_reasons(&v1_plan);
            assert!(
                v2_reasons
                    .iter()
                    .all(|reason| *reason == stage_two || v1_reasons.contains(reason)),
                "{name}: {v2_reasons:?}"
            );
            let rule_operations = v1_plan
                .operations
                .iter()
                .filter(|operation| !matches!(operation, PlanOperation::SetManagedDefault { .. }))
                .cloned()
                .collect::<Vec<_>>();
            assert_eq!(v2_plan.operations, rule_operations, "{name}");
            assert!(
                v2_plan
                    .unknowns
                    .iter()
                    .all(|unknown| v1_plan.unknowns.contains(unknown)),
                "{name}"
            );
        }
    }
    assert!(compared_applicable >= 3, "{compared_applicable}");
}

fn v2_policy(rules: &str) -> NormalizedPolicy {
    crate::parse_and_normalize(&format!(
        "version = 2\ndefault_action = \"allow\"\n\n[zones.lan]\ninterfaces = [\"eth0\"]\n\n{rules}"
    ))
    .unwrap()
    .policy
}

fn v2_rule(source: &str, destination: &str, action: &str) -> String {
    format!(
        "[[rules]]\nid = \"r1\"\nsource = \"{source}\"\ndestination = \"{destination}\"\nprotocol = \"tcp\"\nports = [22]\naction = \"{action}\"\npriority = 10\n"
    )
}

#[test]
fn toml_v1_and_v2_policies_with_v1_shapes_plan_alike() {
    let v1 = crate::parse_and_normalize(&format!(
        "version = 1\ndefault_action = \"allow\"\n\n[zones.lan]\ninterfaces = [\"eth0\"]\n\n{}",
        v2_rule("zone:lan", "host:self", "allow")
    ))
    .unwrap()
    .policy;
    let v2 = v2_policy(&v2_rule("zone:lan", "host:self", "allow"));
    assert_eq!(
        NormalizedPolicy {
            version: 1,
            ..v2.clone()
        },
        v1
    );
    let mut v1_input = input(CapabilityState::Supported);
    v1_input.policy = v1;
    let mut v2_input = v1_input.clone();
    v2_input.policy = v2;
    let v2_plan = Planner::plan(&v2_input);
    assert_eq!(v2_plan.applicability, PlanApplicability::Applicable);
    assert_eq!(
        without_fingerprint(v2_plan),
        without_fingerprint(Planner::plan(&v1_input))
    );
}

fn plan_v2(policy: NormalizedPolicy) -> DiagnosticPlan {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy = policy;
    Planner::plan(&fixture)
}

#[test]
fn planner_blocks_each_v2_only_rule_shape() {
    for (source, destination, action, stage) in [
        ("any", "host:self", "allow", 2),
        ("zone:lan", "zone:lan", "allow", 2),
        ("zone:lan", "cidr:192.0.2.0/24", "allow", 2),
        ("any", "docker:web", "allow", 2),
        ("host:self", "cidr:192.0.2.0/24", "deny", 3),
        ("host:self", "any", "deny", 3),
        ("host:self", "docker:web", "allow", 3),
        ("docker:web", "host:self", "allow", 5),
        ("docker:web", "cidr:192.0.2.0/24", "allow", 5),
    ] {
        let plan = plan_v2(v2_policy(&v2_rule(source, destination, action)));
        let reasons = blocked_reasons(&plan);
        assert!(
            reasons.iter().any(|reason| matches!(
                reason,
                BlockReason::NotYetSupported { stage: actual, detail }
                    if *actual == stage
                        && detail.contains("rule r1")
                        && detail.contains(&format!("not yet supported (#65 stage {stage})"))
            )),
            "{source} -> {destination}: {reasons:?}"
        );
        assert!(
            !plan.operations.iter().any(|operation| matches!(
                operation,
                PlanOperation::EnsureRule { rule_id, .. } if rule_id == "r1"
            )),
            "{source} -> {destination}: a blocked shape is never planned"
        );
        let refusals = crate::transaction::TransactionPlan::refusal_reasons(&plan);
        assert!(
            refusals
                .iter()
                .any(|refusal| refusal.contains("not yet supported (#65 stage")),
            "{refusals:?}"
        );
    }
}

#[test]
fn planner_blocks_v2_shapes_whatever_the_declared_version() {
    // The planner is a JSON seam: a v1-labelled input with v2 shapes is
    // blocked just the same.
    let mut policy = v2_policy(&v2_rule("any", "host:self", "allow"));
    policy.version = 1;
    let reasons = blocked_reasons(&plan_v2(policy));
    assert!(
        reasons
            .iter()
            .any(|reason| matches!(reason, BlockReason::NotYetSupported { stage: 2, .. })),
        "{reasons:?}"
    );
}

#[test]
fn planner_blocks_nat_entries() {
    let policy = v2_policy(&format!(
        "{}\n[[nat]]\nid = \"game\"\nchain = \"dstnat\"\naction = \"dnat\"\nsource = \"any\"\ndestination = \"host:self\"\nprotocol = \"udp\"\nports = [27015]\nto_address = \"10.8.0.2\"\npriority = 10\n\n[[nat]]\nid = \"out\"\nchain = \"srcnat\"\naction = \"masquerade\"\nsource = \"cidr:10.8.0.0/24\"\ndestination = \"any\"\npriority = 10\n",
        v2_rule("zone:lan", "host:self", "allow")
    ));
    let plan = plan_v2(policy);
    let reasons = blocked_reasons(&plan);
    for id in ["game", "out"] {
        assert!(
            reasons.contains(&BlockReason::NotYetSupported {
                stage: 4,
                detail: format!("NAT entry {id} is not yet supported (#65 stage 4)"),
            }),
            "{reasons:?}"
        );
    }
    // The v1-expressible rule is still planned for review.
    assert!(plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::EnsureRule { rule_id, .. } if rule_id == "r1"
    )));
}

#[test]
fn planner_blocks_v2_deny_default_and_unresolved_v2_host_ids() {
    let mut policy = v2_policy(&v2_rule("zone:lan", "host:self", "allow"));
    policy.default_action = Action::Deny;
    let plan = plan_v2(policy.clone());
    assert!(blocked_reasons(&plan).iter().any(|reason| matches!(
        reason,
        BlockReason::NotYetSupported { stage: 2, detail } if detail.contains("default_action")
    )));
    // The blocked default leaves no default operation behind.
    assert!(
        !plan
            .operations
            .iter()
            .any(|operation| matches!(operation, PlanOperation::SetManagedDefault { .. })),
        "{:?}",
        plan.operations
    );
    assert!(
        plan.operations
            .iter()
            .any(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
    );

    // A hand-built v2 `reject` default is invalid, not "not yet supported".
    policy.default_action = Action::Reject;
    let plan = plan_v2(policy);
    let reasons = blocked_reasons(&plan);
    let invalid = "schema v2 default_action = \"reject\" is invalid: schema v2 accepts only \"allow\" or \"deny\"";
    assert!(
        reasons.contains(&BlockReason::Unknown {
            detail: invalid.into()
        }),
        "{reasons:?}"
    );
    assert!(
        !reasons
            .iter()
            .any(|reason| matches!(reason, BlockReason::NotYetSupported { .. })),
        "{reasons:?}"
    );
    assert!(
        !plan
            .operations
            .iter()
            .any(|operation| matches!(operation, PlanOperation::SetManagedDefault { .. }))
    );

    let plan = plan_v2(v2_policy(&v2_rule("zone:lan", "host:service", "allow")));
    let detail = "rule r1: host selector host:service is unresolved; schema v2 resolves only host:self and host:local-address:<ip>";
    assert!(blocked_reasons(&plan).contains(&BlockReason::Unknown {
        detail: detail.into()
    }));
    assert!(plan.unknowns.iter().any(|unknown| unknown == detail));

    // v1 keeps planning any host id.
    let mut v1 = input(CapabilityState::Supported);
    v1.policy.default_action = Action::Allow;
    assert_eq!(
        v1.policy.rules[0].destination,
        Selector::Host("service".into())
    );
    assert_eq!(
        Planner::plan(&v1).applicability,
        PlanApplicability::Applicable
    );
}

#[test]
fn planner_blocks_unknown_policy_versions() {
    let mut policy = v2_policy(&v2_rule("zone:lan", "host:self", "allow"));
    policy.version = 3;
    assert!(
        blocked_reasons(&plan_v2(policy)).contains(&BlockReason::Unknown {
            detail: "policy schema version 3 is unsupported".into()
        })
    );
}

#[test]
fn planner_plans_v2_local_address_like_v1() {
    let address: IpAddr = "192.0.2.10".parse().unwrap();
    let v1 = local_address_input(address);
    let mut v2 = v1.clone();
    v2.policy.version = 2;
    let v1_plan = Planner::plan(&v1);
    assert!(v1_plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::EnsureRule { host_address, .. } if **host_address == Some(address)
    )));
    assert_eq!(
        without_fingerprint(Planner::plan(&v2)),
        without_fingerprint(v1_plan)
    );
}

/// A v1 planner input whose rule names `host:local-address:<address>`, with
/// that address observed on the host.
fn local_address_input(address: IpAddr) -> PlannerInput {
    let mut v1 = input(CapabilityState::Supported);
    v1.policy.default_action = Action::Allow;
    v1.policy.zones.get_mut("lan").unwrap().subnets = vec!["192.0.2.0/24".parse().unwrap()];
    v1.policy.rules[0].destination = Selector::Host(format!("local-address:{address}"));
    let mut host = v1.observation.host();
    host.addresses.records.push(crate::host::InterfaceAddress {
        interface_index: Some(1),
        interface_name: Some("eth0".into()),
        address,
        prefix_length: Some(24),
        scope: crate::host::AddressScope::Global,
    });
    v1.observation = snapshot::ObservationSnapshot::compose(v1.observation.docker(), host);
    v1
}

#[test]
fn v2_planner_refuses_a_limited_broadcast_local_address_that_v1_keeps_planning() {
    use crate::transaction::TransactionPlan;
    let broadcast: IpAddr = "255.255.255.255".parse().unwrap();
    let v1 = local_address_input(broadcast);
    // v1 behaviour is unchanged: an observed address that is neither
    // unspecified nor multicast is planned.
    assert!(
        Planner::plan(&v1)
            .operations
            .iter()
            .any(|operation| matches!(
                operation,
                PlanOperation::EnsureRule { host_address, .. } if **host_address == Some(broadcast)
            ))
    );
    // v2 shares validation's unicast predicate: blocked, and no transaction.
    let mut v2 = v1.clone();
    v2.policy.version = 2;
    let plan = Planner::plan(&v2);
    assert!(
        blocked_reasons(&plan).iter().any(|reason| matches!(
            reason,
            BlockReason::Unknown { detail } if detail.contains("local Host address binding for rule r1")
        )),
        "{:?}",
        plan.applicability
    );
    assert!(!plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::EnsureRule { host_address, .. } if **host_address == Some(broadcast)
    )));
    assert!(
        TransactionPlan::from_planner_input(
            &v2,
            "tx".into(),
            "domain".into(),
            "fingerprint".into(),
            10,
        )
        .is_err()
    );
}

/// Every v2-only selector shape, as (source, destination, stage).
fn v2_only_shapes() -> Vec<(Selector, Selector, u32)> {
    let cidr = || Selector::Cidr("192.0.2.0/24".parse().unwrap());
    let zone = || Selector::Zone("lan".into());
    let host = || Selector::Host("self".into());
    let docker = || Selector::Docker("web".into());
    vec![
        (Selector::Any, host(), 2),
        (Selector::Any, docker(), 2),
        (zone(), zone(), 2),
        (zone(), cidr(), 2),
        (cidr(), cidr(), 2),
        (host(), cidr(), 3),
        (host(), zone(), 3),
        (host(), docker(), 3),
        (host(), Selector::Any, 3),
        (zone(), Selector::Any, 3),
        (docker(), host(), 5),
        (docker(), cidr(), 5),
    ]
}

#[test]
fn no_v2_only_shape_becomes_a_transaction_under_either_version_label() {
    use crate::transaction::{TransactionError, TransactionPlan};
    let convert_plan = |plan: &DiagnosticPlan| {
        TransactionPlan::from_diagnostic_plan(
            plan,
            "tx".into(),
            "domain".into(),
            "fingerprint".into(),
            10,
        )
    };
    for version in [1, 2] {
        // A plan this build applies: a v1 shape under this version label.
        let mut base = input(CapabilityState::Supported);
        base.policy.version = version;
        base.policy.default_action = Action::Allow;
        base.policy.rules[0].destination = Selector::Host("self".into());
        let mut base_plan = Planner::plan(&base);
        assert_eq!(
            base_plan.applicability,
            PlanApplicability::Applicable,
            "v{version}"
        );
        // The empty snapshot leaves local sources unknown; the raw converter
        // refuses those advisories, which this test is not about.
        base_plan.unknowns.clear();
        base_plan.local_source_advisories.clear();
        let base_transaction = convert_plan(&base_plan).unwrap();
        base_transaction.validate_for_execution().unwrap();

        for (source, destination, stage) in v2_only_shapes() {
            let label = format!("v{version} {source:?} -> {destination:?}");
            let refusal = format!("not yet supported (#65 stage {stage})");
            let refused = |result: Result<TransactionPlan, TransactionError>| match result {
                Err(TransactionError::Backend(detail)) => {
                    assert!(detail.contains(&refusal), "{label}: {detail}");
                }
                other => panic!("{label}: {other:?}"),
            };

            // The planner path: the planner blocks it and conversion refuses.
            let mut shaped = base.clone();
            shaped.policy.rules[0].source = source.clone();
            shaped.policy.rules[0].destination = destination.clone();
            assert!(
                TransactionPlan::from_planner_input(
                    &shaped,
                    "tx".into(),
                    "domain".into(),
                    "fingerprint".into(),
                    10,
                )
                .is_err(),
                "{label}"
            );

            // Direct conversion of a plan that claims to be applicable.
            let mut forged = base_plan.clone();
            for operation in &mut forged.operations {
                if let PlanOperation::EnsureRule {
                    source: planned_source,
                    destination: planned_destination,
                    ..
                } = operation
                {
                    *planned_source = source.clone();
                    *planned_destination = destination.clone();
                }
            }
            assert_eq!(forged.applicability, PlanApplicability::Applicable);
            refused(convert_plan(&forged));
            assert!(
                TransactionPlan::refusal_reasons(&forged)
                    .iter()
                    .any(|reason| reason.contains(&refusal)),
                "{label}"
            );

            // Execution validation of a transaction plan carrying it.
            let mut transaction = base_transaction.clone();
            for operation in &mut transaction.operations {
                if let Some(PlanOperation::EnsureRule {
                    source: planned_source,
                    destination: planned_destination,
                    ..
                }) = operation.planned_operation.as_mut()
                {
                    *planned_source = source.clone();
                    *planned_destination = destination.clone();
                }
            }
            refused(
                transaction
                    .validate_for_execution()
                    .map(|()| transaction.clone()),
            );
        }
    }
}
