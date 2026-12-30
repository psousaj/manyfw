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
        owned_table: None,
        hooks_without_foreign_chains: Vec::new(),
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
fn kernel_releases_are_read_as_their_leading_three_numeric_fields() {
    for (release, expected) in [
        ("6.12.48+deb13-cloud-amd64", Some((6, 12, 48))),
        ("6.12.48+deb13-amd64", Some((6, 12, 48))),
        ("6.8.0-45-generic", Some((6, 8, 0))),
        ("6.1.0-18-amd64", Some((6, 1, 0))),
        ("5.10.0", Some((5, 10, 0))),
        ("6.6.47-0-virt", Some((6, 6, 47))),
        ("6.12.9-arch1-1", Some((6, 12, 9))),
        ("5.15.0-1057-azure", Some((5, 15, 0))),
        ("4.19.0+", Some((4, 19, 0))),
        ("6.12.0~rc1", Some((6, 12, 0))),
        ("6.12.0_1", Some((6, 12, 0))),
        ("6.12.0rc1", Some((6, 12, 0))),
        // Further numeric fields (WSL2, stable and vendor kernels) and any
        // other suffix after the patch digits.
        ("6.18.58.1-microsoft-standard-WSL2", Some((6, 18, 58))),
        ("2.6.32.71", Some((2, 6, 32))),
        ("6.12.48.1", Some((6, 12, 48))),
        ("6.12.48.", Some((6, 12, 48))),
        ("6.12.48.x", Some((6, 12, 48))),
        ("6.12.48.4294967296", Some((6, 12, 48))),
        // The kernel release always has three fields.
        ("6.12", None),
        ("6.12-rc1", None),
        ("6", None),
        ("", None),
        ("abc", None),
        ("6.x.1", None),
        ("6a.12.1", None),
        ("6.12.x", None),
        ("+6.12.1", None),
        ("4294967296.0.0", None),
        ("6.4294967296.0", None),
        ("6.12.4294967296+deb13", None),
    ] {
        assert_eq!(parse_kernel_version(release), expected, "{release:?}");
    }
}

#[test]
fn the_runtime_gate_accepts_a_debian_13_kernel_and_refuses_an_old_one() {
    let healthy = input(CapabilityState::Supported)
        .backend
        .nft_runtime
        .unwrap();
    let diagnostics = |release: &str| {
        NftRuntimeCapability {
            kernel_version: Some(release.into()),
            ..healthy.clone()
        }
        .blocking_diagnostics()
    };
    assert_eq!(
        diagnostics("6.12.48+deb13-cloud-amd64"),
        Vec::<String>::new()
    );
    assert_eq!(
        diagnostics("5.4.0-200-generic"),
        [r#"kernel version Some("5.4.0-200-generic") is missing, malformed or below 5.10.0"#]
    );
}

#[test]
fn the_nft_version_lines_of_supported_distributions_are_read() {
    for (line, expected) in [
        ("nftables v1.1.3 (Commodore Bullmoose #4)\n", (1, 1, 3)),
        ("nftables v1.1.1 (Commodore Bullmoose #2)\n", (1, 1, 1)),
        ("nftables v1.0.9 (Old Doc Yak #3)\n", (1, 0, 9)),
    ] {
        assert_eq!(parse_nft_version(line), Some(expected), "{line:?}");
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
            netns: None,
            netns_gap: None,
            names: Vec::new(),
            addresses: Vec::new(),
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
                    netns: None,
                    netns_gap: None,
                    names: Vec::new(),
                    addresses: Vec::new(),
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
                // ManyFW's INPUT chain holds both families: a deny default
                // closes INPUT for both (owner decision, 2026-12-09), so the
                // observation names both, as every other golden does.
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
                ];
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
            owned_table: None,
            hooks_without_foreign_chains: Vec::new(),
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
            owned_table: None,
            hooks_without_foreign_chains: Vec::new(),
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
    // An IPv4-only policy with an allow default is planned: the unavailable
    // IPv6 observation does not taint IPv4.
    let mut allow = fixture.clone();
    allow.policy.default_action = Action::Allow;
    assert_eq!(
        Planner::plan(&allow).applicability,
        PlanApplicability::Applicable
    );
    // A deny default closes INPUT for both families (owner decision,
    // 2026-12-09), so the family the host cannot enforce is refused with the
    // same capability and limitation a rule of that family meets, never
    // silently skipped.
    let denied = Planner::plan(&fixture);
    let reasons = blocked_reasons(&denied);
    assert!(
        reasons.contains(&BlockReason::Capability {
            name: "ipv6".into(),
            state: CapabilityState::Unknown
        }),
        "{reasons:?}"
    );
    assert!(reasons.iter().any(|reason| matches!(
        reason,
        BlockReason::ObservationIncomplete { detail } if detail.contains("permission denied")
    )));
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
    assert!(explanation.contains("DHCPv6 server replies from link-local addresses"));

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
        subject: ConflictSubject::Other,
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
        subject: ConflictSubject::Other,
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

// Policy schema v2. Stage 1 parsed it and blocked every v2-only shape;
// stage 2 plans INPUT and FORWARD (ADR-0007 4.3-4.5) and keeps blocking the
// shapes of stages 3-5, while v1 plans keep every v1 refusal.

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

fn connection_states(plan: &DiagnosticPlan) -> BTreeSet<(PacketPath, AddressFamily)> {
    plan.operations
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::ConnectionState { path, family, .. } => Some((*path, *family)),
            _ => None,
        })
        .collect()
}

fn without_connection_state(plan: &DiagnosticPlan) -> Vec<PlanOperation> {
    plan.operations
        .iter()
        .filter(|operation| !matches!(operation, PlanOperation::ConnectionState { .. }))
        .cloned()
        .collect()
}

#[test]
fn v2_allow_default_plans_v1_shapes_with_v1_rules_plus_connection_state() {
    let mut compared_applicable = 0;
    for name in PLANNER_GOLDEN_SCENARIOS {
        let mut v1 = with_v2_host_ids(planner_golden_input(name));
        v1.policy.default_action = Action::Allow;
        let mut v2 = v1.clone();
        v2.policy.version = 2;
        let v1_plan = Planner::plan(&v1);
        let v2_plan = Planner::plan(&v2);
        // The same rules and defaults, in the same order...
        assert_eq!(
            without_connection_state(&v2_plan),
            v1_plan.operations,
            "{name}"
        );
        // ...each chain scope with its connection state (RouterOS order),
        // which v1 plans never have.
        let scopes = v1_plan
            .operations
            .iter()
            .filter_map(super::operation_scope)
            .collect::<BTreeSet<_>>();
        assert_eq!(connection_states(&v2_plan), scopes, "{name}");
        assert!(connection_states(&v1_plan).is_empty(), "{name}");
        // The same refusals, except that v2's generated connection state
        // also requires conntrack (and the input loopback exception
        // interface matching), which v1's rules alone may not.
        let generated = |reason: &BlockReason| {
            matches!(reason, BlockReason::Capability { name, .. }
                if name == "conntrack" || name == "interface_matching")
        };
        let without_generated = |plan: &DiagnosticPlan| {
            blocked_reasons(plan)
                .into_iter()
                .filter(|reason| !generated(reason))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            without_generated(&v2_plan),
            without_generated(&v1_plan),
            "{name}"
        );
        let conntrack = v2.backend.capabilities.conntrack;
        assert_eq!(
            blocked_reasons(&v2_plan).contains(&BlockReason::Capability {
                name: "conntrack".into(),
                state: conntrack,
            }),
            !scopes.is_empty() && !conntrack.is_supported(),
            "{name}"
        );
        let without_generated_unknowns = |plan: &DiagnosticPlan| {
            plan.unknowns
                .iter()
                .filter(|unknown| {
                    *unknown != "capability conntrack is unknown"
                        && *unknown != "capability interface_matching is unknown"
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            without_generated_unknowns(&v2_plan),
            without_generated_unknowns(&v1_plan),
            "{name}"
        );
        if v1_plan.applicability == PlanApplicability::Applicable {
            compared_applicable += 1;
        }
    }
    assert!(compared_applicable >= 3, "{compared_applicable}");
}

fn v2_policy(rules: &str) -> NormalizedPolicy {
    v2_policy_with("allow", "", rules)
}

fn v2_policy_with(default: &str, zones: &str, rules: &str) -> NormalizedPolicy {
    crate::parse_and_normalize(&format!(
        "version = 2\ndefault_action = \"{default}\"\n\n[zones.lan]\ninterfaces = [\"eth0\"]\n\n{zones}\n{rules}"
    ))
    .unwrap()
    .policy
}

fn v2_rule(source: &str, destination: &str, action: &str) -> String {
    format!(
        "[[rules]]\nid = \"r1\"\nsource = \"{source}\"\ndestination = \"{destination}\"\nprotocol = \"tcp\"\nports = [22]\naction = \"{action}\"\npriority = 10\n"
    )
}

fn plan_v2(policy: NormalizedPolicy) -> DiagnosticPlan {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy = policy;
    Planner::plan(&fixture)
}

/// The fixture's snapshot with Docker's networks observed: `bridges` are
/// bridge-driver networks (`name` -> its bridge), plus `host` and `none`.
fn with_docker_networks(mut input: PlannerInput, bridges: &[(&str, &str)]) -> PlannerInput {
    use crate::docker::{CollectionOutcome, NetworkBridge, NetworkDiscovery, NetworkObservation};
    let mut docker = input.observation.docker();
    let mut host = input.observation.host();
    // Each bridge is a `bridge` link in this namespace holding its network's
    // gateway (172.(20+i).0.1/16), so it correlates with its network.
    let mut networks = Vec::new();
    for (position, (name, bridge)) in bridges.iter().enumerate() {
        let octet = 20 + position as u8;
        let gateway: IpAddr = format!("172.{octet}.0.1").parse().unwrap();
        let index = 100 + position as u32;
        networks.push(NetworkObservation {
            id: Some(format!("{name}-id")),
            name: (*name).into(),
            driver: "bridge".into(),
            bridge: NetworkBridge::Interface((*bridge).into()),
            subnets: vec![format!("172.{octet}.0.0/16").parse().unwrap()],
            gateways: vec![gateway],
        });
        host.interfaces.records.push(crate::host::NetworkInterface {
            master: None,
            index,
            name: (*bridge).into(),
            administrative_state: crate::host::InterfaceState::Up,
            operational_state: crate::host::InterfaceState::Up,
            kind: Some("bridge".into()),
        });
        host.addresses.records.push(crate::host::InterfaceAddress {
            interface_index: Some(index),
            interface_name: Some((*bridge).into()),
            address: gateway,
            prefix_length: Some(16),
            scope: crate::host::AddressScope::Global,
        });
    }
    for (name, driver) in [("host", "host"), ("none", "null")] {
        networks.push(NetworkObservation {
            id: None,
            name: name.into(),
            driver: driver.into(),
            bridge: NetworkBridge::NotApplicable,
            subnets: Vec::new(),
            gateways: Vec::new(),
        });
    }
    docker.networks = Some(NetworkDiscovery {
        outcome: CollectionOutcome::Complete,
        networks,
    });
    input.observation = snapshot::ObservationSnapshot::compose(docker, host);
    // These scenarios write ManyFW's forward chain: observe its hook.
    if !input
        .backend
        .observation
        .hooks
        .iter()
        .any(|hook| hook.hook == Hook::Forward)
    {
        input.backend.observation.hooks.push(HookObservation {
            hook: Hook::Forward,
            priority: Some(0),
            present: CapabilityState::Supported,
        });
    }
    input
}

fn rule_operations<'a>(plan: &'a DiagnosticPlan, rule: &str) -> Vec<&'a PlanOperation> {
    plan.operations
        .iter()
        .filter(|operation| {
            matches!(operation, PlanOperation::EnsureRule { rule_id, .. } if rule_id == rule)
        })
        .collect()
}

#[test]
fn v2_deny_default_plans_the_forward_default_and_its_container_bridge_exemption() {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy = v2_policy_with("deny", "", &v2_rule("zone:lan", "host:self", "allow"));
    let fixture = with_docker_networks(
        fixture,
        &[("bridge", "docker0"), ("app_net", "br-0123456789ab")],
    );
    let plan = Planner::plan(&fixture);
    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "{:?}",
        plan.unknowns
    );
    for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
        let resource = Some(format!(
            "manyfw-forward-{}",
            if family == AddressFamily::Ipv4 {
                "v4"
            } else {
                "v6"
            }
        ));
        assert!(
            plan.operations
                .contains(&PlanOperation::ForwardIngressExemption {
                    // Each exempted bridge with its correlated link.
                    bridge_links: vec![
                        crate::backend::BridgeLink {
                            name: "br-0123456789ab".into(),
                            ifindex: 101,
                        },
                        crate::backend::BridgeLink {
                            name: "docker0".into(),
                            ifindex: 100,
                        },
                    ],
                    family,
                    interfaces: vec!["br-0123456789ab".into(), "docker0".into(), "lo".into()],
                    managed_resource: resource.clone(),
                })
        );
        assert!(plan.operations.contains(&PlanOperation::SetManagedDefault {
            action: Action::Deny,
            path: PacketPath::Forward,
            family,
            managed_resource: resource,
        }));
        assert!(connection_states(&plan).contains(&(PacketPath::Forward, family)));
        assert!(connection_states(&plan).contains(&(PacketPath::Input, family)));
    }
    // The input default is the v1 one.
    assert!(plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::SetManagedDefault {
            action: Action::Deny,
            path: PacketPath::Input,
            ..
        }
    )));
    crate::transaction::TransactionPlan::from_planner_input(
        &fixture,
        "tx".into(),
        "domain".into(),
        "fingerprint".into(),
        10,
    )
    .unwrap();
}

#[test]
fn v2_forward_default_refuses_unresolvable_container_bridges() {
    let base = || {
        let mut fixture = input(CapabilityState::Supported);
        fixture.policy = v2_policy_with("deny", "", &v2_rule("zone:lan", "host:self", "allow"));
        fixture
    };
    let exemption_refused = |fixture: &PlannerInput| {
        let plan = Planner::plan(fixture);
        assert!(
            blocked_reasons(&plan).iter().any(|reason| matches!(
                reason,
                BlockReason::Unknown { detail } if detail.contains("exemption for container traffic cannot be planned")
            )),
            "{:?}",
            plan.applicability
        );
        assert!(!plan.operations.iter().any(|operation| matches!(
            operation,
            PlanOperation::SetManagedDefault {
                path: PacketPath::Forward,
                ..
            } | PlanOperation::ForwardIngressExemption { .. }
        )));
    };
    // Docker's containers observed, its networks not.
    exemption_refused(&base());
    // A network whose bridge cannot be resolved.
    let mut unresolved = with_docker_networks(base(), &[("bridge", "docker0")]);
    let mut docker = unresolved.observation.docker();
    docker
        .networks
        .as_mut()
        .unwrap()
        .networks
        .push(crate::docker::NetworkObservation {
            id: None,
            name: "plugin".into(),
            driver: "weave".into(),
            bridge: crate::docker::NetworkBridge::Unresolved(
                "driver \"weave\" has no known host bridge".into(),
            ),
            subnets: Vec::new(),
            gateways: Vec::new(),
        });
    unresolved.observation =
        snapshot::ObservationSnapshot::compose(docker, unresolved.observation.host());
    exemption_refused(&unresolved);
    // Docker unavailable, but an interface looks like a Docker bridge.
    let docker_down = |interfaces: &[&str]| {
        let mut fixture = base();
        let mut docker = fixture.observation.docker();
        docker.outcome = crate::docker::CollectionOutcome::Unavailable;
        docker.completeness = crate::docker::Completeness::Unavailable;
        let mut host = fixture.observation.host();
        host.interfaces.records = interfaces
            .iter()
            .enumerate()
            .map(|(index, name)| crate::host::NetworkInterface {
                master: None,
                index: index as u32 + 1,
                name: (*name).into(),
                administrative_state: crate::host::InterfaceState::Up,
                operational_state: crate::host::InterfaceState::Up,
                kind: None,
            })
            .collect();
        fixture.observation = snapshot::ObservationSnapshot::compose(docker, host);
        fixture
    };
    exemption_refused(&docker_down(&["lo", "eth0", "docker0"]));
    exemption_refused(&docker_down(&["lo", "eth0", "br-0123456789ab"]));
    // A host without Docker exempts only `lo`.
    let plan = Planner::plan(&docker_down(&["lo", "eth0"]));
    assert!(plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::ForwardIngressExemption { interfaces, .. } if interfaces == &["lo".to_owned()]
    )));
}

/// A host whose local sources are known: `addresses`, a local table, and
/// non-local bind off.
fn with_known_local_sources(mut input: PlannerInput, addresses: &[&str]) -> PlannerInput {
    use crate::host::{IpFamily, NetworkRoute, RouteType};
    let mut host = input.observation.host();
    for address in addresses {
        let address: IpAddr = address.parse().unwrap();
        host.addresses.records.push(crate::host::InterfaceAddress {
            interface_index: Some(2),
            interface_name: Some("eth0".into()),
            address,
            prefix_length: Some(if address.is_ipv4() { 24 } else { 64 }),
            scope: crate::host::AddressScope::Global,
        });
    }
    for (destination, family, prefix) in [
        ("127.0.0.0", IpFamily::Ipv4, 8),
        ("::1", IpFamily::Ipv6, 128),
    ] {
        host.routes.records.push(NetworkRoute {
            family,
            destination: destination.parse().unwrap(),
            prefix_length: prefix,
            gateway: None,
            interface_index: None,
            interface_name: None,
            table: Some(255),
            metric: None,
            route_type: RouteType::Local,
        });
    }
    host.nonlocal_bind = nonlocal_bind("0", "0");
    input.observation = snapshot::ObservationSnapshot::compose(input.observation.docker(), host);
    input
}

#[test]
fn v2_cidr_destination_is_forward_plus_input_when_it_may_hold_a_local_source() {
    let policy = v2_policy(&v2_rule("zone:lan", "cidr:198.51.100.0/24", "allow"));
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy = policy;
    let remote = Planner::plan(&with_known_local_sources(fixture.clone(), &["192.0.2.1"]));
    let operations = rule_operations(&remote, "r1");
    // The destination holds no local source: FORWARD only, both families
    // the source (an interface-only zone) may carry, IPv4 only here.
    assert_eq!(operations.len(), 1, "{operations:#?}");
    assert!(matches!(
        operations[0],
        PlanOperation::EnsureRule {
            path: PacketPath::Forward,
            family: AddressFamily::Ipv4,
            action: Action::Allow,
            destination_subnets,
            destination_interfaces,
            ..
        } if **destination_subnets == ["198.51.100.0/24".parse::<ipnet::IpNet>().unwrap()]
            && destination_interfaces.is_empty()
    ));
    // A destination holding one of this host's addresses: INPUT too.
    let local = Planner::plan(&with_known_local_sources(
        fixture.clone(),
        &["198.51.100.7"],
    ));
    let paths = rule_operations(&local, "r1")
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::EnsureRule {
                path,
                destination_subnets,
                destination_interfaces,
                ..
            } => Some((
                *path,
                (**destination_subnets).clone(),
                (**destination_interfaces).clone(),
            )),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        vec![
            (
                PacketPath::Forward,
                vec!["198.51.100.0/24".parse().unwrap()],
                Vec::new()
            ),
            (
                PacketPath::Input,
                vec!["198.51.100.0/24".parse().unwrap()],
                Vec::new()
            ),
        ]
    );
    // Unknown local sources: INPUT too.
    let unknown = Planner::plan(&fixture);
    assert_eq!(rule_operations(&unknown, "r1").len(), 2);
}

#[test]
fn v2_zone_destinations_match_their_interfaces_on_forward_only_and_need_subnets() {
    let zones = "[zones.wan]\ninterfaces = [\"eth1\"]\nsubnets = [\"203.0.113.0/24\"]\n\n[zones.ifonly]\ninterfaces = [\"eth2\"]\n";
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy = v2_policy_with("allow", zones, &v2_rule("zone:lan", "zone:wan", "deny"));
    let plan = Planner::plan(&with_known_local_sources(fixture.clone(), &["203.0.113.1"]));
    let paths = rule_operations(&plan, "r1")
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::EnsureRule {
                path,
                destination_interfaces,
                ..
            } => Some((*path, (**destination_interfaces).clone())),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        vec![
            (
                PacketPath::Forward,
                vec![InterfaceSelector::Exact("eth1".into())]
            ),
            (PacketPath::Input, Vec::new()),
        ]
    );
    // ADR-0007 4.3: an interface-only destination zone is refused.
    fixture.policy = v2_policy_with("allow", zones, &v2_rule("zone:lan", "zone:ifonly", "deny"));
    let plan = Planner::plan(&fixture);
    assert!(rule_operations(&plan, "r1").is_empty());
    assert!(blocked_reasons(&plan).iter().any(|reason| matches!(
        reason,
        BlockReason::Unknown { detail } if detail.contains("lists only interfaces") && detail.contains("4.3")
    )));
}

#[test]
fn v2_any_source_matches_every_source_of_both_families() {
    let plan = plan_v2(v2_policy(&v2_rule("any", "host:self", "allow")));
    let families = rule_operations(&plan, "r1")
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::EnsureRule {
                family,
                source_subnets,
                source_interfaces,
                path: PacketPath::Input,
                ..
            } if source_subnets.is_empty() && source_interfaces.is_empty() => Some(*family),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(families, vec![AddressFamily::Ipv4, AddressFamily::Ipv6]);
}

#[test]
fn v2_docker_allow_is_a_forward_allow_naming_the_container_bridge() {
    let mut fixture = planner_golden_input("docker-native-nftables");
    fixture.policy.version = 2;
    fixture.policy.default_action = Action::Allow;
    fixture.policy.rules[0].action = Action::Allow;
    let without_networks = Planner::plan(&fixture);
    let fixture = with_docker_networks(
        fixture,
        &[("bridge", "docker0"), ("web_net", "br-0123456789ab")],
    );
    let plan = Planner::plan(&fixture);
    let forward = rule_operations(&plan, "r1")
        .into_iter()
        .filter(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    path: PacketPath::Forward,
                    ..
                }
            )
        })
        .collect::<Vec<_>>();
    assert!(!forward.is_empty());
    for operation in &forward {
        let PlanOperation::EnsureRule {
            action,
            destination_interfaces,
            container_targets,
            ..
        } = operation
        else {
            unreachable!()
        };
        assert_eq!(*action, Action::Allow);
        assert!(!container_targets.is_empty());
        assert!(!destination_interfaces.is_empty(), "{operation:?}");
    }
    // Without Docker's networks the bridge cannot be resolved: the allow is
    // refused, never planned without it (#65 stage-2 audit).
    assert!(
        !rule_operations(&without_networks, "r1")
            .iter()
            .any(|operation| matches!(
                operation,
                PlanOperation::EnsureRule {
                    path: PacketPath::Forward,
                    ..
                }
            ))
    );
    assert!(blocked_reasons(&without_networks).iter().any(|reason| matches!(
        reason,
        BlockReason::Unknown { detail } if detail.contains("cannot be resolved from Docker's networks")
    )));
    // A bridge that does not correlate with its link (here: the link is not
    // a bridge) is unresolved too.
    let mut not_a_bridge = fixture.clone();
    let mut host = not_a_bridge.observation.host();
    for interface in &mut host.interfaces.records {
        if interface.name == "docker0" {
            interface.kind = Some("veth".into());
        }
    }
    not_a_bridge.observation =
        snapshot::ObservationSnapshot::compose(not_a_bridge.observation.docker(), host);
    assert!(
        rule_operations(&Planner::plan(&not_a_bridge), "r1")
            .iter()
            .all(|operation| !matches!(
                operation,
                PlanOperation::EnsureRule {
                    path: PacketPath::Forward,
                    ..
                }
            ))
    );
    // A drop never names one: a container moved to another network cannot
    // escape it.
    let mut deny = fixture.clone();
    deny.policy.rules[0].action = Action::Deny;
    assert!(rule_operations(&Planner::plan(&deny), "r1").iter().all(|operation| matches!(
        operation,
        PlanOperation::EnsureRule { destination_interfaces, .. } if destination_interfaces.is_empty()
    )));
}

#[test]
fn v2_docker_allow_to_a_host_network_container_is_refused() {
    // A host-network container listens on this host's addresses: the allow
    // would be host-wide, with no evidence of which listeners are its own.
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy = v2_policy(&v2_rule("zone:lan", "docker:hostnet", "allow"));
    let mut docker = fixture.observation.docker();
    docker.containers = vec![host_network_container()];
    fixture.observation =
        snapshot::ObservationSnapshot::compose(docker, fixture.observation.host());
    let plan = Planner::plan(&fixture);
    assert!(rule_operations(&plan, "r1").is_empty());
    assert!(
        blocked_reasons(&plan).iter().any(|reason| matches!(
            reason,
            BlockReason::Unknown { detail }
                if detail.contains("host network namespace") && detail.contains("host:self")
        )),
        "{:?}",
        plan.applicability
    );
}

/// A rule whose protocol and source share no family matches nothing: it is
/// refused, never planned without a source match (#65 stage-2 audit).
#[test]
fn protocol_and_source_families_are_intersected_before_planning() {
    let zones = "[zones.v4only]\nsubnets = [\"192.0.2.0/24\"]\n\n[zones.v6only]\nsubnets = [\"2001:db8::/64\"]\n\n[zones.v4if]\ninterfaces = [\"eth1\"]\nsubnets = [\"192.0.2.0/24\"]\n\n[zones.dual]\nsubnets = [\"192.0.2.0/24\", \"2001:db8::/64\"]\n";
    let rule = |source: &str, protocol: &str| {
        format!(
            "[[rules]]\nid = \"r1\"\nsource = \"{source}\"\ndestination = \"host:self\"\nprotocol = \"{protocol}\"\naction = \"allow\"\npriority = 10\n"
        )
    };
    let families = |plan: &DiagnosticPlan| {
        rule_operations(plan, "r1")
            .iter()
            .map(|operation| match operation {
                PlanOperation::EnsureRule {
                    family,
                    source_subnets,
                    ..
                } => {
                    // Every planned family carries a source match of it.
                    assert!(
                        !source_subnets.is_empty()
                            && source_subnets
                                .iter()
                                .all(|net| net.addr().is_ipv4() == (*family == AddressFamily::Ipv4)),
                        "{operation:?}"
                    );
                    *family
                }
                _ => unreachable!(),
            })
            .collect::<Vec<_>>()
    };
    // ICMPv6 from IPv4-only subnets, and ICMP from IPv6-only ones (with or
    // without interfaces): no family in common, refused.
    for (source, protocol) in [
        ("zone:v4only", "icmpv6"),
        ("zone:v4if", "icmpv6"),
        ("zone:v6only", "icmp"),
    ] {
        let plan = plan_v2(v2_policy_with("allow", zones, &rule(source, protocol)));
        assert!(
            rule_operations(&plan, "r1").is_empty(),
            "{source} {protocol}"
        );
        assert!(
            blocked_reasons(&plan).iter().any(|reason| matches!(
                reason,
                BlockReason::Unknown { detail } if detail.contains("share no address family")
            )),
            "{source} {protocol}: {:?}",
            plan.applicability
        );
    }
    // The family both share is planned, restricted to its subnets.
    let plan = plan_v2(v2_policy_with("allow", zones, &rule("zone:dual", "icmpv6")));
    assert_eq!(families(&plan), vec![AddressFamily::Ipv6]);
    let plan = plan_v2(v2_policy_with("allow", zones, &rule("zone:dual", "icmp")));
    assert_eq!(families(&plan), vec![AddressFamily::Ipv4]);
    // TCP spans both families, but a source with IPv4 subnets only has no
    // IPv6 source: IPv4 alone.
    let plan = plan_v2(v2_policy_with(
        "allow",
        zones,
        &v2_rule("zone:v4if", "host:self", "allow"),
    ));
    assert_eq!(families(&plan), vec![AddressFamily::Ipv4]);
    // A source without subnets has no subnet constraint: both families.
    let plan = plan_v2(v2_policy_with("allow", zones, &rule("zone:lan", "icmpv6")));
    assert!(rule_operations(&plan, "r1").iter().all(|operation| matches!(
        operation,
        PlanOperation::EnsureRule { family: AddressFamily::Ipv6, source_subnets, source_interfaces, .. }
            if source_subnets.is_empty() && !source_interfaces.is_empty()
    )));
    assert!(!rule_operations(&plan, "r1").is_empty());
}

/// The generated v2 operations need the capabilities their matches use, as
/// explicit rules do: conntrack for connection state, interface matching for
/// the input loopback exception and the forward exemption.
#[test]
fn v2_generated_operations_require_conntrack_and_interface_matching() {
    let base = || {
        let mut fixture = input(CapabilityState::Supported);
        fixture.policy = v2_policy_with(
            "deny",
            "[zones.peer]\nsubnets = [\"192.0.2.0/24\"]\n",
            &v2_rule("zone:peer", "host:self", "allow"),
        );
        with_docker_networks(fixture, &[("bridge", "docker0")])
    };
    assert_eq!(
        Planner::plan(&base()).applicability,
        PlanApplicability::Applicable
    );
    for (name, state) in [
        ("conntrack", CapabilityState::Unknown),
        ("conntrack", CapabilityState::Unsupported),
        ("interface_matching", CapabilityState::Unknown),
        ("interface_matching", CapabilityState::Unsupported),
    ] {
        let mut fixture = base();
        match name {
            "conntrack" => fixture.backend.capabilities.conntrack = state,
            _ => fixture.backend.capabilities.interface_matching = state,
        }
        let plan = Planner::plan(&fixture);
        assert!(
            blocked_reasons(&plan).contains(&BlockReason::Capability {
                name: name.into(),
                state,
            }),
            "{name} {state:?}: {:?}",
            plan.applicability
        );
    }
}

/// Container bridges are correlated with their links before a forward
/// default exempts them (#65 stage-2 audit): a bridge link of that name,
/// holding the network's gateway with its subnet's prefix.
#[test]
fn v2_forward_exemption_requires_each_bridge_to_correlate_with_its_link() {
    let base = || {
        let mut fixture = input(CapabilityState::Supported);
        fixture.policy = v2_policy_with("deny", "", &v2_rule("zone:lan", "host:self", "allow"));
        with_docker_networks(
            fixture,
            &[("bridge", "docker0"), ("app", "br-0123456789ab")],
        )
    };
    let plan = Planner::plan(&base());
    assert_eq!(plan.applicability, PlanApplicability::Applicable);
    let refused = |edit: &dyn Fn(
        &mut crate::host::HostNetworkObservation,
        &mut crate::docker::DockerDiscoveryResult,
    )| {
        let mut fixture = base();
        let mut host = fixture.observation.host();
        let mut docker = fixture.observation.docker();
        edit(&mut host, &mut docker);
        fixture.observation = snapshot::ObservationSnapshot::compose(docker, host);
        let plan = Planner::plan(&fixture);
        assert!(
            !plan.operations.iter().any(|operation| matches!(
                operation,
                PlanOperation::ForwardIngressExemption { .. }
            )),
            "{:?}",
            plan.operations
        );
        blocked_reasons(&plan)
            .iter()
            .find_map(|reason| match reason {
                BlockReason::Unknown { detail }
                    if detail.contains("exemption for container traffic") =>
                {
                    Some(detail.clone())
                }
                _ => None,
            })
            .expect("the forward default is refused")
    };
    // The link is missing, not a bridge, or appears twice.
    assert!(
        refused(&|host, _| host
            .interfaces
            .records
            .retain(|link| link.name != "docker0"))
        .contains("not one link")
    );
    assert!(
        refused(&|host, _| {
            for link in &mut host.interfaces.records {
                if link.name == "docker0" {
                    link.kind = None;
                }
            }
        })
        .contains("not a bridge link")
    );
    assert!(
        refused(&|host, _| {
            let mut twin = host.interfaces.records[0].clone();
            twin.index = 300;
            host.interfaces.records.push(twin);
        })
        .contains("not one link")
    );
    // The link does not hold the network's gateway, or holds it with another
    // prefix, or on another link.
    assert!(
        refused(&|host, _| host
            .addresses
            .records
            .retain(|address| address.interface_name.as_deref() != Some("docker0")))
        .contains("does not hold gateway")
    );
    assert!(
        refused(&|host, _| {
            for address in &mut host.addresses.records {
                address.prefix_length = Some(24);
            }
        })
        .contains("does not hold gateway")
    );
    assert!(
        refused(&|host, _| {
            for address in &mut host.addresses.records {
                if address.interface_name.as_deref() == Some("docker0") {
                    address.interface_index = Some(101);
                }
            }
        })
        .contains("does not hold gateway")
    );
    // The network reports no gateway.
    assert!(
        refused(&|_, docker| {
            for network in &mut docker.networks.as_mut().unwrap().networks {
                network.gateways.clear();
            }
        })
        .contains("reports no gateway")
    );
    // Incomplete host interfaces.
    assert!(
        refused(&|host, _| host.interfaces.completeness = crate::host::Completeness::Partial)
            .contains("incomplete")
    );
}

/// INPUT derivation uses local delivery (#65 stage-2 audit): a `cidr:` or
/// `zone:` destination is also planned on INPUT unless no local, broadcast,
/// anycast, or multicast delivery can reach it.
#[test]
fn v2_input_derivation_follows_local_delivery_not_local_sources() {
    use crate::host::{IpFamily, NetworkRoute, RouteType};
    let paths_for = |destination: &str, extra: &[(&str, u8, RouteType)]| {
        let mut fixture = input(CapabilityState::Supported);
        fixture.policy = v2_policy(&v2_rule(
            "zone:lan",
            &format!("cidr:{destination}"),
            "allow",
        ));
        let mut fixture = with_known_local_sources(fixture, &["192.0.2.1"]);
        let mut host = fixture.observation.host();
        for (network, prefix, route_type) in extra {
            let address: IpAddr = network.parse().unwrap();
            host.routes.records.push(NetworkRoute {
                family: if address.is_ipv4() {
                    IpFamily::Ipv4
                } else {
                    IpFamily::Ipv6
                },
                destination: address,
                prefix_length: *prefix,
                gateway: None,
                interface_index: Some(2),
                interface_name: Some("eth0".into()),
                table: Some(255),
                metric: None,
                route_type: *route_type,
            });
        }
        fixture.observation =
            snapshot::ObservationSnapshot::compose(fixture.observation.docker(), host);
        rule_operations(&Planner::plan(&fixture), "r1")
            .iter()
            .filter_map(|operation| match operation {
                PlanOperation::EnsureRule { path, .. } => Some(*path),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    // A remote network: FORWARD only.
    assert_eq!(paths_for("198.51.100.0/24", &[]), vec![PacketPath::Forward]);
    // A broadcast route in the local table (not a local source): INPUT too.
    assert_eq!(
        paths_for(
            "198.51.100.0/24",
            &[("198.51.100.255", 32, RouteType::Broadcast)]
        ),
        vec![PacketPath::Forward, PacketPath::Input]
    );
    // Multicast and the limited broadcast are always delivered locally.
    assert_eq!(
        paths_for("239.1.0.0/16", &[]),
        vec![PacketPath::Forward, PacketPath::Input]
    );
    assert_eq!(
        paths_for("255.255.255.255/32", &[]),
        vec![PacketPath::Forward, PacketPath::Input]
    );
    // An anycast route (IPv6 subnet-router anycast).
    assert_eq!(
        paths_for(
            "2001:db8:7::/64",
            &[("2001:db8:7::", 128, RouteType::Anycast)]
        ),
        vec![PacketPath::Forward, PacketPath::Input]
    );
    assert_eq!(paths_for("2001:db8:7::/64", &[]), vec![PacketPath::Forward]);
}

/// The plan lists every Docker publication a v2 deny default closes, with
/// the allows that reopen it (ADR-0007 4.5).
#[test]
fn v2_deny_default_lists_the_publications_it_closes() {
    let mut fixture = planner_golden_input("docker-native-nftables");
    fixture.policy.version = 2;
    fixture.policy.default_action = Action::Deny;
    fixture.policy.rules[0].action = Action::Allow;
    let fixture = with_docker_networks(fixture, &[("bridge", "docker0")]);
    let plan = Planner::plan(&fixture);
    assert!(!plan.forward_default_closures.is_empty());
    assert!(
        plan.forward_default_closures
            .iter()
            .all(|closure| closure.allowed_by == vec!["r1".to_owned()])
    );
    // Without an allow, every publication is closed to forwarded traffic,
    // never "to every source": the exempted bridges and this host still
    // reach it (#65 stage-2 re-audit, H2).
    let mut closed = fixture.clone();
    closed.policy.rules[0].action = Action::Deny;
    let plan = Planner::plan(&closed);
    assert!(!plan.forward_default_closures.is_empty());
    for closure in &plan.forward_default_closures {
        assert!(closure.allowed_by.is_empty());
        let rendered = closure.rendered();
        assert!(
            rendered.contains("closed to forwarded traffic, except from the exempted container bridges (and traffic from this host)")
                && !rendered.contains("every source"),
            "{rendered}"
        );
    }
    // An allow default closes nothing, and the JSON field is absent.
    let mut open = fixture.clone();
    open.policy.default_action = Action::Allow;
    let plan = Planner::plan(&open);
    assert!(plan.forward_default_closures.is_empty());
    assert!(
        !serde_json::to_string(&plan)
            .unwrap()
            .contains("forward_default_closures")
    );
}

fn host_network_container() -> docker::ContainerObservation {
    docker::ContainerObservation {
        netns: None,
        netns_gap: None,
        names: Vec::new(),
        addresses: Vec::new(),
        logical_identity: Some(docker::LogicalIdentity {
            value: "docker:hostnet".into(),
            source: docker::IdentitySource::ManyfwLabel,
        }),
        instance: docker::ContainerInstance {
            id: "hostnet-1".into(),
            replica_key: "hostnet".into(),
        },
        lifecycle: docker::LifecycleState::Running,
        operational_status: docker::OperationalStatus::Running,
        network_mode: docker::NetworkMode::Host,
        configured_publications: Vec::new(),
        observed_endpoints: Vec::new(),
    }
}

#[test]
fn v2_docker_deny_to_a_host_network_container_is_planned_on_input() {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy = v2_policy(&v2_rule("zone:lan", "docker:hostnet", "deny"));
    let mut docker = fixture.observation.docker();
    docker.containers = vec![host_network_container()];
    fixture.observation =
        snapshot::ObservationSnapshot::compose(docker, fixture.observation.host());
    let plan = Planner::plan(&fixture);
    let operations = rule_operations(&plan, "r1");
    assert!(!operations.is_empty());
    assert!(operations.iter().all(|operation| matches!(
        operation,
        PlanOperation::EnsureRule {
            path: PacketPath::Input,
            publication: None,
            host_port: None,
            destination: Selector::Docker(_),
            ..
        }
    )));
}

#[test]
fn v2_shapes_under_a_v1_label_are_refused_as_needing_schema_v2() {
    for (source, destination) in [
        ("any", "host:self"),
        ("zone:lan", "cidr:192.0.2.0/24"),
        ("zone:lan", "zone:lan"),
        ("host:self", "cidr:192.0.2.0/24"),
        ("host:self", "any"),
    ] {
        let mut policy = v2_policy(&v2_rule(source, destination, "allow"));
        policy.version = 1;
        let plan = plan_v2(policy);
        assert!(
            rule_operations(&plan, "r1").is_empty(),
            "{source} -> {destination}"
        );
        let reasons = blocked_reasons(&plan);
        assert!(
            reasons.iter().any(|reason| matches!(
                reason,
                BlockReason::Unknown { detail } if detail.contains("requires policy schema version 2")
            )),
            "{reasons:?}"
        );
        assert!(
            !reasons
                .iter()
                .any(|reason| matches!(reason, BlockReason::NotYetSupported { .. }))
        );
    }
}

#[test]
fn planner_blocks_no_shape_by_stage_number_since_stage_5() {
    // Stages 2 to 5 are planned: no selector shape is blocked as "not yet
    // supported" any more, `docker:` sources (#65 stage 5) included. What
    // is refused is refused by a shape rule of its own.
    for (source, destination, action) in [
        ("docker:web", "host:self", "allow"),
        ("docker:web", "cidr:192.0.2.0/24", "allow"),
        ("zone:lan", "host:self", "allow"),
        ("any", "cidr:192.0.2.0/24", "deny"),
        ("host:self", "any", "deny"),
    ] {
        let plan = plan_v2(v2_policy(&v2_rule(source, destination, action)));
        assert!(
            !blocked_reasons(&plan)
                .iter()
                .any(|reason| matches!(reason, BlockReason::NotYetSupported { .. })),
            "{source} -> {destination}"
        );
    }
    for source in [
        Selector::Docker("web".into()),
        Selector::Host("self".into()),
        Selector::Any,
        Selector::Zone("lan".into()),
    ] {
        for destination in [
            Selector::Docker("db".into()),
            Selector::Host("self".into()),
            Selector::Cidr("192.0.2.0/24".parse().unwrap()),
            Selector::Any,
        ] {
            assert_eq!(
                v2_only_selector_shape("r1", &source, &destination),
                None,
                "{source:?} -> {destination:?}"
            );
        }
    }
}

#[test]
fn planner_refuses_a_v2_reject_default_and_unresolved_v2_host_ids() {
    let mut policy = v2_policy(&v2_rule("zone:lan", "host:self", "allow"));
    policy.default_action = Action::Reject;
    let plan = plan_v2(policy);
    let invalid = "schema v2 default_action = \"reject\" is invalid: schema v2 accepts only \"allow\" or \"deny\"";
    assert!(blocked_reasons(&plan).contains(&BlockReason::Unknown {
        detail: invalid.into()
    }));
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

    // v1 keeps planning any host id.
    let mut v1 = input(CapabilityState::Supported);
    v1.policy.default_action = Action::Allow;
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
fn planner_plans_v2_local_address_with_v1_rules() {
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
        without_connection_state(&Planner::plan(&v2)),
        v1_plan.operations
    );
}

#[test]
fn v2_planner_refuses_a_limited_broadcast_local_address_that_v1_keeps_planning() {
    use crate::transaction::TransactionPlan;
    let broadcast: IpAddr = "255.255.255.255".parse().unwrap();
    let v1 = local_address_input(broadcast);
    assert!(
        Planner::plan(&v1)
            .operations
            .iter()
            .any(|operation| matches!(
                operation,
                PlanOperation::EnsureRule { host_address, .. } if **host_address == Some(broadcast)
            ))
    );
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
    assert!(
        TransactionPlan::from_planner_input(
            &v2,
            "tx".into(),
            "domain".into(),
            "fingerprint".into(),
            10
        )
        .is_err()
    );
}

/// `docker:` source shapes without their owned set: since #65 stage 5 they
/// are planned, but only with the set the planner derives from Docker.
fn docker_source_shapes() -> Vec<(Selector, Selector)> {
    let cidr = || Selector::Cidr("192.0.2.0/24".parse().unwrap());
    let host = || Selector::Host("self".into());
    let docker = || Selector::Docker("web".into());
    vec![(docker(), host()), (docker(), cidr())]
}

fn convert_plan(
    plan: &DiagnosticPlan,
) -> Result<crate::transaction::TransactionPlan, crate::transaction::TransactionError> {
    crate::transaction::TransactionPlan::from_diagnostic_plan(
        plan,
        "tx".into(),
        "domain".into(),
        "fingerprint".into(),
        10,
    )
}

/// An applicable plan of `version` for `zone:lan -> host:self`, its unknowns
/// (the empty snapshot's local-source advisories) cleared, and its
/// transaction.
fn convertible_base(
    version: u32,
) -> (
    PlannerInput,
    DiagnosticPlan,
    crate::transaction::TransactionPlan,
) {
    let mut base = input(CapabilityState::Supported);
    base.policy.version = version;
    base.policy.default_action = Action::Allow;
    base.policy.rules[0].destination = Selector::Host("self".into());
    let mut plan = Planner::plan(&base);
    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "v{version}"
    );
    plan.unknowns.clear();
    plan.local_source_advisories.clear();
    let transaction = convert_plan(&plan).unwrap();
    transaction.validate_for_execution().unwrap();
    (base, plan, transaction)
}

fn reshaped(plan: &DiagnosticPlan, source: &Selector, destination: &Selector) -> DiagnosticPlan {
    let mut plan = plan.clone();
    for operation in &mut plan.operations {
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
    plan
}

fn reshaped_transaction(
    transaction: &crate::transaction::TransactionPlan,
    source: &Selector,
    destination: &Selector,
) -> crate::transaction::TransactionPlan {
    let mut transaction = transaction.clone();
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
    transaction
}

#[track_caller]
fn refused_with(
    result: Result<crate::transaction::TransactionPlan, crate::transaction::TransactionError>,
    expected: &str,
) {
    match result {
        Err(crate::transaction::TransactionError::Backend(detail)) => {
            assert!(detail.contains(expected), "{detail}");
        }
        other => panic!("{expected}: {other:?}"),
    }
}

#[test]
fn no_docker_source_without_its_set_becomes_a_transaction_under_either_version_label() {
    use crate::transaction::TransactionPlan;
    for version in [1, 2] {
        let (base, base_plan, base_transaction) = convertible_base(version);
        for (source, destination) in docker_source_shapes() {
            let label = format!("v{version} {source:?} -> {destination:?}");
            // A v1 label has no v2 layout; a v2 one has no owned set.
            let refusal = if version == 1 {
                "requires the schema v2 chain layout"
            } else {
                "a docker: source carries its owned source set"
            };
            let mut shaped = base.clone();
            shaped.policy.rules[0].source = source.clone();
            shaped.policy.rules[0].destination = destination.clone();
            assert!(
                TransactionPlan::from_planner_input(
                    &shaped,
                    "tx".into(),
                    "domain".into(),
                    "fingerprint".into(),
                    10
                )
                .is_err(),
                "{label}"
            );
            let forged = reshaped(&base_plan, &source, &destination);
            assert_eq!(forged.applicability, PlanApplicability::Applicable);
            refused_with(convert_plan(&forged), "the plan is blocked");
            assert!(
                TransactionPlan::refusal_reasons(&forged)
                    .iter()
                    .any(|reason| reason.contains(refusal)),
                "{label}: {:?}",
                TransactionPlan::refusal_reasons(&forged)
            );
            let transaction = reshaped_transaction(&base_transaction, &source, &destination);
            refused_with(
                transaction
                    .validate_for_execution()
                    .map(|()| transaction.clone()),
                "the plan is blocked",
            );
        }
    }
}

#[test]
fn schema_v2_shapes_need_the_v2_layout_and_their_destination_networks() {
    let (_, v1_plan, v1_transaction) = convertible_base(1);
    let (_, v2_plan, v2_transaction) = convertible_base(2);
    let any = Selector::Any;
    let host = Selector::Host("self".into());
    let cidr = Selector::Cidr("198.51.100.0/24".parse().unwrap());
    // A v1-layout plan (no connection state) never carries a v2 shape.
    for (source, destination) in [(&any, &host), (&Selector::Zone("lan".into()), &cidr)] {
        let forged = reshaped(&v1_plan, source, destination);
        refused_with(convert_plan(&forged), "the plan is blocked");
        assert!(
            crate::transaction::TransactionPlan::refusal_reasons(&forged)
                .iter()
                .any(|reason| reason.contains("requires the schema v2 chain layout")),
            "{source:?} -> {destination:?}"
        );
        let transaction = reshaped_transaction(&v1_transaction, source, destination);
        refused_with(
            transaction
                .validate_for_execution()
                .map(|()| transaction.clone()),
            "the plan is blocked",
        );
    }
    // In the v2 layout an `any` source converts...
    convert_plan(&reshaped(&v2_plan, &any, &host)).unwrap();
    // ...but a `cidr:` destination without its networks never does.
    refused_with(
        convert_plan(&reshaped(&v2_plan, &any, &cidr)),
        "carries no destination networks",
    );
    let transaction = reshaped_transaction(&v2_transaction, &any, &cidr);
    refused_with(
        transaction
            .validate_for_execution()
            .map(|()| transaction.clone()),
        "carries no destination networks",
    );
}

/// v2 planner scenarios with a versioned golden artifact (their v1
/// counterparts are unchanged).
fn v2_golden_input(name: &str) -> PlannerInput {
    match name {
        "v2-forward-cidr-deny-default" => {
            let zones = "[zones.wan]\ninterfaces = [\"eth1\"]\nsubnets = [\"203.0.113.0/24\"]\n";
            let mut fixture = input(CapabilityState::Supported);
            fixture.policy = v2_policy_with(
                "deny",
                zones,
                &format!(
                    "{}\n{}",
                    v2_rule("zone:lan", "host:self", "allow"),
                    v2_rule("any", "zone:wan", "allow")
                        .replace("id = \"r1\"", "id = \"r2\"")
                        .replace("priority = 10", "priority = 20")
                ),
            );
            with_known_local_sources(
                with_docker_networks(fixture, &[("bridge", "docker0")]),
                &["192.0.2.1"],
            )
        }
        "v2-docker-allow-deny-default" => {
            let mut fixture = planner_golden_input("docker-native-nftables");
            fixture.policy.version = 2;
            fixture.policy.default_action = Action::Deny;
            fixture.policy.rules[0].action = Action::Allow;
            with_docker_networks(
                fixture,
                &[("bridge", "docker0"), ("web_net", "br-0123456789ab")],
            )
        }
        // #65 stage 3: OUTPUT denies under an allow default (input default
        // allow, no FORWARD tail); the DNS deny warns because the
        // nameservers were not observed.
        "v2-output-deny-allow-default" => {
            let mut fixture = input(CapabilityState::Supported);
            fixture.policy = v2_policy(&format!(
                "{}\n{}\n{}",
                v2_rule("zone:lan", "host:self", "allow"),
                v2_rule("host:self", "any", "deny")
                    .replace("id = \"r1\"", "id = \"no-smtp\"")
                    .replace("ports = [22]", "ports = [25]")
                    .replace("priority = 10", "priority = 20"),
                v2_rule("host:self", "cidr:198.51.100.0/24", "deny")
                    .replace("id = \"r1\"", "id = \"no-dns\"")
                    .replace("protocol = \"tcp\"", "protocol = \"udp\"")
                    .replace("ports = [22]", "ports = [53]")
                    .replace("priority = 10", "priority = 30"),
            ));
            fixture.backend.observation.hooks.push(HookObservation {
                hook: Hook::Output,
                priority: Some(-100),
                present: CapabilityState::Supported,
            });
            output::with_statements_observed(with_known_local_sources(fixture, &["192.0.2.1"]))
        }
        // #65 stage-3 audit, item 5 (owner decision): an OUTPUT allow to a
        // `docker:` destination is refused in stage 3, the plan blocked
        // with the cidr: suggestion; the deny after it plans as before.
        "v2-output-docker-refused" => {
            let mut fixture = planner_golden_input("docker-native-nftables");
            fixture.policy.version = 2;
            fixture.policy.default_action = Action::Allow;
            let allow = Rule {
                id: "to-web".into(),
                source: Selector::Host("self".into()),
                destination: Selector::Docker("web".into()),
                protocol: Protocol::Tcp,
                ports: PortScope::Specific(vec![PortRange {
                    start: 8080,
                    end: 8080,
                }]),
                action: Action::Allow,
                priority: 10,
            };
            let deny = Rule {
                id: "no-8080".into(),
                destination: Selector::Any,
                action: Action::Deny,
                priority: 20,
                ..allow.clone()
            };
            fixture.policy.rules = vec![allow, deny];
            fixture.backend.observation.hooks.push(HookObservation {
                hook: Hook::Output,
                priority: Some(-100),
                present: CapabilityState::Supported,
            });
            output::with_statements_observed(with_docker_networks(
                fixture,
                &[("bridge", "docker0")],
            ))
        }
        // #65 stage 3: a first-match OUTPUT allow to a zone before a broader
        // deny, under a deny default (INPUT and FORWARD closed, output not);
        // the HTTPS deny warns (it covers no DNS, so the local stub resolver
        // adds none).
        "v2-output-zone-deny-default" => {
            let zones = "[zones.wan]\ninterfaces = [\"eth1\"]\nsubnets = [\"203.0.113.0/24\"]\n";
            let mut fixture = input(CapabilityState::Supported);
            fixture.policy = v2_policy_with(
                "deny",
                zones,
                &format!(
                    "{}\n{}\n{}",
                    v2_rule("zone:lan", "host:self", "allow"),
                    v2_rule("host:self", "zone:wan", "allow")
                        .replace("id = \"r1\"", "id = \"mirror\"")
                        .replace("ports = [22]", "ports = [443]")
                        .replace("priority = 10", "priority = 20"),
                    v2_rule("host:self", "any", "deny")
                        .replace("id = \"r1\"", "id = \"no-https\"")
                        .replace("ports = [22]", "ports = [443]")
                        .replace("priority = 10", "priority = 30"),
                ),
            );
            fixture.backend.observation.hooks.push(HookObservation {
                hook: Hook::Output,
                priority: Some(-100),
                present: CapabilityState::Supported,
            });
            let fixture = with_known_local_sources(
                with_docker_networks(fixture, &[("bridge", "docker0")]),
                &["192.0.2.1"],
            );
            let mut host = fixture.observation.host();
            host.resolvers =
                crate::host::ResolverObservation::Nameservers(vec!["127.0.0.53".parse().unwrap()]);
            output::with_statements_observed(PlannerInput {
                observation: snapshot::ObservationSnapshot::compose(
                    fixture.observation.docker(),
                    host,
                ),
                ..fixture
            })
        }
        _ => panic!("unknown v2 golden scenario {name}"),
    }
}

#[test]
fn v2_planner_scenarios_match_versioned_golden_artifacts() {
    for name in [
        "v2-forward-cidr-deny-default",
        "v2-docker-allow-deny-default",
        "v2-output-deny-allow-default",
        "v2-output-zone-deny-default",
        "v2-output-docker-refused",
    ] {
        let plan = Planner::plan(&v2_golden_input(name));
        if name.ends_with("-refused") {
            assert!(
                matches!(plan.applicability, PlanApplicability::Blocked { .. }),
                "{name}: {:?}",
                plan.applicability
            );
        } else {
            assert_eq!(
                plan.applicability,
                PlanApplicability::Applicable,
                "{name}: {:?}",
                plan.unknowns
            );
        }
        let actual = serde_json::to_string_pretty(&plan).unwrap() + "\n";
        crate::test_support::assert_golden("planner", name, &actual);
    }
}

/// v1 safety exception (owner decision 2026-12-04, #65 stage-2 re-audit):
/// an ICMPv6 rule from a zone whose subnets are IPv4 only is refused under
/// schema v1 too. The earlier v1 operation matched only the zone's
/// interface for IPv6, admitting every IPv6 source on it, more than the
/// policy names.
#[test]
fn v1_icmpv6_from_an_ipv4_only_zone_is_refused_as_a_safety_exception() {
    let mut fixture = input(CapabilityState::Supported);
    assert_eq!(fixture.policy.version, 1);
    let zone = fixture.policy.zones.get_mut("lan").unwrap();
    zone.subnets = vec!["192.0.2.0/24".parse().unwrap()];
    assert!(!zone.interfaces.is_empty());
    let rule = &mut fixture.policy.rules[0];
    rule.protocol = Protocol::Icmpv6;
    rule.ports = PortScope::NotApplicable;
    rule.action = Action::Allow;
    let plan = Planner::plan(&fixture);
    assert!(rule_operations(&plan, "r1").is_empty());
    assert!(
        blocked_reasons(&plan).contains(&BlockReason::Unknown {
            detail: "rule r1: protocol icmpv6 (IPv6) and the subnets of its source share no address family, so it matches nothing; add a source subnet of that family or remove the rule".into(),
        }),
        "{:?}",
        plan.applicability
    );
    // ICMP from the same zone stays planned, restricted to its subnets.
    let mut icmp = fixture.clone();
    icmp.policy.rules[0].protocol = Protocol::Icmp;
    let plan = Planner::plan(&icmp);
    assert!(
        rule_operations(&plan, "r1")
            .iter()
            .all(|operation| matches!(
                operation,
                PlanOperation::EnsureRule { family: AddressFamily::Ipv4, source_subnets, .. }
                    if !source_subnets.is_empty()
            ))
    );
    assert!(!rule_operations(&plan, "r1").is_empty());
}

/// #65 stage-2 re-audit: the closure list follows the effective first-match
/// FORWARD rules: a `cidr:` allow holding the translated target reopens the
/// publication, and a higher-priority deny makes it uncertain, never
/// closed or reopened by an allow it shadows.
#[test]
fn closures_follow_the_effective_first_match_forward_rules() {
    let base = || {
        let mut fixture = planner_golden_input("docker-native-nftables");
        fixture.policy.version = 2;
        fixture.policy.default_action = Action::Deny;
        fixture.policy.rules[0].action = Action::Allow;
        fixture
    };
    let ipv4 = |plan: &DiagnosticPlan| {
        plan.forward_default_closures
            .iter()
            .find(|closure| closure.family == AddressFamily::Ipv4)
            .cloned()
            .unwrap()
    };
    let target_network = |cidr: &str, action: Action, priority: u32, id: &str| Rule {
        id: id.into(),
        source: Selector::Cidr("198.51.100.0/24".parse().unwrap()),
        destination: Selector::Cidr(cidr.parse().unwrap()),
        protocol: Protocol::Tcp,
        ports: PortScope::Specific(vec![crate::PortRange {
            start: 8080,
            end: 8080,
        }]),
        action,
        priority,
    };
    // A cidr: allow holding the container address, with no docker: allow.
    let mut cidr = base();
    cidr.policy.rules = vec![target_network(
        "172.18.0.0/16",
        Action::Allow,
        10,
        "cidr-allow",
    )];
    let plan = Planner::plan(&with_docker_networks(cidr, &[("bridge", "docker0")]));
    let closure = ipv4(&plan);
    assert_eq!(closure.allowed_by, vec!["cidr-allow".to_owned()]);
    assert_eq!(closure.coverage, ClosureCoverage::Reopened);
    // A cidr: allow for another network does not reopen it.
    let mut elsewhere = base();
    elsewhere.policy.rules = vec![target_network("10.9.0.0/16", Action::Allow, 10, "other")];
    let plan = Planner::plan(&with_docker_networks(elsewhere, &[("bridge", "docker0")]));
    assert_eq!(ipv4(&plan).coverage, ClosureCoverage::Closed);
    // A higher-priority deny covering the target shadows the docker: allow
    // (at least for the sources they share): uncertain, not reopened.
    let mut shadowed = base();
    shadowed.policy.rules[0].priority = 20;
    shadowed.policy.rules.push(target_network(
        "172.18.0.0/16",
        Action::Deny,
        10,
        "deny-first",
    ));
    let plan = Planner::plan(&with_docker_networks(shadowed, &[("bridge", "docker0")]));
    let closure = ipv4(&plan);
    assert!(
        matches!(&closure.coverage, ClosureCoverage::Uncertain { reason }
            if reason.contains("deny-first") && reason.contains("r1")),
        "{closure:?}"
    );
    assert!(closure.allowed_by.is_empty());
    assert!(closure.rendered().contains("coverage uncertain"));
    assert!(!closure.rendered().contains("closed to forwarded traffic"));
    // The same deny after the allow: the allow reopens it.
    let mut after = base();
    after.policy.rules[0].priority = 10;
    after.policy.rules.push(target_network(
        "172.18.0.0/16",
        Action::Deny,
        20,
        "deny-after",
    ));
    let plan = Planner::plan(&with_docker_networks(after, &[("bridge", "docker0")]));
    assert_eq!(ipv4(&plan).coverage, ClosureCoverage::Reopened);
}

/// #65 stage-2 third audit: closure coverage evaluates address and bridge on
/// the same attachment, and takes the rules in the order the layout emits
/// them (equal priority: rule id).
#[test]
fn closures_use_one_attachment_at_a_time_and_the_emitted_rule_order() {
    use crate::docker::{
        CollectionOutcome, ContainerAddress, FieldProvenance, NetworkBridge, NetworkDiscovery,
        NetworkObservation,
    };
    use crate::docker::{
        ContainerInstance, ContainerObservation, HostBinding, IpFamily, LifecycleState,
        LogicalIdentity, NetworkMode, ObservedPublishedEndpoint, OperationalStatus,
        PublicationMechanism, TransportProtocol,
    };
    let container_port = 80;
    let mut docker = crate::fixtures::docker_result();
    // Two attachments: 172.20.0.5 on `front` (br-front), 172.21.0.5 on
    // `back` (br-back).
    docker.containers = vec![ContainerObservation {
        netns: None,
        netns_gap: None,
        names: Vec::new(),
        addresses: Vec::new(),
        logical_identity: Some(LogicalIdentity {
            value: "docker:multi".into(),
            source: crate::docker::IdentitySource::ManyfwLabel,
        }),
        instance: ContainerInstance {
            id: "multi-1".into(),
            replica_key: "multi".into(),
        },
        lifecycle: LifecycleState::Running,
        operational_status: OperationalStatus::Running,
        network_mode: NetworkMode::Bridge,
        configured_publications: Vec::new(),
        observed_endpoints: vec![ObservedPublishedEndpoint {
            instance_id: "multi-1".into(),
            host: HostBinding {
                address: Some("198.18.51.1".parse().unwrap()),
                port: 8080,
            },
            container_port,
            container_addresses: vec![
                ContainerAddress {
                    network: "front".into(),
                    address: "172.20.0.5".parse().unwrap(),
                    provenance: FieldProvenance::DockerInspection,
                },
                ContainerAddress {
                    network: "back".into(),
                    address: "172.21.0.5".parse().unwrap(),
                    provenance: FieldProvenance::DockerInspection,
                },
            ],
            protocol: TransportProtocol::Tcp,
            family: IpFamily::Ipv4,
            network_mode: NetworkMode::Bridge,
            mechanism: PublicationMechanism::Nat,
            provenance: FieldProvenance::PortBinding,
        }],
    }];
    docker.networks = Some(NetworkDiscovery {
        outcome: CollectionOutcome::Complete,
        networks: [
            ("front", "br-front", "172.20.0.0/16"),
            ("back", "br-back", "172.21.0.0/16"),
        ]
        .into_iter()
        .map(|(name, bridge, subnet)| NetworkObservation {
            id: None,
            name: name.into(),
            driver: "bridge".into(),
            bridge: NetworkBridge::Interface(bridge.into()),
            subnets: vec![subnet.parse().unwrap()],
            gateways: Vec::new(),
        })
        .collect(),
    });
    let rule = |id: &str, action: Action, priority: u32, subnet: &str, bridge: Option<&str>| {
        PlanOperation::EnsureRule {
            excluded_destination_interfaces: Box::new(Vec::new()),
            source_set: None,
            rule_id: id.into(),
            source: Selector::Cidr("198.51.100.0/24".parse().unwrap()),
            source_interfaces: Vec::new(),
            source_subnets: Box::new(vec!["198.51.100.0/24".parse().unwrap()]),
            destination: Selector::Cidr(subnet.parse().unwrap()),
            priority,
            requires_dnat_original_destination: false,
            requires_conntrack: true,
            path: PacketPath::Forward,
            family: AddressFamily::Ipv4,
            action,
            protocol: Protocol::Tcp,
            ports: PortScope::Any,
            host_port: None,
            container_port: None,
            publication: None,
            container_targets: Box::new(Vec::new()),
            host_address: Box::new(None),
            managed_resource: Some("manyfw-forward-ipv4".into()),
            destination_subnets: Box::new(vec![subnet.parse().unwrap()]),
            destination_interfaces: Box::new(
                bridge
                    .map(|bridge| vec![InterfaceSelector::Exact(bridge.into())])
                    .unwrap_or_default(),
            ),
            excluded_source_interfaces: Box::default(),
        }
    };
    let default = PlanOperation::SetManagedDefault {
        action: Action::Deny,
        path: PacketPath::Forward,
        family: AddressFamily::Ipv4,
        managed_resource: Some("manyfw-forward-ipv4".into()),
    };
    let closure = |rules: Vec<PlanOperation>| {
        let mut operations = rules;
        operations.push(default.clone());
        let closures = publication_closures(&operations, &docker);
        closures
            .into_iter()
            .find(|closure| {
                closure.family == AddressFamily::Ipv4 && closure.container_port == container_port
            })
            .unwrap()
    };
    // Crossed: the front address with the back bridge matches neither
    // attachment (a packet translated to 172.20.0.5 leaves on br-front).
    assert_eq!(
        closure(vec![rule(
            "crossed",
            Action::Allow,
            10,
            "172.20.0.5/32",
            Some("br-back")
        )])
        .coverage,
        ClosureCoverage::Closed
    );
    // The same attachment's address and bridge: it matches that attachment
    // only, so it may not match the translated one.
    let partial = closure(vec![rule(
        "front",
        Action::Allow,
        10,
        "172.20.0.5/32",
        Some("br-front"),
    )]);
    assert!(
        matches!(&partial.coverage, ClosureCoverage::Uncertain { reason }
            if reason.contains("covers only some")),
        "{partial:?}"
    );
    // Both attachments covered: reopened.
    assert_eq!(
        closure(vec![rule("both", Action::Allow, 10, "172.16.0.0/12", None)]).coverage,
        ClosureCoverage::Reopened
    );
    // Equal priority: the deny whose rule id sorts first is emitted first and
    // shadows the allow; one that sorts after does not.
    let first = closure(vec![
        rule("m-allow", Action::Allow, 10, "172.16.0.0/12", None),
        rule("a-deny", Action::Deny, 10, "172.16.0.0/12", None),
    ]);
    assert!(
        matches!(&first.coverage, ClosureCoverage::Uncertain { reason }
            if reason.contains("a-deny precedes allow rule m-allow")),
        "{first:?}"
    );
    assert_eq!(
        closure(vec![
            rule("m-allow", Action::Allow, 10, "172.16.0.0/12", None),
            rule("z-deny", Action::Deny, 10, "172.16.0.0/12", None),
        ])
        .coverage,
        ClosureCoverage::Reopened
    );
}

mod bare_host;
mod docker_source;
mod nat;
mod output;

/// Discovery now serializes each container's names and network namespace
/// identity (when it has any), which changes the input fingerprint of a freshly built bundle. Names are only
/// read by the `container:<name>` namespace resolution of a `docker:` source;
/// for every other scenario they change nothing a plan emits: v1 and v2 plans
/// are identical (operations, explanations, diagnostics) with the names
/// observed or not, the fingerprint aside, and a container without names
/// serializes exactly as before (#65 stage-5 audit; documented in the
/// specification as an observation format change, not policy behaviour).
#[test]
fn container_names_change_the_input_fingerprint_and_nothing_emitted() {
    // Names, and the network namespace identity of every container (all in ONE
    // namespace in the second variant: for a policy with no `docker:` source
    // nothing reads sharing, so it still emits the same).
    let with_names = |input: PlannerInput, one_namespace: bool| {
        let mut docker = input.observation.docker();
        for (index, container) in docker.containers.iter_mut().enumerate() {
            container.names = vec![format!("name-{}", container.instance.id)];
            container.netns = Some(docker::NetnsIdentity {
                dev: 4,
                ino: if one_namespace { 1 } else { 100 + index as u64 },
            });
            container.netns_gap = (index % 2 == 1).then(|| "gap-text-never-emitted".into());
        }
        PlannerInput {
            observation: snapshot::ObservationSnapshot::compose(docker, input.observation.host()),
            ..input
        }
    };
    let emitted = |plan: &DiagnosticPlan| {
        let mut value = serde_json::to_value(plan).unwrap();
        value["preconditions"]
            .as_object_mut()
            .unwrap()
            .remove("input_fingerprint");
        value
    };
    let mut inputs = Vec::new();
    for name in [
        "v2-forward-cidr-deny-default",
        "v2-docker-allow-deny-default",
        "v2-output-deny-allow-default",
        "v2-output-zone-deny-default",
    ] {
        inputs.push((name.to_owned(), v2_golden_input(name)));
    }
    for name in [
        "docker-iptables",
        "docker-native-nftables",
        "docker-userland-proxy",
    ] {
        inputs.push((
            format!("v1 {name}"),
            with_docker_networks(
                planner_golden_input(name),
                &[("bridge", "docker0"), ("web_net", "br-0123456789ab")],
            ),
        ));
    }
    let mut with_containers = 0;
    let mut fingerprints_changed = 0;
    for (name, input) in inputs {
        let plain = Planner::plan(&input);
        let named_input = with_names(input.clone(), false);
        let named = Planner::plan(&named_input);
        assert_eq!(emitted(&plain), emitted(&named), "{name}");
        let one = Planner::plan(&with_names(input.clone(), true));
        assert_eq!(emitted(&plain), emitted(&one), "{name}: one namespace");
        for plan in [&named, &one] {
            let operations = serde_json::to_string(&plan.operations).unwrap();
            assert!(
                !operations.contains("name-") && !operations.contains("gap-text"),
                "{name}: an operation carries a container name or a namespace reason"
            );
        }
        if !input.observation.docker().containers.is_empty() {
            with_containers += 1;
            let fingerprint = |plan: &DiagnosticPlan| {
                serde_json::to_value(plan).unwrap()["preconditions"]["input_fingerprint"].clone()
            };
            if fingerprint(&plain) != fingerprint(&named) {
                fingerprints_changed += 1;
            }
        }
    }
    assert!(with_containers > 0, "the comparison saw no container");
    // The input fingerprint binds the observation, names included.
    assert_eq!(fingerprints_changed, with_containers);
    // A container without names or a namespace identity serializes as it
    // always did.
    let plain_docker = serde_json::to_string(
        &v2_golden_input("v2-docker-allow-deny-default")
            .observation
            .docker(),
    )
    .unwrap();
    assert!(!plain_docker.contains("\"names\"") && !plain_docker.contains("netns"));
}

/// Discovery now serializes each Docker network's ID, which changes the input
/// fingerprint of a freshly built bundle. It must change nothing a plan
/// emits for an operation that does not consume it: for the same topology,
/// with the IDs observed or not, every v1 and v2 scenario plans identically
/// (operations, explanations, diagnostics), the fingerprint aside (#65
/// stage-5 re-audit).
#[test]
fn network_ids_change_the_input_fingerprint_and_nothing_emitted() {
    let without_ids = |input: PlannerInput| {
        let mut docker = input.observation.docker();
        if let Some(networks) = docker.networks.as_mut() {
            for network in &mut networks.networks {
                network.id = None;
            }
        }
        PlannerInput {
            observation: snapshot::ObservationSnapshot::compose(docker, input.observation.host()),
            ..input
        }
    };
    let emitted = |plan: &DiagnosticPlan| {
        let mut value = serde_json::to_value(plan).unwrap();
        value["preconditions"]
            .as_object_mut()
            .unwrap()
            .remove("input_fingerprint");
        value
    };
    let mut compared = 0;
    // The v2 scenarios that observe networks, and v1 scenarios with the same
    // networks observed.
    let mut inputs = Vec::new();
    for name in [
        "v2-forward-cidr-deny-default",
        "v2-docker-allow-deny-default",
        "v2-output-deny-allow-default",
        "v2-output-zone-deny-default",
    ] {
        inputs.push((name.to_owned(), v2_golden_input(name)));
    }
    for name in [
        "docker-iptables",
        "docker-native-nftables",
        "docker-userland-proxy",
    ] {
        inputs.push((
            format!("v1 {name}"),
            with_docker_networks(
                planner_golden_input(name),
                &[("bridge", "docker0"), ("web_net", "br-0123456789ab")],
            ),
        ));
    }
    for (name, input) in inputs {
        let with_ids = Planner::plan(&input);
        let without = Planner::plan(&without_ids(input.clone()));
        assert_eq!(emitted(&with_ids), emitted(&without), "{name}");
        // A v1 policy consumes no network: its fingerprint-free plan is also
        // what it was before IDs were observed, and a v2 plan with no
        // docker: source carries no ID.
        assert!(
            !serde_json::to_string(&with_ids.operations)
                .unwrap()
                .contains("\"id\""),
            "{name}: an operation carries a network id"
        );
        compared += 1;
    }
    assert_eq!(compared, 7);
}

/// A refusal for incomplete host data names what is incomplete: the
/// limitation kinds and what the reader saw, never just the dimension.
#[test]
fn an_incomplete_host_dimension_refusal_names_the_kind_and_trigger() {
    use crate::host::{
        CollectionOutcome, Completeness, DiagnosticCode, Dimension, DiscoveryDiagnostic, Limitation,
    };
    let refusal = |limitation: Limitation, messages: &[String]| {
        let mut input = input(CapabilityState::Supported);
        let mut host = input.observation.host();
        host.routes.completeness = Completeness::Partial;
        host.routes.outcome = CollectionOutcome::Partial;
        host.routes.limitations = vec![
            Limitation::CurrentNamespaceOnly,
            Limitation::PolicyRoutingIncomplete,
            limitation,
        ];
        for message in messages {
            host.diagnostics.push(DiscoveryDiagnostic {
                code: DiagnosticCode::CollectionError,
                message: message.clone(),
                dimension: Dimension::Routes,
            });
        }
        host.diagnostics.push(DiscoveryDiagnostic {
            code: DiagnosticCode::CollectionError,
            message: "about listeners".into(),
            dimension: Dimension::Listeners,
        });
        input.observation =
            crate::snapshot::ObservationSnapshot::compose(input.observation.docker(), host);
        let PlanApplicability::Blocked { reasons } = Planner::plan(&input).applicability else {
            panic!("incomplete routes must block");
        };
        reasons
            .into_iter()
            .find_map(|reason| match reason {
                BlockReason::ObservationIncomplete { detail } if detail.starts_with("host ") => {
                    Some(detail)
                }
                _ => None,
            })
            .unwrap()
    };
    for kind in [
        Limitation::UnsupportedDimension,
        Limitation::MalformedSource,
        Limitation::NetlinkUnavailable,
        Limitation::CollectionInterrupted,
        Limitation::SourceDivergence,
        Limitation::TemporalInconsistency,
        Limitation::PermissionDenied,
        Limitation::NamespaceNotVerified,
        Limitation::ProcfsUnavailable,
    ] {
        let detail = refusal(kind.clone(), &[]);
        assert_eq!(
            detail,
            format!("host routes observation is incomplete or unavailable (limitations: {kind:?})")
        );
    }
    assert_eq!(
        refusal(
            Limitation::UnsupportedDimension,
            &[
                "route 198.51.100.0/24 table 254 type Unicast (IPv4): attribute RTA_MARK (16)"
                    .into()
            ]
        ),
        "host routes observation is incomplete or unavailable (limitations: UnsupportedDimension; route 198.51.100.0/24 table 254 type Unicast (IPv4): attribute RTA_MARK (16))"
    );
    let long = (0..40)
        .map(|index| format!("route {index} {}", "y".repeat(200)))
        .collect::<Vec<_>>();
    let detail = refusal(Limitation::UnsupportedDimension, &long);
    assert!(detail.len() <= 1100, "{}", detail.len());
    assert!(detail.ends_with("...)"), "{detail}");
}

/// One foreign INPUT base chain of `rules`.
fn input_chain(priority: i32, policy_drop: bool, rules: Vec<Vec<RuleItem>>) -> ForeignChain {
    ForeignChain {
        source: "nftables".into(),
        family: "inet".into(),
        table: "other".into(),
        name: format!("input{priority}"),
        base: Some(BaseChainHook {
            hook: Hook::Input,
            priority: Some(priority),
            policy_drop,
            kind: Some("filter".into()),
        }),
        rules: rules
            .into_iter()
            .enumerate()
            .map(|(index, items)| ForeignRule {
                handle: Some(index as u64 + 1),
                items,
            })
            .collect(),
    }
}

fn statement(statement: Statement) -> Vec<RuleItem> {
    vec![RuleItem::Statement(statement)]
}

/// What a boot restore may proceed beside: drops and rejects, certain or not,
/// that reach what an allow rule accepts, and nothing else.
#[test]
fn only_drops_and_rejects_are_shadowed_allows() {
    let operations = Planner::plan(&input(CapabilityState::Supported)).operations;
    let judge = |chains: Vec<ForeignChain>| {
        let ruleset = ForeignRuleset {
            statements_observed: true,
            chains,
            ..ForeignRuleset::default()
        };
        analyze_foreign_state(&operations, &[], Some(&ruleset))
    };
    let undecided = vec![
        RuleItem::Match(Condition::Opaque {
            detail: "limit".into(),
        }),
        RuleItem::Statement(Statement::Drop),
    ];
    for (name, chain) in [
        (
            "drop",
            input_chain(0, false, vec![statement(Statement::Drop)]),
        ),
        (
            "reject",
            input_chain(0, false, vec![statement(Statement::Reject)]),
        ),
        ("policy", input_chain(0, true, vec![])),
        ("undecided", input_chain(0, false, vec![undecided])),
    ] {
        let analysis = judge(vec![chain]);
        assert!(analysis.refusal().is_some(), "{name}");
        let shadowed = analysis.only_shadowed_allows().expect(name);
        assert_eq!(shadowed.len(), 1, "{name}: {shadowed:?}");
        assert_eq!(shadowed[0].rule, "r1");
        assert!(shadowed[0].finding.contains("allow rule r1 "), "{name}");
    }
    assert_eq!(judge(vec![]).only_shadowed_allows(), Some(Vec::new()));

    let other = [
        Statement::Unknown {
            detail: "a queue statement".into(),
        },
        Statement::Jump {
            target: "missing".into(),
        },
        Statement::Translate {
            kind: TranslationKind::Redirect,
            family: None,
            address: None,
            port: Some(2222),
            literal: true,
        },
        Statement::Rewrite {
            field: RewriteField::DestinationPort,
            address: None,
            port: Some(2222),
            detail: "a rewrite".into(),
        },
    ];
    for unread in other {
        let mut chain = input_chain(-400, false, vec![statement(unread.clone())]);
        chain.base.as_mut().unwrap().hook = Hook::Prerouting;
        let analysis = judge(vec![
            chain,
            input_chain(0, false, vec![statement(Statement::Drop)]),
        ]);
        assert!(analysis.refusal().is_some(), "{unread:?}");
        assert_eq!(analysis.only_shadowed_allows(), None, "{unread:?}");
    }
    let unanalysable = ForeignRuleset {
        statements_observed: true,
        unanalysable: vec!["a table this analysis does not read".into()],
        ..ForeignRuleset::default()
    };
    let analysis = analyze_foreign_state(&operations, &[], Some(&unanalysable));
    assert_eq!(analysis.only_shadowed_allows(), None);
}

fn named_set(condition: Condition) -> RuleItem {
    RuleItem::Match(Condition::NamedSet {
        name: "bans".into(),
        constant: false,
        expires: false,
        condition: Box::new(condition),
    })
}

/// A drop of a named set's sources reaches an allow only where they overlap,
/// and the finding names the set and one element of it.
#[test]
fn a_named_set_drop_is_judged_element_by_element() {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy.zones.get_mut("lan").unwrap().subnets = vec!["192.0.2.0/24".parse().unwrap()];
    let operations = Planner::plan(&fixture).operations;
    let judge = |negated: bool, networks: &[&str]| {
        let condition = Condition::SourceAddress {
            negated,
            networks: networks.iter().map(|net| net.parse().unwrap()).collect(),
        };
        let rule = vec![named_set(condition), RuleItem::Statement(Statement::Drop)];
        let ruleset = ForeignRuleset {
            statements_observed: true,
            chains: vec![input_chain(0, false, vec![rule])],
            ..ForeignRuleset::default()
        };
        analyze_foreign_state(&operations, &[], Some(&ruleset)).refusal()
    };
    assert_eq!(judge(false, &[]), None, "an empty set matches nothing");
    assert_eq!(judge(false, &["203.0.113.9/32", "198.51.100.0/24"]), None);
    assert_eq!(judge(true, &["192.0.2.0/24"]), None);
    for (negated, networks, words) in [
        (
            false,
            vec!["192.0.2.9/32", "203.0.113.9/32"],
            "(source address in set bans, for example 192.0.2.9)",
        ),
        (true, vec![], "(source address outside set bans)"),
        (
            true,
            vec!["192.0.2.0/25"],
            "(source address outside set bans)",
        ),
    ] {
        let refusal = judge(negated, &networks).expect(words);
        assert!(
            refusal.contains("allow rule r1 conflicts with"),
            "{refusal}"
        );
        assert!(refusal.contains(words), "{words}: {refusal}");
    }
}

/// Thousands of elements: the set arithmetic stays near linear, and leaves
/// exactly what the elements do not cover.
#[test]
fn a_large_named_set_is_judged_exactly() {
    let operations = Planner::plan(&input(CapabilityState::Supported)).operations;
    let networks: Vec<ipnet::IpNet> = (0..4096_u32)
        .map(|index| {
            let address = std::net::Ipv4Addr::from(0x0a00_0000 + index * 2);
            ipnet::IpNet::new(address.into(), 32).unwrap()
        })
        .collect();
    let set = |negated| {
        named_set(Condition::SourceAddress {
            negated,
            networks: networks.clone(),
        })
    };
    let ruleset = ForeignRuleset {
        statements_observed: true,
        chains: vec![input_chain(
            0,
            false,
            vec![
                vec![set(false), RuleItem::Statement(Statement::Drop)],
                vec![set(true), RuleItem::Statement(Statement::Accept)],
                vec![
                    RuleItem::Match(Condition::Family(AddressFamily::Ipv4)),
                    RuleItem::Statement(Statement::Drop),
                ],
            ],
        )],
        ..ForeignRuleset::default()
    };
    let analysis = analyze_foreign_state(&operations, &[], Some(&ruleset));
    // The first rule drops the elements, the second accepts everything else,
    // so the last one is reached by nothing.
    assert_eq!(analysis.blocking.len(), 1, "{:?}", analysis.blocking);
    assert!(analysis.blocking[0].detail.contains("handle 1 "));
}

/// An element that can expire stops shielding what follows its drop.
#[test]
fn an_expiring_element_does_not_shield_what_follows_its_drop() {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy.zones.get_mut("lan").unwrap().subnets = vec!["192.0.2.9/32".parse().unwrap()];
    let operations = Planner::plan(&fixture).operations;
    let reached = |expires: bool| {
        let lookup = RuleItem::Match(Condition::NamedSet {
            name: "bans".into(),
            constant: false,
            expires,
            condition: Box::new(Condition::SourceAddress {
                negated: false,
                networks: vec!["192.0.2.9/32".parse().unwrap()],
            }),
        });
        let ruleset = ForeignRuleset {
            statements_observed: true,
            chains: vec![input_chain(
                0,
                false,
                vec![
                    vec![lookup, RuleItem::Statement(Statement::Drop)],
                    statement(Statement::Drop),
                ],
            )],
            ..ForeignRuleset::default()
        };
        analyze_foreign_state(&operations, &[], Some(&ruleset))
            .blocking
            .len()
    };
    assert_eq!(reached(false), 1);
    assert_eq!(reached(true), 2);
}

/// Host-network containers publish nothing through Docker (owner decision
/// 2026-12-30): their limitation alone leaves Docker's publications observed.
mod host_network_containers {
    use super::*;
    use crate::docker::{
        CollectionOutcome, Completeness, DiagnosticCode, DiscoveryDiagnostic,
        DockerDiscoveryResult, Limitation, NetworkMode,
    };

    const HOSTNET_NAME: &str = "edge\u{1b}[2J";

    fn host_container() -> docker::ContainerObservation {
        let mut container = host_network_container();
        container.names = vec![HOSTNET_NAME.into()];
        container
    }

    /// A deny default over a published bridged container (`docker:web`, host
    /// port 8201 to 8080) and one container on the host's network.
    fn fixture(rules: &str) -> PlannerInput {
        let mut fixture = input(CapabilityState::Supported);
        fixture.policy = v2_policy_with("deny", "", rules);
        let mut fixture = with_docker_networks(fixture, &[("bridge", "docker0")]);
        // The published port's rule needs the hook Docker translates at.
        fixture.backend.observation.hooks.push(HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        });
        let mut docker = fixture.observation.docker();
        let mut web = crate::fixtures::container_with_endpoint(
            "web",
            8201,
            docker::PublicationMechanism::Nat,
        );
        web.logical_identity.as_mut().unwrap().value = "docker:web".into();
        web.observed_endpoints[0].container_addresses[0].address = "172.20.0.2".parse().unwrap();
        docker.containers = vec![web, host_container()];
        docker.outcome = CollectionOutcome::Complete;
        docker.completeness = Completeness::Complete;
        docker.diagnostics.clear();
        docker.limitations = vec![Limitation::HostNetworkRequiresHostDiscovery];
        fixture.observation =
            snapshot::ObservationSnapshot::compose(docker, fixture.observation.host());
        fixture
    }

    fn with_docker(
        mut input: PlannerInput,
        change: impl FnOnce(&mut DockerDiscoveryResult),
    ) -> PlannerInput {
        let mut docker = input.observation.docker();
        change(&mut docker);
        input.observation =
            snapshot::ObservationSnapshot::compose(docker, input.observation.host());
        input
    }

    fn web_rule(action: &str) -> String {
        format!(
            "[[rules]]\nid = \"r1\"\nsource = \"zone:lan\"\ndestination = \"docker:web\"\nprotocol = \"tcp\"\nports = [8080]\naction = \"{action}\"\npriority = 10\n"
        )
    }

    fn details(plan: &DiagnosticPlan) -> String {
        format!("{:?}", blocked_reasons(plan))
    }

    #[test]
    fn a_host_network_gap_alone_plans_the_deny_default_with_a_notice() {
        let plan = Planner::plan(&fixture(&web_rule("allow")));
        assert_eq!(
            plan.applicability,
            PlanApplicability::Applicable,
            "{:?}",
            plan.unknowns
        );
        assert!(!rule_operations(&plan, "r1").is_empty());
        let notices = plan
            .input_warnings
            .iter()
            .filter(|warning| warning.contains("on the host's network"))
            .collect::<Vec<_>>();
        let [notice] = notices.as_slice() else {
            panic!("{:?}", plan.input_warnings);
        };
        assert!(notice.contains("(edge\\u{1b}[2J)"), "{notice}");
        assert!(!notice.contains('\u{1b}') && notice.contains("host:self INPUT rules"));
        // A stopped one listens on nothing, and is not named.
        let stopped = with_docker(fixture(&web_rule("allow")), |docker| {
            docker.containers[1].lifecycle = docker::LifecycleState::Exited;
            docker.containers[1].operational_status = docker::OperationalStatus::Stopped;
        });
        assert!(
            !Planner::plan(&stopped)
                .input_warnings
                .iter()
                .any(|warning| warning.contains("on the host's network"))
        );
    }

    type Change = fn(&mut DockerDiscoveryResult);

    fn diagnose(docker: &mut DockerDiscoveryResult, code: DiagnosticCode, limitation: Limitation) {
        docker.diagnostics.push(DiscoveryDiagnostic {
            code,
            message: "gap".into(),
            instance_id: None,
        });
        docker.limitations.push(limitation);
        docker.outcome = CollectionOutcome::Partial;
        docker.completeness = Completeness::Partial;
    }

    fn other_mode(docker: &mut DockerDiscoveryResult, mode: NetworkMode) {
        let mut other = host_network_container();
        other.logical_identity.as_mut().unwrap().value = "docker:other".into();
        other.instance.id = "other-1".into();
        other.network_mode = mode;
        docker.containers.push(other);
    }

    #[test]
    fn a_host_network_gap_never_hides_another_one() {
        let gaps: [(&str, Change); 11] = [
            ("failed inspection", |docker| {
                diagnose(
                    docker,
                    DiagnosticCode::InspectionFailed,
                    Limitation::InspectionFailed,
                )
            }),
            ("malformed container", |docker| {
                diagnose(
                    docker,
                    DiagnosticCode::MalformedContainer,
                    Limitation::MalformedContainer,
                )
            }),
            ("another limitation", |docker| {
                docker.limitations.push(Limitation::CollectionInterrupted)
            }),
            ("networks not listed", |docker| {
                docker.networks.as_mut().unwrap().outcome = CollectionOutcome::PermissionDenied
            }),
            ("unknown mode", |docker| {
                other_mode(docker, NetworkMode::Unknown(String::new()))
            }),
            ("mode the engine did not report", |docker| {
                other_mode(docker, NetworkMode::Custom("unknown".into()))
            }),
            ("unresolved container: network", |docker| {
                other_mode(docker, NetworkMode::Container("gone".into()))
            }),
            ("host container with a publication", |docker| {
                let endpoints = docker.containers[0].observed_endpoints.clone();
                docker.containers[1].observed_endpoints = endpoints;
            }),
            ("host container with an address", |docker| {
                let addresses = docker.containers[0].observed_endpoints[0]
                    .container_addresses
                    .clone();
                docker.containers[1].addresses = addresses;
            }),
            ("limitation no host container explains", |docker| {
                docker.containers.truncate(1)
            }),
            ("network listing absent", |docker| {
                docker.limitations.push(Limitation::NetworksNotObserved)
            }),
        ];
        let complete = fixture(&web_rule("allow")).observation.docker();
        assert!(docker_complete_except_identities(&complete));
        for (name, change) in gaps {
            let gapped = with_docker(fixture(&web_rule("allow")), change);
            assert!(
                !docker_complete_except_identities(&gapped.observation.docker()),
                "{name}"
            );
            assert_ne!(
                Planner::plan(&gapped).applicability,
                PlanApplicability::Applicable,
                "{name}"
            );
        }
        // Modes that are read, a resolved `container:` network included.
        let resolved = with_docker(fixture(&web_rule("allow")), |docker| {
            other_mode(docker, NetworkMode::Container("hostnet-1".into()));
        });
        assert!(docker_complete_except_identities(
            &resolved.observation.docker()
        ));
    }

    #[test]
    fn a_docker_rule_naming_a_host_network_container_is_refused() {
        let rule = |action: &str| v2_rule("zone:lan", "docker:hostnet", action);
        let plan = Planner::plan(&fixture(&rule("allow")));
        assert!(rule_operations(&plan, "r1").is_empty());
        assert!(details(&plan).contains("host:self"), "{}", details(&plan));
        // Schema v1 plans no INPUT drop for it, so it refuses either action.
        for action in [Action::Allow, Action::Deny] {
            let mut fixture = fixture(&rule("allow"));
            fixture.policy.version = 1;
            fixture.policy.rules[0].action = action;
            let plan = Planner::plan(&fixture);
            assert!(rule_operations(&plan, "r1").is_empty(), "{action:?}");
            assert!(
                details(&plan).contains("host network namespace")
                    && details(&plan).contains("host:self"),
                "{}",
                details(&plan)
            );
        }
        // The v2 drop stays planned on INPUT, and now applies.
        let plan = Planner::plan(&fixture(&rule("deny")));
        assert_eq!(
            plan.applicability,
            PlanApplicability::Applicable,
            "{:?}",
            plan.unknowns
        );
        assert!(
            rule_operations(&plan, "r1")
                .iter()
                .all(|operation| matches!(
                    operation,
                    PlanOperation::EnsureRule {
                        path: PacketPath::Input,
                        ..
                    }
                ))
        );
    }

    /// A replica of `docker:web` named `id`, without publications of its own.
    fn web_replica(
        docker: &mut DockerDiscoveryResult,
        id: &str,
        mode: NetworkMode,
        lifecycle: docker::LifecycleState,
    ) {
        let mut replica = host_network_container();
        replica.logical_identity.as_mut().unwrap().value = "docker:web".into();
        replica.instance.id = id.into();
        replica.names = vec![format!("{id}-name")];
        replica.network_mode = mode;
        replica.lifecycle = lifecycle;
        replica.operational_status = match lifecycle {
            docker::LifecycleState::Running => docker::OperationalStatus::Running,
            docker::LifecycleState::Restarting => docker::OperationalStatus::Restarting,
            docker::LifecycleState::Paused => docker::OperationalStatus::Paused,
            docker::LifecycleState::Unknown => docker::OperationalStatus::Unknown,
            _ => docker::OperationalStatus::Stopped,
        };
        docker.containers.push(replica);
    }

    /// `(INPUT drops of the host's ports, FORWARD drops)` rule `r1` plans.
    fn web_drops(plan: &DiagnosticPlan) -> (usize, usize) {
        let operations = rule_operations(plan, "r1");
        let count = |wanted: PacketPath| {
            operations
                .iter()
                .filter(|operation| {
                    matches!(
                        operation,
                        PlanOperation::EnsureRule { path, publication, .. }
                            if *path == wanted
                                && (wanted == PacketPath::Forward || publication.is_none())
                    )
                })
                .count()
        };
        (count(PacketPath::Input), count(PacketPath::Forward))
    }

    fn v1(rule: &str, change: impl FnOnce(&mut DockerDiscoveryResult)) -> DiagnosticPlan {
        let mut input = with_docker(fixture(&web_rule(rule)), change);
        input.policy.version = 1;
        Planner::plan(&input)
    }

    fn refused(plan: &DiagnosticPlan, words: &str, case: &str) {
        assert_ne!(plan.applicability, PlanApplicability::Applicable, "{case}");
        assert!(rule_operations(plan, "r1").is_empty(), "{case}");
        assert!(details(plan).contains(words), "{case}: {}", details(plan));
    }

    #[test]
    fn a_replica_in_a_host_containers_namespace_is_on_the_host() {
        type Case = (&'static str, Change);
        let running = docker::LifecycleState::Running;
        let cases: [Case; 3] = [
            ("by the target's ID", |docker| {
                web_replica(
                    docker,
                    "web-2",
                    NetworkMode::Container("hostnet-1".into()),
                    docker::LifecycleState::Running,
                )
            }),
            ("by the target's name", |docker| {
                web_replica(
                    docker,
                    "web-2",
                    NetworkMode::Container(HOSTNET_NAME.into()),
                    docker::LifecycleState::Running,
                )
            }),
            ("through a chain", |docker| {
                let mut middle = host_network_container();
                middle.instance.id = "middle-1".into();
                middle.logical_identity.as_mut().unwrap().value = "docker:other".into();
                middle.network_mode = NetworkMode::Container("hostnet-1".into());
                middle.lifecycle = docker::LifecycleState::Exited;
                middle.operational_status = docker::OperationalStatus::Stopped;
                docker.containers.push(middle);
                web_replica(
                    docker,
                    "web-2",
                    NetworkMode::Container("middle-1".into()),
                    docker::LifecycleState::Running,
                )
            }),
        ];
        let _ = running;
        for (case, change) in cases {
            let plan = Planner::plan(&with_docker(fixture(&web_rule("deny")), change));
            assert_eq!(
                plan.applicability,
                PlanApplicability::Applicable,
                "{case}: {}",
                details(&plan)
            );
            let (input, forward) = web_drops(&plan);
            assert!(input > 0 && forward > 0, "{case}: {input} {forward}");
            refused(
                &Planner::plan(&with_docker(fixture(&web_rule("allow")), change)),
                "host:self",
                case,
            );
            for rule in ["allow", "deny"] {
                refused(&v1(rule, change), "host network namespace", case);
            }
        }
    }

    #[test]
    fn a_container_network_that_cannot_be_followed_refuses_the_rule() {
        type Case = (&'static str, Change);
        let cases: [Case; 4] = [
            ("unresolved target", |docker| {
                web_replica(
                    docker,
                    "web-2",
                    NetworkMode::Container("gone".into()),
                    docker::LifecycleState::Running,
                )
            }),
            ("cycle", |docker| {
                for (id, target) in [("web-2", "web-3"), ("web-3", "web-2")] {
                    web_replica(
                        docker,
                        id,
                        NetworkMode::Container(target.into()),
                        docker::LifecycleState::Running,
                    )
                }
            }),
            ("mode the engine did not report", |docker| {
                web_replica(
                    docker,
                    "web-2",
                    NetworkMode::Custom("unknown".into()),
                    docker::LifecycleState::Paused,
                )
            }),
            ("Docker and /proc disagree", |docker| {
                docker.containers[0].netns = Some(docker::NetnsIdentity { dev: 4, ino: 1 });
                web_replica(
                    docker,
                    "web-2",
                    NetworkMode::Container("web".into()),
                    docker::LifecycleState::Running,
                );
                let target = docker.containers[0].instance.id.clone();
                let replica = docker.containers.last_mut().unwrap();
                replica.network_mode = NetworkMode::Container(target);
                replica.netns = Some(docker::NetnsIdentity { dev: 4, ino: 2 });
            }),
        ];
        for (case, change) in cases {
            for rule in ["allow", "deny"] {
                let words = "network namespace of container";
                refused(
                    &Planner::plan(&with_docker(fixture(&web_rule(rule)), change)),
                    words,
                    case,
                );
                refused(&v1(rule, change), words, case);
            }
        }
    }

    #[test]
    fn a_host_replica_that_may_run_is_on_the_host() {
        use docker::LifecycleState::{Exited, Paused, Restarting, Unknown};
        for state in [Paused, Restarting, Unknown, Exited] {
            let change = |docker: &mut DockerDiscoveryResult| {
                web_replica(docker, "web-2", NetworkMode::Host, state)
            };
            let case = format!("{state:?}");
            let deny = Planner::plan(&with_docker(fixture(&web_rule("deny")), change));
            assert_eq!(
                deny.applicability,
                PlanApplicability::Applicable,
                "{case}: {}",
                details(&deny)
            );
            let (input, forward) = web_drops(&deny);
            assert_eq!(input > 0, state != Exited, "{case}");
            assert!(forward > 0, "{case}");
            if state != Exited {
                let allow = Planner::plan(&with_docker(fixture(&web_rule("allow")), change));
                refused(&allow, "host:self", &case);
                for rule in ["allow", "deny"] {
                    refused(&v1(rule, change), "host network namespace", &case);
                }
            }
        }
    }

    #[test]
    fn the_host_network_notice_names_the_containers_sharing_it() {
        let plan = Planner::plan(&with_docker(fixture(&web_rule("allow")), |docker| {
            other_mode(docker, NetworkMode::Container("hostnet-1".into()));
            docker.containers.last_mut().unwrap().names = vec!["sidecar".into()];
        }));
        assert!(
            plan.input_warnings
                .iter()
                .any(|warning| warning.contains("on the host's network")
                    && warning.contains("sidecar")),
            "{:?}",
            plan.input_warnings
        );
    }

    /// Its ports are this host's: the INPUT default closes them unless a
    /// `host:self` allow covers them.
    #[test]
    fn the_input_default_governs_a_host_network_containers_ports() {
        let allowed = |plan: &DiagnosticPlan| {
            plan.operations
                .iter()
                .filter(|operation| {
                    matches!(
                        operation,
                        PlanOperation::EnsureRule {
                            path: PacketPath::Input,
                            action: Action::Allow,
                            ..
                        }
                    )
                })
                .count()
        };
        let closed = Planner::plan(&fixture(&web_rule("allow")));
        assert!(closed.operations.iter().any(|operation| matches!(
            operation,
            PlanOperation::SetManagedDefault {
                action: Action::Deny,
                path: PacketPath::Input,
                ..
            }
        )));
        assert_eq!(allowed(&closed), 0);
        let open = Planner::plan(&fixture(&v2_rule("zone:lan", "host:self", "allow")));
        assert!(allowed(&open) > 0);
    }

    /// A translation collides with what Docker publishes or addresses: a
    /// host-network container has neither.
    #[test]
    fn a_translation_is_not_refused_for_a_host_network_container() {
        let docker = fixture(&web_rule("allow")).observation.docker();
        let translation: PlanOperation = serde_json::from_value(serde_json::json!({
            "EnsureTranslation": {
                "nat_id": "n1", "chain": "Dstnat", "action": "Redirect", "family": "ipv4",
                "source": "Any", "destination": {"Host": "self"}, "protocol": "Tcp",
                "ports": {"Specific": [{"start": 8300, "end": 8300}]}, "to_address": null,
                "to_port": {"start": 8301, "end": 8301}, "priority": 1, "managed_resource": null
            }
        }))
        .unwrap();
        assert_eq!(
            translation_docker_refusal(&translation, &docker, None),
            None
        );
        let mut gapped = docker;
        gapped.limitations.push(Limitation::CollectionInterrupted);
        assert!(translation_docker_refusal(&translation, &gapped, None).is_some());
    }
}
