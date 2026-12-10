//! Schema v2 OUTPUT (#65 stage 3): `host:` sources, `any` destinations,
//! the owned output chain, its default-free layout, the `docker:`
//! destination semantics, the shape guards, and the ADR-0007 4.8 warnings.

use super::*;

/// The fixture with a foreign chain observed on the OUTPUT hook (the
/// evidence an OUTPUT operation requires, like every hook).
fn with_output_hook(mut input: PlannerInput) -> PlannerInput {
    input.backend.observation.hooks.push(HookObservation {
        hook: Hook::Output,
        priority: Some(-100),
        present: CapabilityState::Supported,
    });
    with_statements_observed(input)
}

/// The fixture's foreign rules as a ruleset whose statements were observed
/// (none of them rewrites or translates): an OUTPUT deny needs that
/// evidence (#65 stage-3 re-audit, item 5); a flat projection is not.
pub(super) fn with_statements_observed(mut input: PlannerInput) -> PlannerInput {
    if input.backend.observation.ruleset.is_none() {
        input.backend.observation.ruleset = Some(ForeignRuleset {
            statements_observed: true,
            ..ForeignRuleset::from_flat(&input.backend.observation.rules)
        });
    }
    input
}

fn output_rule(id: &str, destination: &str, protocol: &str, ports: &str, action: &str) -> String {
    let ports = if ports.is_empty() {
        if matches!(protocol, "tcp" | "udp") {
            "port_scope = \"any\"\n".to_owned()
        } else {
            String::new()
        }
    } else {
        format!("ports = [{ports}]\n")
    };
    format!(
        "[[rules]]\nid = \"{id}\"\nsource = \"host:self\"\ndestination = \"{destination}\"\nprotocol = \"{protocol}\"\n{ports}action = \"{action}\"\npriority = 20\n"
    )
}

fn plan_output(default: &str, zones: &str, rules: &str) -> (PlannerInput, DiagnosticPlan) {
    let mut fixture = with_output_hook(input(CapabilityState::Supported));
    fixture.policy = v2_policy_with(default, zones, rules);
    let fixture = with_docker_networks(fixture, &[]);
    let plan = Planner::plan(&fixture);
    (fixture, plan)
}

fn output_operations<'a>(plan: &'a DiagnosticPlan, rule: &str) -> Vec<&'a PlanOperation> {
    rule_operations(plan, rule)
        .into_iter()
        .filter(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    path: PacketPath::Output,
                    ..
                }
            )
        })
        .collect()
}

fn resource(family: AddressFamily) -> Option<String> {
    Some(format!(
        "manyfw-output-{}",
        if family == AddressFamily::Ipv4 {
            "v4"
        } else {
            "v6"
        }
    ))
}

#[test]
fn host_source_rules_are_planned_on_output_with_their_destination_matches() {
    let zones = "[zones.wan]\ninterfaces = [\"eth1\"]\nsubnets = [\"203.0.113.0/24\"]\n\n[zones.uplink]\ninterfaces = [\"eth2\"]\n";
    let rules = [
        output_rule("o-any", "any", "tcp", "25", "deny"),
        output_rule("o-cidr", "cidr:198.51.100.0/24", "udp", "514", "deny"),
        output_rule("o-zone", "zone:wan", "tcp", "8443", "reject"),
        output_rule("o-uplink", "zone:uplink", "tcp", "", "allow")
            .replace("priority = 20", "priority = 5"),
    ]
    .join("\n");
    let (fixture, plan) = plan_output("allow", zones, &rules);
    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "{:?}",
        plan.unknowns
    );
    // `any`: both families, no destination match.
    let any = output_operations(&plan, "o-any");
    assert_eq!(any.len(), 2);
    for operation in &any {
        let PlanOperation::EnsureRule {
            family,
            source_subnets,
            destination_subnets,
            destination_interfaces,
            managed_resource,
            host_address,
            ..
        } = operation
        else {
            unreachable!()
        };
        assert!(source_subnets.is_empty() && destination_subnets.is_empty());
        assert!(destination_interfaces.is_empty() && host_address.is_none());
        assert_eq!(*managed_resource, resource(*family));
    }
    // `cidr:`: its family only, matched by destination address.
    let cidr = output_operations(&plan, "o-cidr");
    assert!(matches!(
        cidr.as_slice(),
        [PlanOperation::EnsureRule { family: AddressFamily::Ipv4, destination_subnets, .. }]
            if **destination_subnets == vec!["198.51.100.0/24".parse::<ipnet::IpNet>().unwrap()]
    ));
    // A zone of subnets and interfaces: both, ANDed (ADR-0007 4.3).
    let zone = output_operations(&plan, "o-zone");
    assert!(matches!(
        zone.as_slice(),
        [PlanOperation::EnsureRule { family: AddressFamily::Ipv4, destination_subnets, destination_interfaces, action: Action::Reject, .. }]
            if destination_subnets.len() == 1
                && **destination_interfaces == vec![InterfaceSelector::Exact("eth1".into())]
    ));
    // A zone of interfaces only: both families, output interfaces only.
    let uplink = output_operations(&plan, "o-uplink");
    assert_eq!(uplink.len(), 2);
    assert!(uplink.iter().all(|operation| matches!(
        operation,
        PlanOperation::EnsureRule { destination_subnets, destination_interfaces, .. }
            if destination_subnets.is_empty()
                && **destination_interfaces == vec![InterfaceSelector::Exact("eth2".into())]
    )));
    // The owned output chain: connection state per family, no default.
    for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
        assert!(connection_states(&plan).contains(&(PacketPath::Output, family)));
        assert!(plan.operations.contains(&PlanOperation::ConnectionState {
            path: PacketPath::Output,
            family,
            managed_resource: resource(family),
        }));
    }
    assert!(!plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::SetManagedDefault {
            path: PacketPath::Output,
            ..
        }
    )));
    assert!(plan.preconditions.required_hooks.contains(&Hook::Output));
    assert!(
        plan.explanations
            .contains(&MANAGED_OUTPUT_EXPLANATION.to_owned())
    );
    // The planner orders OUTPUT operations like every other.
    let keys = plan
        .operations
        .iter()
        .map(operation_sort_key)
        .collect::<Vec<_>>();
    assert!(keys.windows(2).all(|pair| pair[0] <= pair[1]));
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
fn default_action_never_applies_to_output() {
    for default in ["allow", "deny"] {
        let (_, plan) = plan_output(
            default,
            "",
            &output_rule("o-smtp", "any", "tcp", "25", "deny"),
        );
        assert_eq!(
            plan.applicability,
            PlanApplicability::Applicable,
            "{default}: {:?}",
            plan.unknowns
        );
        assert!(!plan.operations.iter().any(|operation| matches!(
            operation,
            PlanOperation::SetManagedDefault {
                path: PacketPath::Output,
                ..
            }
        )));
        // The input default is still planned for both families.
        let input_defaults = plan
            .operations
            .iter()
            .filter(|operation| {
                matches!(
                    operation,
                    PlanOperation::SetManagedDefault {
                        path: PacketPath::Input,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(input_defaults, 2, "{default}");
    }
}

#[test]
fn output_shapes_the_policy_cannot_express_exactly_are_refused() {
    let refused = |rules: &str, expected: &str| {
        let (_, plan) = plan_output("allow", "[zones.v4]\nsubnets = [\"192.0.2.0/24\"]\n", rules);
        assert!(
            blocked_reasons(&plan).iter().any(|reason| matches!(
                reason,
                BlockReason::Unknown { detail } if detail.contains(expected)
            )),
            "{expected}: {:?}",
            plan.applicability
        );
        assert!(output_operations(&plan, "r1").is_empty(), "{expected}");
    };
    // An unobserved local address as the source.
    refused(
        &v2_rule("host:local-address:192.0.2.99", "any", "deny"),
        "local Host address binding for rule r1",
    );
    // ICMPv6 to a zone of IPv4 subnets matches nothing.
    refused(
        &v2_rule("host:self", "zone:v4", "deny")
            .replace("protocol = \"tcp\"\nports = [22]", "protocol = \"icmpv6\""),
        "share no address family",
    );
    // A host id schema v2 does not resolve.
    refused(
        &v2_rule("host:gateway", "any", "deny"),
        "host selector host:gateway is unresolved",
    );
}

#[test]
fn output_without_an_observed_output_hook_is_blocked() {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy = v2_policy(&output_rule("o-smtp", "any", "tcp", "25", "deny"));
    let plan = Planner::plan(&with_docker_networks(fixture, &[]));
    assert!(blocked_reasons(&plan).contains(&BlockReason::MissingHook { hook: Hook::Output }));
}

#[test]
fn a_host_source_with_a_local_address_matches_that_source_only() {
    let mut fixture = with_output_hook(input(CapabilityState::Supported));
    fixture.policy = v2_policy(&v2_rule("host:local-address:192.0.2.10", "any", "deny"));
    let fixture = with_known_local_sources(with_docker_networks(fixture, &[]), &["192.0.2.10"]);
    let plan = Planner::plan(&fixture);
    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "{:?}",
        plan.unknowns
    );
    assert!(matches!(
        output_operations(&plan, "r1").as_slice(),
        [PlanOperation::EnsureRule { family: AddressFamily::Ipv4, source_subnets, .. }]
            if **source_subnets == vec!["192.0.2.10/32".parse::<ipnet::IpNet>().unwrap()]
    ));
}

#[test]
fn a_hand_built_any_destination_needs_a_host_source() {
    let mut fixture = with_output_hook(input(CapabilityState::Supported));
    fixture.policy = v2_policy(&v2_rule("zone:lan", "host:self", "deny"));
    fixture.policy.rules[0].destination = Selector::Any;
    let plan = Planner::plan(&with_docker_networks(fixture, &[]));
    assert!(blocked_reasons(&plan).iter().any(|reason| matches!(
        reason,
        BlockReason::Unknown { detail } if detail.contains("any is a destination only with a host: source")
    )));
    assert!(rule_operations(&plan, "r1").is_empty());
}

/// The `docker-native-nftables` golden's container (`docker:web`, published
/// 192.0.2.20:18080 -> 172.18.0.20:8080 on network `bridge`), its network
/// observed with bridge `docker0`.
fn docker_output_fixture(action: Action) -> PlannerInput {
    let mut fixture = with_output_hook(planner_golden_input("docker-native-nftables"));
    fixture.policy.version = 2;
    fixture.policy.default_action = Action::Allow;
    let rule = &mut fixture.policy.rules[0];
    rule.source = Selector::Host("self".into());
    rule.destination = Selector::Docker("web".into());
    rule.ports = PortScope::Specific(vec![PortRange {
        start: 8080,
        end: 8080,
    }]);
    rule.action = action;
    with_docker_networks(fixture, &[("bridge", "docker0")])
}

/// #65 stage-3 audit, item 5 (owner decision): an OUTPUT rule to a
/// `docker:` destination is refused in stage 3 whatever its action, with
/// the container's addresses and bridge observed and correlated, on the
/// host network, or with its networks unobserved: matching a container by
/// address fails open on recreation or address reuse. The refusal suggests
/// a `cidr:` destination naming the network's subnet, and nothing of the
/// rule is planned.
#[test]
fn an_output_rule_to_docker_is_refused_whatever_its_action() {
    let host_network = || {
        let mut fixture = docker_output_fixture(Action::Allow);
        let mut docker = fixture.observation.docker();
        docker.containers = vec![host_network_container()];
        fixture.observation =
            snapshot::ObservationSnapshot::compose(docker, fixture.observation.host());
        fixture.policy.rules[0].destination = Selector::Docker("hostnet".into());
        fixture
    };
    let unobserved = || {
        let mut fixture = docker_output_fixture(Action::Allow);
        let mut docker = fixture.observation.docker();
        docker.networks = None;
        fixture.observation =
            snapshot::ObservationSnapshot::compose(docker, fixture.observation.host());
        fixture
    };
    for (label, fixture) in [
        ("allow", docker_output_fixture(Action::Allow)),
        ("deny", docker_output_fixture(Action::Deny)),
        ("reject", docker_output_fixture(Action::Reject)),
        ("host network", host_network()),
        ("networks unobserved", unobserved()),
    ] {
        let plan = Planner::plan(&fixture);
        assert!(
            blocked_reasons(&plan).iter().any(|reason| matches!(
                reason,
                BlockReason::Unknown { detail }
                    if detail.contains("is refused")
                        && detail.contains(crate::backend::OUTPUT_DOCKER_REFUSAL)
                        && detail.contains("use a cidr: destination naming the Docker network's subnet")
            )),
            "{label}: {:?}",
            plan.applicability
        );
        assert!(rule_operations(&plan, "r1").is_empty(), "{label}");
    }
}

#[test]
fn no_output_shape_becomes_a_transaction_outside_its_layout() {
    use crate::transaction::TransactionPlan;
    let (_, v1_plan, v1_transaction) = convertible_base(1);
    let (_, v2_plan, _) = convertible_base(2);
    let host = Selector::Host("self".into());
    let zone = Selector::Zone("lan".into());
    let cidr = Selector::Cidr("198.51.100.0/24".parse().unwrap());
    // A host: source on an INPUT operation, an any destination without a
    // host: source, and a host: source to a host: destination.
    for (plan, source, destination, expected) in [
        (
            &v2_plan,
            &host,
            &cidr,
            "a host: source is planned on OUTPUT only",
        ),
        (
            &v2_plan,
            &zone,
            &Selector::Any,
            "an any destination needs a host: source",
        ),
        (
            &v1_plan,
            &host,
            &cidr,
            "requires the schema v2 chain layout",
        ),
    ] {
        let forged = reshaped(plan, source, destination);
        refused_with(convert_plan(&forged), "the plan is blocked");
        assert!(
            TransactionPlan::refusal_reasons(&forged)
                .iter()
                .any(|reason| reason.contains(expected)),
            "{expected}: {:?}",
            TransactionPlan::refusal_reasons(&forged)
        );
    }
    let transaction = reshaped_transaction(&v1_transaction, &host, &Selector::Any);
    refused_with(
        transaction
            .validate_for_execution()
            .map(|()| transaction.clone()),
        "the plan is blocked",
    );
    // An OUTPUT operation whose shape is not OUTPUT's.
    let (_, output_plan) = plan_output("allow", "", &output_rule("o", "any", "tcp", "25", "deny"));
    let forge = |change: &dyn Fn(&mut PlanOperation)| {
        let mut plan = output_plan.clone();
        plan.unknowns.clear();
        plan.local_source_advisories.clear();
        for operation in &mut plan.operations {
            if matches!(
                operation,
                PlanOperation::EnsureRule {
                    path: PacketPath::Output,
                    ..
                }
            ) {
                change(operation);
            }
        }
        plan
    };
    convert_plan(&forge(&|_| {})).unwrap();
    for (expected, change) in [
        (
            "an OUTPUT rule needs a host: source",
            &(|operation: &mut PlanOperation| {
                if let PlanOperation::EnsureRule { source, .. } = operation {
                    *source = Selector::Zone("lan".into());
                }
            }) as &dyn Fn(&mut PlanOperation),
        ),
        ("a host: source to a host: destination", &|operation| {
            if let PlanOperation::EnsureRule { destination, .. } = operation {
                *destination = Selector::Host("self".into());
            }
        }),
        (
            "an OUTPUT rule to a docker: destination is refused",
            &|operation| {
                if let PlanOperation::EnsureRule { destination, .. } = operation {
                    *destination = Selector::Docker("web".into());
                }
            },
        ),
        // The allow shape stage 3 planned before the audit (#65 stage-3
        // audit, item 5): its container's address on its bridge.
        (
            "an OUTPUT rule to a docker: destination is refused",
            &|operation| {
                if let PlanOperation::EnsureRule {
                    action,
                    destination,
                    destination_interfaces,
                    container_targets,
                    ..
                } = operation
                {
                    *action = Action::Allow;
                    *destination = Selector::Docker("web".into());
                    **destination_interfaces = vec![InterfaceSelector::Exact("docker0".into())];
                    **container_targets = vec![crate::docker::ContainerAddress {
                        network: "bridge".into(),
                        address: "172.18.0.20".parse().unwrap(),
                        provenance: crate::docker::FieldProvenance::DockerInspection,
                    }];
                }
            },
        ),
        // A container target on any other OUTPUT rule.
        ("no container target", &|operation| {
            if let PlanOperation::EnsureRule {
                container_targets, ..
            } = operation
            {
                **container_targets = vec![crate::docker::ContainerAddress {
                    network: "bridge".into(),
                    address: "172.18.0.20".parse().unwrap(),
                    provenance: crate::docker::FieldProvenance::DockerInspection,
                }];
            }
        }),
        ("matches no ingress interface", &|operation| {
            if let PlanOperation::EnsureRule {
                source_interfaces, ..
            } = operation
            {
                *source_interfaces = vec![InterfaceSelector::Exact("eth0".into())];
            }
        }),
    ] {
        let forged = forge(change);
        refused_with(convert_plan(&forged), expected);
    }
}

fn warnings_for(rules: &str, resolvers: crate::host::ResolverObservation) -> Vec<OutputCutWarning> {
    let mut fixture = with_output_hook(input(CapabilityState::Supported));
    fixture.policy = v2_policy(rules);
    let mut fixture = with_docker_networks(fixture, &[]);
    let mut host = fixture.observation.host();
    host.resolvers = resolvers;
    fixture.observation =
        snapshot::ObservationSnapshot::compose(fixture.observation.docker(), host);
    let plan = Planner::plan(&fixture);
    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "{:?}",
        plan.unknowns
    );
    plan.output_warnings
}

#[test]
fn output_denies_that_may_cut_dns_ntp_or_package_pulls_are_reported() {
    use crate::host::ResolverObservation;
    let servers = |list: &[&str]| {
        ResolverObservation::Nameservers(list.iter().map(|value| value.parse().unwrap()).collect())
    };
    let remote = || servers(&["192.0.2.53"]);
    // DNS to a nameserver of resolv.conf, by its address.
    let dns = output_rule("o-dns", "cidr:192.0.2.0/24", "udp", "53", "deny");
    let found = warnings_for(&dns, remote());
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].service, OutputService::Dns);
    assert_eq!(found[0].families, vec![AddressFamily::Ipv4]);
    assert_eq!(
        found[0].rendered(),
        "output deny rule o-dns may cut DNS: it matches UDP port 53 to 192.0.2.0/24; it covers the nameserver(s) 192.0.2.53 of /etc/resolv.conf"
    );
    // ...not to another network.
    let elsewhere = output_rule("o-dns", "cidr:198.51.100.0/24", "tcp", "53", "deny");
    assert!(warnings_for(&elsewhere, remote()).is_empty());
    // A local stub: its upstream servers may be any address.
    for local in [servers(&["127.0.0.53"]), servers(&[])] {
        let found = warnings_for(&elsewhere, local.clone());
        assert_eq!(found.len(), 1, "{local:?}");
        assert!(found[0].detail.contains("local"), "{}", found[0].rendered());
    }
    // Unknown nameservers: any address.
    for unknown in [
        ResolverObservation::NotObserved,
        ResolverObservation::Unreadable("permission denied".into()),
    ] {
        let found = warnings_for(&elsewhere, unknown.clone());
        assert_eq!(found.len(), 1, "{unknown:?}");
        assert!(found[0].detail.contains("may be any address"));
    }
    // NTP and HTTP/HTTPS pulls, to any address; an allow never warns.
    let rules = [
        output_rule("o-ntp", "any", "udp", "123", "deny"),
        output_rule("o-web", "any", "tcp", "443", "reject"),
        output_rule("o-any", "any", "tcp", "", "allow").replace("priority = 20", "priority = 30"),
    ]
    .join("\n");
    let found = warnings_for(&rules, remote());
    assert_eq!(
        found
            .iter()
            .map(|warning| (warning.rule_id.as_str(), warning.service))
            .collect::<Vec<_>>(),
        vec![
            ("o-ntp", OutputService::Ntp),
            ("o-web", OutputService::PackagePulls)
        ]
    );
    assert!(
        found
            .iter()
            .all(|warning| warning.families == vec![AddressFamily::Ipv4, AddressFamily::Ipv6])
    );
    assert_eq!(
        found[1].rendered(),
        "output deny rule o-web may cut HTTP/HTTPS package and registry pulls: it matches TCP port 443 to any address"
    );
    // A plan without such a deny serializes no warning field.
    let quiet = output_rule("o-smtp", "any", "tcp", "25", "deny");
    assert!(warnings_for(&quiet, remote()).is_empty());
}

#[test]
fn resolv_conf_is_read_as_its_nameserver_lines() {
    use crate::host::ResolverObservation;
    assert_eq!(
        ResolverObservation::parse(
            "# generated\nsearch example.test\nnameserver 192.0.2.53\n; comment\nnameserver fe80::1%eth0\nnameserver not-an-address\noptions edns0\n"
        ),
        ResolverObservation::Nameservers(vec![
            "192.0.2.53".parse().unwrap(),
            "fe80::1".parse().unwrap()
        ])
    );
    assert_eq!(
        ResolverObservation::read(&|_| Err("No such file or directory".into())),
        ResolverObservation::Unreadable("No such file or directory".into())
    );
    // Older snapshots without the field read as not observed, and a snapshot
    // without it serializes unchanged.
    let host = crate::fixtures::host_observation();
    let json = serde_json::to_value(&host).unwrap();
    assert!(json.get("resolvers").is_none());
    let read: crate::host::HostNetworkObservation = serde_json::from_value(json).unwrap();
    assert!(read.resolvers.is_not_observed());
}

/// #65 stage-3 audit, item 11: one rule's IPv4 and IPv6 operations may cut
/// DNS for different reasons (different nameservers); the merged warning
/// keeps each family's detail, and one detail when they agree.
#[test]
fn merged_output_warnings_keep_each_familys_detail() {
    use crate::host::ResolverObservation;
    let servers = ResolverObservation::Nameservers(vec![
        "192.0.2.53".parse().unwrap(),
        "2001:db8::53".parse().unwrap(),
    ]);
    let dns = output_rule("o-dns", "any", "udp", "53", "deny");
    let found = warnings_for(&dns, servers);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0].families,
        vec![AddressFamily::Ipv4, AddressFamily::Ipv6]
    );
    assert_eq!(
        found[0].detail,
        "IPv4: it matches UDP port 53 to any address; it covers the nameserver(s) 192.0.2.53 of /etc/resolv.conf; IPv6: it matches UDP port 53 to any address; it covers the nameserver(s) 2001:db8::53 of /etc/resolv.conf"
    );
    // The same reason in both families: one detail.
    let found = warnings_for(&dns, ResolverObservation::NotObserved);
    assert_eq!(found[0].families.len(), 2);
    assert!(!found[0].detail.contains("IPv4:"), "{}", found[0].detail);
}

/// #65 stage-3 re-audit, item 5: a flat projection (`statements_observed`
/// false) carries the foreign drops but none of the statements that could
/// change an OUTPUT deny's addressed destination before ManyFW's chain, so
/// an OUTPUT deny planned from it is blocked for insufficient evidence; here
/// a single foreign rule on the output hook. The same rule as a ruleset
/// with its statements observed admits the deny, and an OUTPUT allow
/// planned from the flat input keeps its own (flat) analysis.
#[test]
fn an_output_deny_from_a_flat_projection_reports_insufficient_evidence() {
    let flat = |action: &str| {
        let mut fixture = input(CapabilityState::Supported);
        fixture.backend.observation.hooks.push(HookObservation {
            hook: Hook::Output,
            priority: Some(0),
            present: CapabilityState::Supported,
        });
        let mut rule = super::observed_drop_rule(AddressFamily::Ipv4, 0);
        rule.chain = "OUTPUT".into();
        rule.hook = Hook::Output;
        rule.input_interfaces.clear();
        fixture.backend.observation.rules = vec![rule];
        fixture.backend.observation.ruleset = None;
        fixture.policy = v2_policy(&output_rule(
            "o-smtp",
            "cidr:198.51.100.0/24",
            "tcp",
            "25",
            action,
        ));
        with_known_local_sources(with_docker_networks(fixture, &[]), &["192.0.2.1"])
    };
    let plan = Planner::plan(&flat("deny"));
    assert!(
        blocked_reasons(&plan).iter().any(|reason| matches!(
            reason,
            BlockReason::Unknown { detail }
                if detail.contains("deny rule o-smtp may be bypassed")
                    && detail.contains("without their statements (a flat projection)")
        )),
        "{:?}",
        plan.applicability
    );
    let plan = Planner::plan(&with_statements_observed(flat("deny")));
    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "{:?}",
        plan.unknowns
    );
    let plan = Planner::plan(&flat("allow"));
    assert!(
        !blocked_reasons(&plan).iter().any(|reason| matches!(
            reason,
            BlockReason::Unknown { detail } if detail.contains("flat projection")
        )),
        "{:?}",
        plan.applicability
    );
}

/// #65 stage-3 audit, N2: an OUTPUT ICMPv6 deny or reject covering the
/// destinations of IPv6 neighbour discovery (`any`, a network overlapping
/// `ff02::/16` or `fe80::/10`, a zone of interfaces only) is warned about,
/// never refused: ManyFW's output chain has no neighbour-discovery
/// exception. One to a remote global network, an ICMPv6 allow, and an
/// IPv4 ICMP deny are not.
#[test]
fn an_output_icmpv6_deny_covering_neighbour_discovery_warns() {
    use crate::host::ResolverObservation;
    let nd = |rules: &str| {
        warnings_for(rules, ResolverObservation::NotObserved)
            .into_iter()
            .filter(|warning| warning.service == OutputService::NeighbourDiscovery)
            .collect::<Vec<_>>()
    };
    for (destination, action) in [
        ("any", "deny"),
        ("any", "reject"),
        ("cidr:ff02::/16", "deny"),
        ("cidr:ff02::1:ff00:0/104", "deny"),
        ("cidr:fe80::/64", "deny"),
        ("cidr:fe00::/7", "deny"),
    ] {
        let found = nd(&output_rule("o-nd", destination, "icmpv6", "", action));
        assert_eq!(found.len(), 1, "{destination} {action}: {found:?}");
        assert_eq!(found[0].families, vec![AddressFamily::Ipv6]);
        assert!(
            found[0].rendered().starts_with(
                "output deny rule o-nd may cut IPv6 neighbour discovery: it matches ICMPv6 to"
            ),
            "{}",
            found[0].rendered()
        );
    }
    for rules in [
        output_rule("o-nd", "cidr:2001:db8:5::/48", "icmpv6", "", "deny"),
        output_rule("o-nd", "any", "icmpv6", "", "allow"),
        output_rule("o-nd", "any", "icmp", "", "deny"),
    ] {
        assert!(nd(&rules).is_empty(), "{rules}");
    }
    // A destination zone of interfaces only: any address on them.
    let zones = "[zones.link]\ninterfaces = [\"eth1\"]\n";
    let mut fixture = with_output_hook(input(CapabilityState::Supported));
    fixture.policy = v2_policy_with(
        "allow",
        zones,
        &output_rule("o-nd", "zone:link", "icmpv6", "", "deny"),
    );
    let plan = Planner::plan(&with_docker_networks(fixture, &[]));
    assert!(
        plan.output_warnings
            .iter()
            .any(|warning| warning.service == OutputService::NeighbourDiscovery),
        "{:?} {:?}",
        plan.applicability,
        plan.output_warnings
    );
    assert_eq!(
        serde_json::to_value(OutputService::NeighbourDiscovery).unwrap(),
        "neighbour_discovery"
    );
}
