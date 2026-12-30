//! Schema v2 `docker:` sources (#65 stage 5, ADR-0007 4.6): an allow from a
//! Docker identity is planned on INPUT (to a `host:` destination) or
//! FORWARD (to a `cidr:`/`zone:` destination), matching the planned
//! networks' bridges, their subnets, and an owned set per family whose
//! elements docker-sync maintains; the conflict analysis reads the subnets
//! and bridges, a superset of every element.

use super::*;

const WEB_NET_BRIDGE: &str = "br-0123456789ab";

fn container(
    identity: &str,
    id: &str,
    attachments: &[(&str, &str)],
) -> docker::ContainerObservation {
    docker::ContainerObservation {
        netns: None,
        netns_gap: None,
        names: Vec::new(),
        logical_identity: Some(docker::LogicalIdentity {
            value: identity.into(),
            source: docker::IdentitySource::ManyfwLabel,
        }),
        instance: docker::ContainerInstance {
            id: id.into(),
            replica_key: id.into(),
        },
        lifecycle: docker::LifecycleState::Running,
        operational_status: docker::OperationalStatus::Running,
        network_mode: docker::NetworkMode::Custom("web_net".into()),
        configured_publications: Vec::new(),
        observed_endpoints: Vec::new(),
        addresses: attachments
            .iter()
            .map(|(network, address)| docker::ContainerAddress {
                network: (*network).into(),
                address: address.parse().unwrap(),
                provenance: docker::FieldProvenance::DockerInspection,
            })
            .collect(),
    }
}

/// A v2 fixture: the host holds 192.0.2.1 with its local table, Docker's
/// networks `bridge` (docker0, 172.20.0.0/16, ifindex 100) and `web_net`
/// (br-0123456789ab, 172.21.0.0/16, ifindex 101), a running `docker:web`
/// container on web_net at 172.21.0.5 and a `docker:other` one at
/// 172.21.0.6; foreign statements observed (none).
pub(super) fn source_fixture(default: &str, rules: &str) -> PlannerInput {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy = v2_policy_with(default, "", rules);
    let fixture = with_known_local_sources(
        with_docker_networks(
            fixture,
            &[("bridge", "docker0"), ("web_net", WEB_NET_BRIDGE)],
        ),
        &["192.0.2.1"],
    );
    let mut docker = fixture.observation.docker();
    docker.outcome = docker::CollectionOutcome::Complete;
    docker.completeness = docker::Completeness::Complete;
    docker.containers.push(container(
        "docker:web",
        "c-web",
        &[("web_net", "172.21.0.5")],
    ));
    docker.containers.push(container(
        "docker:other",
        "c-other",
        &[("web_net", "172.21.0.6")],
    ));
    output::with_statements_observed(PlannerInput {
        observation: snapshot::ObservationSnapshot::compose(docker, fixture.observation.host()),
        ..fixture
    })
}

fn source_rule(destination: &str, port: u16) -> String {
    format!(
        "[[rules]]\nid = \"web-out\"\nsource = \"docker:web\"\ndestination = \"{destination}\"\nprotocol = \"tcp\"\nports = [{port}]\naction = \"allow\"\npriority = 10\n"
    )
}

fn details(plan: &DiagnosticPlan) -> Vec<String> {
    blocked_reasons(plan)
        .into_iter()
        .filter_map(|reason| match reason {
            BlockReason::Unknown { detail } => Some(detail),
            _ => None,
        })
        .collect()
}

fn assert_applicable(plan: &DiagnosticPlan) {
    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "{:?}",
        plan.unknowns
    );
}

fn docker_source_golden_input(name: &str) -> PlannerInput {
    match name {
        // A container reaching a service of this host, under an allow
        // default: INPUT only.
        "v2-docker-source-input-allow-default" => {
            source_fixture("allow", &source_rule("host:self", 5432))
        }
        // Container egress to a remote network, under a deny default:
        // FORWARD (the network is not delivered locally).
        "v2-docker-source-forward-deny-default" => {
            source_fixture("deny", &source_rule("cidr:198.51.100.0/24", 443))
        }
        _ => panic!("unknown docker: source golden scenario {name}"),
    }
}

#[test]
fn v2_docker_source_planner_scenarios_match_versioned_golden_artifacts() {
    for name in [
        "v2-docker-source-input-allow-default",
        "v2-docker-source-forward-deny-default",
    ] {
        let plan = Planner::plan(&docker_source_golden_input(name));
        assert_applicable(&plan);
        let actual = serde_json::to_string_pretty(&plan).unwrap() + "\n";
        crate::test_support::assert_golden("planner", name, &actual);
    }
}

fn planned_set(plan: &DiagnosticPlan) -> DockerSourceSet {
    let sets = docker_source_sets(&plan.operations);
    let [set] = sets.as_slice() else {
        panic!("one set: {sets:?}");
    };
    set.clone()
}

#[test]
fn a_docker_source_to_this_host_is_planned_on_input_with_its_set_bridges_and_subnets() {
    let plan = Planner::plan(&source_fixture("allow", &source_rule("host:self", 5432)));
    assert_applicable(&plan);
    let operations = rule_operations(&plan, "web-out");
    let [
        PlanOperation::EnsureRule {
            path: PacketPath::Input,
            family: AddressFamily::Ipv4,
            source_subnets,
            source_interfaces,
            source_set: Some(set),
            action: Action::Allow,
            ..
        },
    ] = operations.as_slice()
    else {
        panic!("{operations:?}");
    };
    assert_eq!(**source_subnets, vec!["172.21.0.0/16".parse().unwrap()]);
    assert_eq!(
        *source_interfaces,
        vec![InterfaceSelector::Exact(WEB_NET_BRIDGE.into())]
    );
    assert_eq!(set.identity, "docker:web");
    assert_eq!(set.family, AddressFamily::Ipv4);
    assert_eq!(
        set.networks,
        vec![DockerSourceNetwork {
            id: "web_net-id".into(),
            name: "web_net".into(),
            bridge: BridgeLink {
                name: WEB_NET_BRIDGE.into(),
                ifindex: 101,
            },
            subnets: vec!["172.21.0.0/16".parse().unwrap()],
        }]
    );
    assert!(set.is_well_formed());
    assert!(plan.explanations.iter().any(|line| {
        line.starts_with("docker: source docker:web (IPv4) is matched by owned set docker_src_")
    }));
    // It converts, and the execution validation accepts it.
    let (transaction, _) = crate::transaction::TransactionPlan::from_planner_input(
        &source_fixture("allow", &source_rule("host:self", 5432)),
        "tx".into(),
        "domain".into(),
        "fingerprint".into(),
        10,
    )
    .unwrap();
    transaction.validate_for_execution().unwrap();
}

#[test]
fn a_docker_source_to_a_remote_network_is_planned_on_forward() {
    let plan = Planner::plan(&source_fixture(
        "deny",
        &source_rule("cidr:198.51.100.0/24", 443),
    ));
    assert_applicable(&plan);
    let paths = rule_operations(&plan, "web-out")
        .into_iter()
        .map(|operation| match operation {
            PlanOperation::EnsureRule {
                path,
                family,
                destination_subnets,
                source_set,
                ..
            } => (
                *path,
                *family,
                (**destination_subnets).clone(),
                source_set.is_some(),
            ),
            _ => unreachable!(),
        })
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        vec![(
            PacketPath::Forward,
            AddressFamily::Ipv4,
            vec!["198.51.100.0/24".parse().unwrap()],
            true
        )]
    );
    // A destination this host may deliver locally is also planned on
    // INPUT, as for every cidr:/zone: destination (stage-2 owner decision).
    let local = Planner::plan(&source_fixture(
        "deny",
        &source_rule("cidr:192.0.2.0/24", 443),
    ));
    assert_applicable(&local);
    let mut local_paths = rule_operations(&local, "web-out")
        .into_iter()
        .map(|operation| match operation {
            PlanOperation::EnsureRule { path, .. } => *path,
            _ => unreachable!(),
        })
        .collect::<Vec<_>>();
    local_paths.sort();
    assert_eq!(local_paths, vec![PacketPath::Input, PacketPath::Forward]);
}

#[test]
fn set_names_are_digests_of_identity_family_and_networks() {
    let plan = Planner::plan(&source_fixture("allow", &source_rule("host:self", 5432)));
    let set = planned_set(&plan);
    let digest = set
        .name
        .strip_prefix(DOCKER_SOURCE_SET_PREFIX)
        .and_then(|rest| rest.strip_suffix("_v4"))
        .unwrap();
    assert_eq!(digest.len(), 16);
    assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    // The plan names the pair's base; the nft sets are its `_a` and `_b`.
    assert_eq!(docker_source_set_family(&set.name), None, "a bare base");
    assert_eq!(
        docker_source_base_family(&set.name),
        Some(AddressFamily::Ipv4)
    );
    let [a, b] = set.slot_names();
    assert_eq!(a, format!("{}_a", set.name));
    assert_eq!(b, format!("{}_b", set.name));
    for (name, slot) in [(&a, SetSlot::A), (&b, SetSlot::B)] {
        assert_eq!(docker_source_set_family(name), Some(AddressFamily::Ipv4));
        assert_eq!(
            docker_source_split_name(name),
            Some((set.name.as_str(), slot))
        );
        assert_eq!(docker_source_slot_name(&set.name, slot), *name);
    }
    assert_eq!(SetSlot::A.other(), SetSlot::B);
    assert_eq!(SetSlot::B.other(), SetSlot::A);
    assert_eq!(
        set.name,
        docker_source_set_name(&set.identity, set.family, &set.networks)
    );
    // Another identity, family, bridge link, or subnet names another set.
    let mut networks = set.networks.clone();
    networks[0].bridge.ifindex += 1;
    for other in [
        docker_source_set_name("docker:other", set.family, &set.networks),
        docker_source_set_name(&set.identity, AddressFamily::Ipv6, &set.networks),
        docker_source_set_name(&set.identity, set.family, &networks),
    ] {
        assert_ne!(other, set.name);
    }
    for invalid in [
        "docker_src_0123456789abcdef_v5_a",
        "docker_src_0123456789ABCDEF_v4_a",
        "docker_src_0123456789abcde_v4_a",
        "other_0123456789abcdef_v4_a",
        // No slot, or a third one.
        "docker_src_0123456789abcdef_v4",
        "docker_src_0123456789abcdef_v4_c",
        "docker_src_0123456789abcdef_v4_ab",
        "docker_src_0123456789abcdef_v4_",
        "docker_src_0123456789abcdef_v4_a_b",
    ] {
        assert_eq!(docker_source_set_family(invalid), None, "{invalid}");
        assert_eq!(docker_source_split_name(invalid), None, "{invalid}");
    }
    assert_eq!(
        docker_source_set_family("docker_src_0123456789abcdef_v6_b"),
        Some(AddressFamily::Ipv6)
    );
    assert_eq!(
        docker_source_base_family("docker_src_0123456789abcdef_v4_a"),
        None
    );
}

/// Validation refuses these shapes; a hand-built planner input carrying
/// them is refused by the planner too.
#[test]
fn a_hand_built_docker_source_deny_reject_or_container_destination_is_refused() {
    for (action, destination, expected) in [
        (
            Action::Deny,
            Selector::Host("self".into()),
            "rule web-out: a docker: source is allow-only (ADR-0007 4.6): a deny would miss the address a new or recreated container gets",
        ),
        (
            Action::Reject,
            Selector::Host("self".into()),
            "rule web-out: a docker: source is allow-only (ADR-0007 4.6): a reject would miss the address a new or recreated container gets",
        ),
        (
            Action::Allow,
            Selector::Docker("db".into()),
            "rule web-out: a docker: source to a docker: destination is container-to-container traffic, which is out of scope (ADR-0007)",
        ),
    ] {
        let mut fixture = source_fixture("allow", &source_rule("host:self", 5432));
        fixture.policy.rules[0].action = action;
        fixture.policy.rules[0].destination = destination;
        let plan = Planner::plan(&fixture);
        assert!(rule_operations(&plan, "web-out").is_empty());
        assert!(
            details(&plan).contains(&expected.to_owned()),
            "{:?}",
            details(&plan)
        );
    }
}

#[test]
fn a_docker_source_needs_running_bridged_containers_on_correlated_networks() {
    let refused = |fixture: PlannerInput, expected: &str| {
        let plan = Planner::plan(&fixture);
        assert!(rule_operations(&plan, "web-out").is_empty());
        assert!(
            details(&plan)
                .iter()
                .any(|detail| detail.contains(expected)),
            "{expected}: {:?}",
            details(&plan)
        );
    };
    let base = || source_fixture("allow", &source_rule("host:self", 5432));
    let with_docker = |edit: &dyn Fn(&mut docker::DockerDiscoveryResult)| {
        let fixture = base();
        let mut docker = fixture.observation.docker();
        edit(&mut docker);
        PlannerInput {
            observation: snapshot::ObservationSnapshot::compose(docker, fixture.observation.host()),
            ..fixture
        }
    };
    // Host-network containers have no bridge (ADR-0007: refused).
    refused(
        with_docker(&|docker| {
            docker.containers[0].network_mode = docker::NetworkMode::Host;
        }),
        "runs in the host network namespace",
    );
    // No running container: its networks cannot be planned.
    refused(
        with_docker(&|docker| {
            docker.containers[0].lifecycle = docker::LifecycleState::Exited;
            docker.containers[0].operational_status = docker::OperationalStatus::Stopped;
        }),
        "no running container of docker:web is observed",
    );
    // An attachment to a network without a host bridge (macvlan).
    refused(
        with_docker(&|docker| {
            let networks = docker.networks.as_mut().unwrap();
            networks.networks.push(docker::NetworkObservation {
                id: None,
                name: "vlan".into(),
                driver: "macvlan".into(),
                bridge: docker::NetworkBridge::NotApplicable,
                subnets: vec!["10.10.0.0/24".parse().unwrap()],
                gateways: Vec::new(),
            });
            docker.containers[0]
                .addresses
                .push(docker::ContainerAddress {
                    network: "vlan".into(),
                    address: "10.10.0.5".parse().unwrap(),
                    provenance: docker::FieldProvenance::DockerInspection,
                });
        }),
        "Docker network vlan has no host bridge",
    );
    // An address outside its network's subnets.
    refused(
        with_docker(&|docker| {
            docker.containers[0].addresses[0].address = "10.99.0.5".parse().unwrap();
        }),
        "is outside the network's subnets",
    );
    // Docker's networks observed partially.
    refused(
        with_docker(&|docker| {
            docker.networks.as_mut().unwrap().outcome = docker::CollectionOutcome::Partial;
        }),
        "the Docker network observation is Partial",
    );
    // An incomplete Docker observation blocks as for a docker: destination.
    let plan = Planner::plan(&with_docker(&|docker| {
        docker.outcome = docker::CollectionOutcome::Partial;
        docker.completeness = docker::Completeness::Partial;
    }));
    assert!(
        blocked_reasons(&plan).contains(&BlockReason::ObservationIncomplete {
            detail: "Docker observation is incomplete or unavailable".into()
        })
    );
    // An unidentified container with a published endpoint keeps blocking a
    // policy with a `docker:` source, which is matched by identity (the
    // owner decision of 2026-12-09 relaxes it for every other consumer).
    let plan = Planner::plan(&with_docker(&|docker| {
        let mut anonymous = docker.containers[1].clone();
        anonymous.logical_identity = None;
        anonymous.instance.id = "c-anon".into();
        anonymous.observed_endpoints.push(planner_endpoint(
            docker::IpFamily::Ipv4,
            docker::PublicationMechanism::Nat,
            "192.0.2.1",
            18080,
            8080,
            "172.21.0.6",
        ));
        docker.containers.push(anonymous);
    }));
    assert!(blocked_reasons(&plan).contains(&BlockReason::Unknown {
        detail: "an observed Docker endpoint has no resolved logical identity".into()
    }));
}

#[test]
fn a_docker_source_under_a_v1_label_needs_schema_v2() {
    let mut fixture = source_fixture("allow", &source_rule("host:self", 5432));
    fixture.policy.version = 1;
    let plan = Planner::plan(&fixture);
    assert!(rule_operations(&plan, "web-out").is_empty());
    assert!(
        details(&plan).contains(
            &"rule web-out: a docker: source requires policy schema version 2".to_owned()
        ),
        "{:?}",
        details(&plan)
    );
}

#[test]
fn a_forged_docker_source_set_never_becomes_a_transaction() {
    use crate::transaction::TransactionPlan;
    let fixture = source_fixture("allow", &source_rule("host:self", 5432));
    let plan = Planner::plan(&fixture);
    assert_applicable(&plan);
    let mut plan = plan;
    plan.unknowns.clear();
    plan.local_source_advisories.clear();
    TransactionPlan::from_diagnostic_plan(&plan, "tx".into(), "d".into(), "f".into(), 10).unwrap();
    let forge = |edit: &dyn Fn(&mut DockerSourceSet, &mut Vec<ipnet::IpNet>)| {
        let mut forged = plan.clone();
        for operation in &mut forged.operations {
            if let PlanOperation::EnsureRule {
                source_set: Some(set),
                source_subnets,
                ..
            } = operation
            {
                edit(set, source_subnets);
            }
        }
        forged
    };
    for (label, forged) in [
        // A wider subnet than the network's, with or without renaming.
        (
            "wider rule subnets",
            forge(&|_, subnets| *subnets = vec!["172.16.0.0/12".parse().unwrap()]),
        ),
        (
            "wider set subnets",
            forge(&|set, _| set.networks[0].subnets = vec!["172.16.0.0/12".parse().unwrap()]),
        ),
        (
            "another set name",
            forge(&|set, _| set.name = "docker_src_0000000000000000_v4".into()),
        ),
        (
            "another identity",
            forge(&|set, _| {
                set.identity = "docker:other".into();
                set.name = docker_source_set_name(&set.identity, set.family, &set.networks);
            }),
        ),
    ] {
        let refusal =
            TransactionPlan::from_diagnostic_plan(&forged, "tx".into(), "d".into(), "f".into(), 10);
        assert!(
            matches!(&refusal, Err(crate::transaction::TransactionError::Backend(detail))
                if detail.contains("a docker: source's set, bridges, and subnets must be the planned ones")),
            "{label}: {refusal:?}"
        );
    }
    // Another source carrying a set is refused too.
    let mut forged = plan.clone();
    for operation in &mut forged.operations {
        if let PlanOperation::EnsureRule { source, .. } = operation {
            *source = Selector::Any;
        }
    }
    assert!(
        crate::transaction::TransactionPlan::refusal_reasons(&forged)
            .iter()
            .any(|reason| reason.contains("only a docker: source carries an owned source set"))
    );
}

/// KVM run 47891106193: container egress is never routed onto a Docker
/// bridge, so the FORWARD allow excludes every observed bridge as output
/// interface (`oifname != {...}`) and is disjoint from Docker's isolation
/// drops of traffic to a bridge. INPUT has no output interface.
#[test]
fn a_docker_source_forward_allow_excludes_every_docker_bridge_as_output_interface() {
    let excluded_of = |plan: &DiagnosticPlan, path: PacketPath| {
        rule_operations(plan, "web-out")
            .into_iter()
            .find_map(|operation| match operation {
                PlanOperation::EnsureRule {
                    path: operation_path,
                    excluded_destination_interfaces,
                    ..
                } if *operation_path == path => Some((**excluded_destination_interfaces).clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no {path:?} operation"))
    };
    // The planned network's bridge and the default one, sorted.
    let bridges = vec!["br-0123456789ab".to_owned(), "docker0".to_owned()];
    let forward = Planner::plan(&source_fixture(
        "deny",
        &source_rule("cidr:198.51.100.0/24", 443),
    ));
    assert_applicable(&forward);
    assert_eq!(excluded_of(&forward, PacketPath::Forward), bridges);
    // A destination delivered locally is also planned on INPUT, with no
    // exclusion there.
    let local = Planner::plan(&source_fixture(
        "deny",
        &source_rule("cidr:192.0.2.0/24", 443),
    ));
    assert_applicable(&local);
    assert_eq!(excluded_of(&local, PacketPath::Forward), bridges);
    assert!(excluded_of(&local, PacketPath::Input).is_empty());
    let input = Planner::plan(&source_fixture("allow", &source_rule("host:self", 5432)));
    assert!(excluded_of(&input, PacketPath::Input).is_empty());
    // It converts and passes the execution validation.
    let (transaction, _) = crate::transaction::TransactionPlan::from_planner_input(
        &source_fixture("deny", &source_rule("cidr:198.51.100.0/24", 443)),
        "tx".into(),
        "domain".into(),
        "fingerprint".into(),
        10,
    )
    .unwrap();
    transaction.validate_for_execution().unwrap();
    // A destination zone's own output interface needs no exclusion: it is
    // not a Docker bridge.
    let mut zone = source_fixture("deny", "");
    zone.policy = v2_policy_with(
        "deny",
        "[zones.wan]\ninterfaces = [\"eth1\"]\nsubnets = [\"203.0.113.0/24\"]\n",
        &source_rule("zone:wan", 443),
    );
    let zone = Planner::plan(&zone);
    assert_applicable(&zone);
    assert!(excluded_of(&zone, PacketPath::Forward).is_empty());
}

/// A destination naming a Docker bridge as output interface is
/// container-to-container traffic (out of scope): refused, not planned.
#[test]
fn a_docker_source_to_an_output_interface_that_is_a_docker_bridge_is_refused() {
    for bridge in ["docker0", WEB_NET_BRIDGE] {
        let mut fixture = source_fixture("deny", "");
        fixture.policy = v2_policy_with(
            "deny",
            &format!(
                "[zones.wan]\ninterfaces = [\"eth1\", \"{bridge}\"]\nsubnets = [\"203.0.113.0/24\"]\n"
            ),
            &source_rule("zone:wan", 443),
        );
        let plan = Planner::plan(&fixture);
        assert!(
            rule_operations(&plan, "web-out")
                .into_iter()
                .all(|operation| !matches!(
                    operation,
                    PlanOperation::EnsureRule {
                        path: PacketPath::Forward,
                        ..
                    }
                )),
            "{bridge}"
        );
        assert!(
            details(&plan).iter().any(|detail| detail.contains(
                "is container-to-container traffic (a Docker bridge, or a pattern that may match one)"
            )),
            "{bridge}: {:?}",
            details(&plan)
        );
    }
    // Docker's networks not observed: the exclusion cannot be planned.
    let fixture = source_fixture("deny", &source_rule("cidr:198.51.100.0/24", 443));
    let mut docker = fixture.observation.docker();
    docker.networks = None;
    let plan = Planner::plan(&PlannerInput {
        observation: snapshot::ObservationSnapshot::compose(docker, fixture.observation.host()),
        ..fixture
    });
    assert!(rule_operations(&plan, "web-out").is_empty());
}

/// The typed admission (`docker_source_shape_violation`, which layout,
/// verification, and the checkpoint share) accepts the exclusion exactly:
/// every observed bridge on FORWARD (the planned one included), none on
/// INPUT, nothing on a source that is not a `docker:` one.
#[test]
fn a_forged_output_interface_exclusion_is_refused() {
    use crate::transaction::TransactionPlan;
    let fixture = source_fixture("deny", &source_rule("cidr:198.51.100.0/24", 443));
    let mut plan = Planner::plan(&fixture);
    assert_applicable(&plan);
    plan.unknowns.clear();
    plan.local_source_advisories.clear();
    TransactionPlan::from_diagnostic_plan(&plan, "tx".into(), "d".into(), "f".into(), 10).unwrap();
    let forge = |edit: &dyn Fn(&mut Vec<String>)| {
        let mut forged = plan.clone();
        for operation in &mut forged.operations {
            if let PlanOperation::EnsureRule {
                excluded_destination_interfaces,
                ..
            } = operation
            {
                edit(excluded_destination_interfaces);
            }
        }
        forged
    };
    for (label, forged) in [
        ("no exclusion", forge(&|names| names.clear())),
        (
            "the planned bridge missing",
            forge(&|names| names.retain(|name| name != WEB_NET_BRIDGE)),
        ),
        (
            "a repeated name",
            forge(&|names| names.push("docker0".into())),
        ),
        (
            "an invalid interface name",
            forge(&|names| names.push("not a name".into())),
        ),
    ] {
        let refusal =
            TransactionPlan::from_diagnostic_plan(&forged, "tx".into(), "d".into(), "f".into(), 10);
        assert!(refusal.is_err(), "{label}: {refusal:?}");
        assert!(
            TransactionPlan::refusal_reasons(&forged)
                .iter()
                .any(|reason| reason.contains("excludes every Docker bridge as output interface")),
            "{label}: {:?}",
            TransactionPlan::refusal_reasons(&forged)
        );
    }
    // An exclusion on INPUT, or on a source that is not a docker: one.
    let mut on_input = Planner::plan(&source_fixture("allow", &source_rule("host:self", 5432)));
    on_input.unknowns.clear();
    on_input.local_source_advisories.clear();
    for operation in &mut on_input.operations {
        if let PlanOperation::EnsureRule {
            excluded_destination_interfaces,
            ..
        } = operation
        {
            **excluded_destination_interfaces = vec!["docker0".into()];
        }
    }
    assert!(
        TransactionPlan::refusal_reasons(&on_input)
            .iter()
            .any(|reason| reason.contains("excludes every Docker bridge as output interface"))
    );
    let mut other_source = plan.clone();
    for operation in &mut other_source.operations {
        if let PlanOperation::EnsureRule {
            source, source_set, ..
        } = operation
        {
            *source = Selector::Any;
            *source_set = None;
        }
    }
    assert!(
        TransactionPlan::refusal_reasons(&other_source)
            .iter()
            .any(|reason| reason.contains("only a docker: source excludes output interfaces"))
    );
}

/// Conflict analysis treats the source as the planned networks' subnets
/// and bridges (ADR-0007 4.6, a sound superset of every element): a
/// foreign drop of another address of the subnet refuses the allow, one of
/// another subnet does not.
#[test]
fn conflict_analysis_reads_the_planned_subnets_as_the_source() {
    let drop_from = |source: &str| ForeignChain {
        source: "nftables".into(),
        family: "ip".into(),
        table: "site".into(),
        name: "input".into(),
        base: Some(BaseChainHook {
            hook: Hook::Input,
            priority: Some(0),
            policy_drop: false,
            kind: Some("filter".into()),
        }),
        rules: vec![ForeignRule {
            handle: Some(1),
            items: vec![
                RuleItem::Match(Condition::SourceAddress {
                    negated: false,
                    networks: vec![source.parse().unwrap()],
                }),
                RuleItem::Statement(Statement::Drop),
            ],
        }],
    };
    let plan_with = |source: &str| {
        let mut fixture = source_fixture("allow", &source_rule("host:self", 5432));
        fixture
            .backend
            .observation
            .ruleset
            .as_mut()
            .unwrap()
            .chains
            .push(drop_from(source));
        Planner::plan(&fixture)
    };
    // Another container's address on the planned network: not in the set
    // now, but docker-sync may add it later; refused.
    let refused = plan_with("172.21.0.200/32");
    assert!(
        matches!(refused.applicability, PlanApplicability::Blocked { .. }),
        "{:?}",
        refused.unknowns
    );
    assert_applicable(&plan_with("10.99.0.0/16"));
}

/// Decision 23 (#65 stage 5): Docker's masquerade of its own subnet on
/// POSTROUTING refuses an INPUT allow from that subnet through the
/// local-origin path (the subnet holds this host's gateway address), but a
/// `docker:` source matches only its bridges, and locally generated traffic
/// delivered to this host arrives on `lo`: that path cannot reach it. The
/// refinement was scoped to `docker:` sources; the owner decision of
/// 2026-12-30 extends it to a TCP allow from a zone with subnets on links
/// that keep their ingress.
#[test]
fn docker_s_masquerade_of_the_subnet_never_refuses_a_docker_source_input_allow() {
    let masquerade = ForeignChain {
        source: "nftables".into(),
        family: "ip".into(),
        table: "nat".into(),
        name: "POSTROUTING".into(),
        base: Some(BaseChainHook {
            hook: Hook::Postrouting,
            priority: Some(100),
            policy_drop: false,
            kind: Some("nat".into()),
        }),
        rules: vec![ForeignRule {
            handle: Some(8),
            items: vec![
                RuleItem::Match(Condition::SourceAddress {
                    negated: false,
                    networks: vec!["172.21.0.0/16".parse().unwrap()],
                }),
                RuleItem::Match(Condition::OutputInterface {
                    negated: true,
                    names: vec![WEB_NET_BRIDGE.into()],
                }),
                RuleItem::Statement(Statement::Translate {
                    kind: TranslationKind::Masquerade,
                    family: None,
                    address: None,
                    port: None,
                    literal: true,
                }),
            ],
        }],
    };
    let with_masquerade = |mut fixture: PlannerInput| {
        fixture
            .backend
            .observation
            .ruleset
            .as_mut()
            .unwrap()
            .chains
            .push(masquerade.clone());
        fixture.backend.observation.hooks.push(HookObservation {
            hook: Hook::Postrouting,
            priority: Some(100),
            present: CapabilityState::Supported,
        });
        fixture
    };
    let docker_source = with_masquerade(source_fixture(
        "allow",
        &source_rule("host:local-address:192.0.2.1", 5432),
    ));
    assert_applicable(&Planner::plan(&docker_source));
    // The same match as a zone was refused here until the owner decision of
    // 2026-12-30: a TCP allow from a zone with interfaces and subnets, every
    // interface a bridge, tun or wireguard link with no master, is not on
    // the locally generated path either.
    let mut zone = docker_source.clone();
    zone.policy = v2_policy_with(
        "allow",
        &format!(
            "[zones.dock]\ninterfaces = [\"{WEB_NET_BRIDGE}\"]\nsubnets = [\"172.21.0.0/16\"]\n"
        ),
        &source_rule("host:local-address:192.0.2.1", 5432).replace("docker:web", "zone:dock"),
    );
    assert_applicable(&Planner::plan(&zone));
}

/// The planner refuses a `docker:` source whose container shares its network
/// namespace with another identity's (`--network container:<id>`), fully
/// observed (#65 stage-5 audit), and one whose network's ID was not observed.
#[test]
fn a_shared_namespace_or_an_unobserved_network_id_refuses_the_source() {
    let base = || source_fixture("allow", &source_rule("host:self", 5432));
    let with_docker = |edit: &dyn Fn(&mut docker::DockerDiscoveryResult)| {
        let fixture = base();
        let mut docker = fixture.observation.docker();
        edit(&mut docker);
        PlannerInput {
            observation: snapshot::ObservationSnapshot::compose(docker, fixture.observation.host()),
            ..fixture
        }
    };
    assert_applicable(&Planner::plan(&base()));
    let shared = with_docker(&|docker| {
        let mut sidecar = container("docker:sidecar", "c-sidecar", &[]);
        sidecar.network_mode = docker::NetworkMode::Container("c-web".into());
        docker.containers.push(sidecar);
    });
    let plan = Planner::plan(&shared);
    assert!(rule_operations(&plan, "web-out").is_empty());
    assert!(
        details(&plan).iter().any(|detail| detail
            .contains("shares its network namespace with container c-sidecar (docker:sidecar)")
            && detail.contains("refused")),
        "{:?}",
        details(&plan)
    );
    // An unresolved sharer too.
    let unlabelled = with_docker(&|docker| {
        let mut sidecar = container("docker:sidecar", "c-sidecar", &[]);
        sidecar.logical_identity = None;
        sidecar.network_mode = docker::NetworkMode::Container("c-web".into());
        docker.containers.push(sidecar);
    });
    let plan = Planner::plan(&unlabelled);
    assert!(rule_operations(&plan, "web-out").is_empty());
    assert!(
        details(&plan)
            .iter()
            .any(|detail| detail.contains("identity unresolved"))
    );
    // The network's ID is bound into the plan, and must be observed.
    let plan = Planner::plan(&base());
    let set = planned_set(&plan);
    assert_eq!(set.networks[0].id, "web_net-id");
    let anonymous = with_docker(&|docker| {
        for network in &mut docker.networks.as_mut().unwrap().networks {
            network.id = None;
        }
    });
    let plan = Planner::plan(&anonymous);
    assert!(rule_operations(&plan, "web-out").is_empty());
    assert!(
        details(&plan)
            .iter()
            .any(|detail| detail.contains("was not observed"))
    );
    // A forged plan without the ID is not well formed.
    let mut forged = set.clone();
    forged.networks[0].id = String::new();
    assert!(!forged.is_well_formed());
}

/// The planner emits the two output-bound forms and `docker_source_forward_bounds`
/// reads each in its own form: a negative allow's exclusion list, a zone
/// allow's positive outputs (never an empty exclusion list).
#[test]
fn the_planned_forward_allows_yield_a_bound_in_their_own_form() {
    let bounds_of = |fixture: &PlannerInput| {
        let plan = Planner::plan(fixture);
        assert_applicable(&plan);
        docker_source_forward_bounds(&plan.operations)
            .into_values()
            .next()
            .unwrap()
    };
    let negative = bounds_of(&source_fixture(
        "deny",
        &source_rule("cidr:198.51.100.0/24", 443),
    ));
    assert_eq!(
        negative,
        vec![ForwardOutputBound::ExcludesBridges(vec![
            WEB_NET_BRIDGE.to_owned(),
            "docker0".to_owned()
        ])]
    );
    let mut zone = source_fixture("deny", "");
    zone.policy = v2_policy_with(
        "deny",
        "[zones.wan]\ninterfaces = [\"eth1\"]\nsubnets = [\"203.0.113.0/24\"]\n",
        &source_rule("zone:wan", 443),
    );
    assert_eq!(
        bounds_of(&zone),
        vec![ForwardOutputBound::OnlyOutputs(vec!["eth1".to_owned()])]
    );
    // A zone and a CIDR allow sharing the identity's set: one bound each.
    let mut both = source_fixture("deny", "");
    both.policy = v2_policy_with(
        "deny",
        "[zones.wan]\ninterfaces = [\"eth1\"]\nsubnets = [\"203.0.113.0/24\"]\n",
        &format!(
            "{}{}",
            source_rule("zone:wan", 443),
            source_rule("cidr:198.51.100.0/24", 443)
                .replace("id = \"web-out\"", "id = \"web-out2\"")
                .replace("priority = 10", "priority = 11")
        ),
    );
    let bounds = bounds_of(&both);
    assert_eq!(bounds.len(), 2, "{bounds:?}");
    assert!(
        bounds
            .iter()
            .any(|bound| matches!(bound, ForwardOutputBound::OnlyOutputs(_)))
    );
    assert!(
        bounds
            .iter()
            .any(|bound| matches!(bound, ForwardOutputBound::ExcludesBridges(_)))
    );
}
