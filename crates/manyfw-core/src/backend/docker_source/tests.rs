use super::*;
use crate::host::{AddressScope, InterfaceAddress, InterfaceState, NetworkInterface};

const BRIDGE: &str = "br-0123456789ab";

fn network(name: &str, bridge: &str, subnet: &str, gateway: &str) -> docker::NetworkObservation {
    docker::NetworkObservation {
        id: Some(format!("{name}-id")),
        name: name.into(),
        driver: "bridge".into(),
        bridge: docker::NetworkBridge::Interface(bridge.into()),
        subnets: vec![subnet.parse().unwrap()],
        gateways: vec![gateway.parse().unwrap()],
    }
}

fn link(name: &str, index: u32) -> NetworkInterface {
    NetworkInterface {
        index,
        name: name.into(),
        administrative_state: InterfaceState::Up,
        operational_state: InterfaceState::Up,
        kind: Some("bridge".into()),
    }
}

fn address(index: u32, name: &str, address: &str, prefix: u8) -> InterfaceAddress {
    InterfaceAddress {
        interface_index: Some(index),
        interface_name: Some(name.into()),
        address: address.parse().unwrap(),
        prefix_length: Some(prefix),
        scope: AddressScope::Global,
    }
}

fn container(
    identity: Option<&str>,
    id: &str,
    attachments: &[(&str, &str)],
) -> docker::ContainerObservation {
    docker::ContainerObservation {
        logical_identity: identity.map(|value| docker::LogicalIdentity {
            value: value.into(),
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

/// Docker with `web_net` (172.21.0.0/16 on br-0123456789ab) and the given
/// containers; links: that bridge at ifindex 101 holding 172.21.0.1/16.
fn observed(containers: Vec<docker::ContainerObservation>) -> docker::DockerDiscoveryResult {
    let mut result = crate::fixtures::empty_snapshot().docker();
    result.outcome = docker::CollectionOutcome::Complete;
    result.completeness = docker::Completeness::Complete;
    result.containers = containers;
    result.networks = Some(docker::NetworkDiscovery {
        outcome: docker::CollectionOutcome::Complete,
        networks: vec![network("web_net", BRIDGE, "172.21.0.0/16", "172.21.0.1")],
    });
    result
}

fn links(index: u32) -> (Vec<NetworkInterface>, Vec<InterfaceAddress>) {
    (
        vec![link(BRIDGE, index)],
        vec![address(index, BRIDGE, "172.21.0.1", 16)],
    )
}

fn planned() -> DockerSourceSet {
    let docker = observed(vec![container(
        Some("docker:web"),
        "c-web",
        &[("web_net", "172.21.0.5")],
    )]);
    let (interfaces, addresses) = links(101);
    let sets = plan_docker_source_sets("web", &docker, &interfaces, &addresses).unwrap();
    let [set] = sets.as_slice() else {
        panic!("{sets:?}");
    };
    set.clone()
}

fn desired(
    set: &DockerSourceSet,
    docker: &docker::DockerDiscoveryResult,
    index: u32,
) -> SetElements {
    let (interfaces, addresses) = links(index);
    desired_set_elements(set, docker, &interfaces, &addresses, None)
}

fn admitted(addresses: &[&str]) -> SetElements {
    SetElements::Admit {
        elements: addresses
            .iter()
            .map(|value| value.parse().unwrap())
            .collect(),
        refused: Vec::new(),
    }
}

#[test]
fn the_identity_s_running_containers_on_the_planned_networks_are_admitted() {
    let set = planned();
    assert_eq!(set.identity, "docker:web");
    assert_eq!(set.family, AddressFamily::Ipv4);
    // Two replicas of the identity, and another identity on the same
    // network: only the identity's.
    let docker = observed(vec![
        container(Some("docker:web"), "c-1", &[("web_net", "172.21.0.5")]),
        container(Some("web"), "c-2", &[("web_net", "172.21.0.7")]),
        container(Some("docker:other"), "c-3", &[("web_net", "172.21.0.6")]),
        container(None, "c-4", &[("web_net", "172.21.0.8")]),
    ]);
    assert_eq!(
        desired(&set, &docker, 101),
        admitted(&["172.21.0.5", "172.21.0.7"])
    );
    // A stopped (died) container is no longer admitted; none running is an
    // empty set, not a flush.
    let mut stopped = docker.clone();
    for container in &mut stopped.containers {
        container.lifecycle = docker::LifecycleState::Exited;
        container.operational_status = docker::OperationalStatus::Stopped;
    }
    assert_eq!(desired(&set, &stopped, 101), admitted(&[]));
    // A recreated (readdressed) container: its new address only.
    let readdressed = observed(vec![container(
        Some("docker:web"),
        "c-new",
        &[("web_net", "172.21.0.9")],
    )]);
    assert_eq!(desired(&set, &readdressed, 101), admitted(&["172.21.0.9"]));
}

#[test]
fn an_address_outside_the_planned_subnets_or_networks_is_never_admitted() {
    let set = planned();
    // Docker reports an address outside the planned subnet on the planned
    // network (the network's subnets changed under it would flush; this is
    // an inconsistent attachment): refused, named.
    let docker = observed(vec![container(
        Some("docker:web"),
        "c-web",
        &[("web_net", "172.21.0.5"), ("web_net", "10.0.0.5")],
    )]);
    let SetElements::Admit { elements, refused } = desired(&set, &docker, 101) else {
        panic!("admits");
    };
    assert_eq!(
        elements,
        BTreeSet::from(["172.21.0.5".parse::<IpAddr>().unwrap()])
    );
    assert_eq!(
        refused,
        vec!["10.0.0.5 on Docker network web_net is outside its planned subnets".to_owned()]
    );
    // An attachment to an unplanned network, or of the other family, or a
    // host-network container: not admitted.
    let mut docker = observed(vec![container(
        Some("docker:web"),
        "c-web",
        &[("other_net", "172.21.0.50"), ("web_net", "fd00::5")],
    )]);
    docker.containers.push({
        let mut host = container(Some("docker:web"), "c-host", &[("web_net", "172.21.0.51")]);
        host.network_mode = docker::NetworkMode::Host;
        host
    });
    assert_eq!(desired(&set, &docker, 101), admitted(&[]));
}

#[test]
fn a_planned_network_removed_recreated_or_its_bridge_gone_flushes() {
    let set = planned();
    let running = || {
        observed(vec![container(
            Some("docker:web"),
            "c-web",
            &[("web_net", "172.21.0.5")],
        )])
    };
    let flushed = |result: SetElements, expected: &str| match result {
        SetElements::Flush { reason } => assert!(reason.contains(expected), "{reason}"),
        other => panic!("{expected}: {other:?}"),
    };
    // The bridge recreated (new ifindex).
    flushed(
        desired(&set, &running(), 102),
        "the network or its bridge was recreated",
    );
    // The bridge link disappeared.
    let (interfaces, addresses) = (Vec::new(), Vec::new());
    flushed(
        desired_set_elements(&set, &running(), &interfaces, &addresses, None),
        "which is not one link in this network namespace",
    );
    // The network removed.
    let mut removed = running();
    removed.networks.as_mut().unwrap().networks.clear();
    flushed(desired(&set, &removed, 101), "is not observed exactly once");
    // The network recreated with another subnet.
    let mut readdressed = running();
    readdressed.networks.as_mut().unwrap().networks[0] =
        network("web_net", BRIDGE, "172.22.0.0/16", "172.21.0.1");
    let mut moved = links(101);
    moved.1 = vec![address(101, BRIDGE, "172.21.0.1", 16)];
    flushed(
        desired_set_elements(&set, &readdressed, &moved.0, &moved.1, None),
        "Docker network web_net",
    );
    // Docker unreachable, or its networks not observed.
    let mut unavailable = running();
    unavailable.outcome = docker::CollectionOutcome::Unavailable;
    flushed(
        desired(&set, &unavailable, 101),
        "the Docker observation is Unavailable",
    );
    let mut unobserved = running();
    unobserved.networks = None;
    flushed(
        desired(&set, &unobserved, 101),
        "Docker's networks are not observed",
    );
    // A partial observation (an inspection failed) still admits the
    // observed containers: the failed one is not admitted.
    let mut partial = running();
    partial.outcome = docker::CollectionOutcome::Partial;
    assert_eq!(desired(&set, &partial, 101), admitted(&["172.21.0.5"]));
}

#[test]
fn a_malformed_set_admits_nobody() {
    let mut set = planned();
    set.networks[0].subnets = vec!["0.0.0.0/0".parse().unwrap()];
    let docker = observed(vec![container(
        Some("docker:web"),
        "c-web",
        &[("web_net", "172.21.0.5")],
    )]);
    assert!(matches!(
        desired(&set, &docker, 101),
        SetElements::Flush { .. }
    ));
}

/// An instance whose identity is contradicted (ManyFW and Compose labels
/// naming different identities, one instance resolved to conflicting ones, or
/// returned twice) is not admitted (audit H1 follow-up); the others are.
#[test]
fn an_instance_with_an_identity_conflict_or_duplicate_diagnostic_is_not_admitted() {
    let set = planned();
    let diagnostic =
        |code: docker::DiagnosticCode, instance: Option<&str>| docker::DiscoveryDiagnostic {
            code,
            message: "test".into(),
            instance_id: instance.map(str::to_owned),
        };
    let base = || {
        observed(vec![
            container(Some("docker:web"), "c-1", &[("web_net", "172.21.0.5")]),
            container(Some("docker:web"), "c-2", &[("web_net", "172.21.0.7")]),
        ])
    };
    assert_eq!(
        desired(&set, &base(), 101),
        admitted(&["172.21.0.5", "172.21.0.7"])
    );
    for code in [
        docker::DiagnosticCode::IdentityConflict,
        docker::DiagnosticCode::DuplicateLogicalIdentity,
    ] {
        let mut docker = base();
        docker.diagnostics.push(diagnostic(code, Some("c-1")));
        let SetElements::Admit { elements, refused } = desired(&set, &docker, 101) else {
            panic!("{code:?}: admits the others");
        };
        assert_eq!(
            elements,
            BTreeSet::from(["172.21.0.7".parse::<IpAddr>().unwrap()]),
            "{code:?}"
        );
        assert_eq!(refused.len(), 1, "{code:?}");
        assert!(refused[0].contains("c-1"), "{code:?}: {refused:?}");
        // A diagnostic that names no instance cannot be attributed.
        let mut anonymous = base();
        anonymous.diagnostics.push(diagnostic(code, None));
        assert!(
            matches!(desired(&set, &anonymous, 101), SetElements::Flush { .. }),
            "{code:?}"
        );
    }
    // Other diagnostics (an unresolved identity of another instance) do not
    // change what is admitted.
    let mut unrelated = base();
    unrelated.diagnostics.push(diagnostic(
        docker::DiagnosticCode::IdentityUnresolved,
        Some("c-1"),
    ));
    assert_eq!(
        desired(&set, &unrelated, 101),
        admitted(&["172.21.0.5", "172.21.0.7"])
    );
}

// ---- #65 stage-5 audit: the network ID, the Docker bridge inventory, and
// shared network namespaces. ----

fn flushed(result: SetElements, expected: &str) {
    match result {
        SetElements::Flush { reason } => assert!(reason.contains(expected), "{reason}"),
        other => panic!("{expected}: {other:?}"),
    }
}

/// A network recreated under the same name, subnet, and bridge name (and so,
/// on a reused ifindex, the same link) has another ID: drift, the set is
/// flushed, and the ID is part of the planned network and of the set's name.
#[test]
fn a_changed_network_id_with_an_unchanged_link_flushes() {
    let set = planned();
    assert_eq!(set.networks[0].id, "web_net-id");
    let running = || {
        observed(vec![container(
            Some("docker:web"),
            "c-web",
            &[("web_net", "172.21.0.5")],
        )])
    };
    assert_eq!(desired(&set, &running(), 101), admitted(&["172.21.0.5"]));
    // Same name, same bridge, same ifindex, same IPAM: only the ID differs.
    let mut recreated = running();
    recreated.networks.as_mut().unwrap().networks[0].id = Some("another-id".into());
    flushed(
        desired(&set, &recreated, 101),
        "has ID another-id now, not the planned web_net-id: the network was recreated",
    );
    assert!(check_docker_source_networks(&set, &recreated, &links(101).0, &links(101).1).is_err());
    // An ID that is not observed cannot be told from the planned one.
    let mut unobserved = running();
    unobserved.networks.as_mut().unwrap().networks[0].id = None;
    flushed(
        desired(&set, &unobserved, 101),
        "the ID of Docker network web_net was not observed",
    );
    // The ID is part of the set's definition and its digest name.
    let mut renamed = set.networks.clone();
    renamed[0].id = "another-id".into();
    assert_ne!(
        docker_source_set_name(&set.identity, set.family, &renamed),
        set.name
    );
    // A plan cannot be made without it.
    let (interfaces, addresses) = links(101);
    assert!(
        plan_docker_source_sets("web", &unobserved, &interfaces, &addresses)
            .unwrap_err()
            .contains("ID of Docker network web_net was not observed")
    );
}

/// A bridge created after planning is not in the frozen `oifname != {...}`:
/// the set is flushed and the plan reported stale; one the plan lists, or one
/// that disappeared, is no drift.
#[test]
fn a_docker_bridge_the_plans_exclusion_does_not_list_flushes_the_set() {
    let set = planned();
    let running = || {
        observed(vec![container(
            Some("docker:web"),
            "c-web",
            &[("web_net", "172.21.0.5")],
        )])
    };
    let exclusion = vec!["br-0123456789ab".to_owned(), "docker0".to_owned()];
    // The planned bridges only (docker0 listed though not observed here).
    let (interfaces, addresses) = links(101);
    assert_eq!(
        desired_set_elements(&set, &running(), &interfaces, &addresses, Some(&exclusion)),
        admitted(&["172.21.0.5"])
    );
    // A new network and bridge, with its own link: not excluded.
    let mut grown = running();
    grown.networks.as_mut().unwrap().networks.push(network(
        "late",
        "br-fedcba987654",
        "172.30.0.0/16",
        "172.30.0.1",
    ));
    flushed(
        desired_set_elements(&set, &grown, &interfaces, &addresses, Some(&exclusion)),
        "Docker bridge(s) br-fedcba987654 appeared after planning",
    );
    assert_eq!(
        unlisted_docker_bridges(&exclusion, &grown).unwrap(),
        vec!["br-fedcba987654".to_owned()]
    );
    assert!(
        unlisted_docker_bridges(&exclusion, &running())
            .unwrap()
            .is_empty()
    );
    // A set with no FORWARD allow has no exclusion to compare.
    assert_eq!(
        desired_set_elements(&set, &grown, &interfaces, &addresses, None),
        admitted(&["172.21.0.5"])
    );
    // The inventory cannot be read: flushed, never assumed unchanged.
    let mut unresolved = running();
    unresolved.networks.as_mut().unwrap().networks[0].bridge =
        docker::NetworkBridge::Unresolved("odd".into());
    assert!(matches!(
        desired_set_elements(&set, &unresolved, &interfaces, &addresses, Some(&exclusion)),
        SetElements::Flush { .. }
    ));
    let mut unobserved = running();
    unobserved.networks = None;
    assert!(matches!(
        desired_set_elements(&set, &unobserved, &interfaces, &addresses, Some(&exclusion)),
        SetElements::Flush { .. }
    ));
}

fn sharer(identity: Option<&str>, id: &str, shares: &str) -> docker::ContainerObservation {
    let mut sharer = container(identity, id, &[]);
    sharer.network_mode = docker::NetworkMode::Container(shares.into());
    sharer
}

/// A container sharing an admitted identity's network namespace
/// (`--network container:<id>`) with another or an unresolved identity would
/// be admitted with it: refused at planning, withheld by docker-sync, also
/// for a sharer that appears after Apply.
#[test]
fn a_network_namespace_shared_with_another_identity_is_refused_and_withheld() {
    let (interfaces, addresses) = links(101);
    let web = || {
        container(
            Some("docker:web"),
            "c-web-0123456789ab",
            &[("web_net", "172.21.0.5")],
        )
    };
    // Fully observed: the web container and a sidecar of another identity
    // sharing its namespace (by full id, by prefix).
    for target in ["c-web-0123456789ab", "c-web-0123"] {
        let pair = observed(vec![web(), sharer(Some("docker:proxy"), "c-proxy", target)]);
        let refusal = plan_docker_source_sets("web", &pair, &interfaces, &addresses).unwrap_err();
        assert!(
            refusal.contains("shares its network namespace with container c-proxy (docker:proxy)"),
            "{target}: {refusal}"
        );
        // The sidecar's own identity is refused too: web is the other one.
        let refusal = plan_docker_source_sets("proxy", &pair, &interfaces, &addresses);
        assert!(refusal.is_err(), "{target}");
    }
    // An unresolved identity (no labels) is no better.
    let unlabelled = observed(vec![web(), sharer(None, "c-x", "c-web-0123456789ab")]);
    assert!(
        plan_docker_source_sets("web", &unlabelled, &interfaces, &addresses)
            .unwrap_err()
            .contains("identity unresolved")
    );
    // The same identity sharing is no conflict.
    let same = observed(vec![
        web(),
        sharer(Some("docker:web"), "c-w2", "c-web-0123456789ab"),
    ]);
    assert!(plan_docker_source_sets("web", &same, &interfaces, &addresses).is_ok());
    // A stopped sharer shares nothing.
    let mut stopped = sharer(Some("docker:proxy"), "c-proxy", "c-web-0123456789ab");
    stopped.lifecycle = docker::LifecycleState::Exited;
    stopped.operational_status = docker::OperationalStatus::Stopped;
    assert!(
        plan_docker_source_sets(
            "web",
            &observed(vec![web(), stopped]),
            &interfaces,
            &addresses
        )
        .is_ok()
    );
    // A web container that shares the namespace of a container that is not
    // observed at all.
    let mut lonely = web();
    lonely.network_mode = docker::NetworkMode::Container("gone".into());
    assert!(
        plan_docker_source_sets("web", &observed(vec![lonely]), &interfaces, &addresses)
            .unwrap_err()
            .contains("not observed")
    );

    // docker-sync: planned and admitted while the web container is alone;
    // a sharer appears after Apply: the address is withheld.
    let set = planned();
    let alone = observed(vec![web()]);
    assert_eq!(
        desired_set_elements(&set, &alone, &interfaces, &addresses, None),
        admitted(&["172.21.0.5"])
    );
    let after = observed(vec![
        web(),
        container(Some("docker:web"), "c-web-2", &[("web_net", "172.21.0.9")]),
        sharer(Some("docker:proxy"), "c-proxy", "c-web-0123456789ab"),
    ]);
    let SetElements::Admit { elements, refused } =
        desired_set_elements(&set, &after, &interfaces, &addresses, None)
    else {
        panic!("admits the unaffected replica");
    };
    // Only the container that shares its namespace is withheld.
    assert_eq!(
        elements,
        BTreeSet::from(["172.21.0.9".parse::<IpAddr>().unwrap()])
    );
    assert_eq!(refused.len(), 1);
    assert!(
        refused[0]
            .contains("c-web-0123456789ab shares its network namespace with container c-proxy")
    );
    // Transitively: a sharer of a sharer.
    let chain = observed(vec![
        web(),
        sharer(Some("docker:web"), "c-mid", "c-web-0123456789ab"),
        sharer(Some("docker:proxy"), "c-end", "c-mid"),
    ]);
    let SetElements::Admit { elements, refused } =
        desired_set_elements(&set, &chain, &interfaces, &addresses, None)
    else {
        panic!("admits nothing");
    };
    assert!(elements.is_empty());
    assert_eq!(refused.len(), 2, "{refused:?}");
}
