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
        master: None,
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
        netns: None,
        netns_gap: None,
        names: Vec::new(),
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
    desired_set_elements(set, docker, &interfaces, &addresses, &[])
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
fn a_planned_network_removed_recreated_or_its_bridge_gone_stops_the_renewal() {
    let set = planned();
    let running = || {
        observed(vec![container(
            Some("docker:web"),
            "c-web",
            &[("web_net", "172.21.0.5")],
        )])
    };
    let flushed = |result: SetElements, expected: &str| match result {
        SetElements::Withhold { reason } => assert!(reason.contains(expected), "{reason}"),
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
        desired_set_elements(&set, &running(), &interfaces, &addresses, &[]),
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
        desired_set_elements(&set, &readdressed, &moved.0, &moved.1, &[]),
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
    // A partial observation whose only gap is an identity diagnostic still
    // reads every container (the diagnostic is handled per instance); one
    // with a container Docker failed to inspect does not admit (see
    // `a_failed_inspection_leaves_an_unknown_sharer_so_nothing_is_admitted`).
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
        SetElements::Withhold { .. }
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
            matches!(desired(&set, &anonymous, 101), SetElements::Withhold { .. }),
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
        SetElements::Withhold { reason } => assert!(reason.contains(expected), "{reason}"),
        other => panic!("{expected}: {other:?}"),
    }
}

/// A network recreated under the same name, subnet, and bridge name (and so,
/// on a reused ifindex, the same link) has another ID: drift, the set is
/// flushed, and the ID is part of the planned network and of the set's name.
#[test]
fn a_changed_network_id_with_an_unchanged_link_stops_the_renewal() {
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
fn a_docker_bridge_the_plans_exclusion_does_not_list_stops_the_renewal() {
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
        desired_set_elements(
            &set,
            &running(),
            &interfaces,
            &addresses,
            &[ForwardOutputBound::ExcludesBridges(exclusion.clone())]
        ),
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
        desired_set_elements(
            &set,
            &grown,
            &interfaces,
            &addresses,
            &[ForwardOutputBound::ExcludesBridges(exclusion.clone())],
        ),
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
        desired_set_elements(&set, &grown, &interfaces, &addresses, &[]),
        admitted(&["172.21.0.5"])
    );
    // The inventory cannot be read: flushed, never assumed unchanged.
    let mut unresolved = running();
    unresolved.networks.as_mut().unwrap().networks[0].bridge =
        docker::NetworkBridge::Unresolved("odd".into());
    assert!(matches!(
        desired_set_elements(
            &set,
            &unresolved,
            &interfaces,
            &addresses,
            &[ForwardOutputBound::ExcludesBridges(exclusion.clone())]
        ),
        SetElements::Withhold { .. }
    ));
    let mut unobserved = running();
    unobserved.networks = None;
    assert!(matches!(
        desired_set_elements(
            &set,
            &unobserved,
            &interfaces,
            &addresses,
            &[ForwardOutputBound::ExcludesBridges(exclusion.clone())]
        ),
        SetElements::Withhold { .. }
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
            .contains("not a container that currently holds a network namespace")
    );

    // docker-sync: planned and admitted while the web container is alone;
    // a sharer appears after Apply: the address is withheld.
    let set = planned();
    let alone = observed(vec![web()]);
    assert_eq!(
        desired_set_elements(&set, &alone, &interfaces, &addresses, &[]),
        admitted(&["172.21.0.5"])
    );
    let after = observed(vec![
        web(),
        container(Some("docker:web"), "c-web-2", &[("web_net", "172.21.0.9")]),
        sharer(Some("docker:proxy"), "c-proxy", "c-web-0123456789ab"),
    ]);
    let SetElements::Admit { elements, refused } =
        desired_set_elements(&set, &after, &interfaces, &addresses, &[])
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
        desired_set_elements(&set, &chain, &interfaces, &addresses, &[])
    else {
        panic!("admits nothing");
    };
    assert!(elements.is_empty());
    assert_eq!(refused.len(), 2, "{refused:?}");
}

fn diag(code: docker::DiagnosticCode, instance: Option<&str>) -> docker::DiscoveryDiagnostic {
    docker::DiscoveryDiagnostic {
        code,
        message: "test".into(),
        instance_id: instance.map(str::to_owned),
    }
}

/// A sidecar whose inspection failed is in no namespace graph (Docker lists
/// it but cannot say what network it uses): it may be sharing an admitted
/// container's namespace, so nothing is admitted and no lease is renewed
/// while any container is unknown (#65 stage-5 re-audit).
#[test]
fn a_failed_inspection_leaves_an_unknown_sharer_so_nothing_is_admitted() {
    let set = planned();
    let healthy = || {
        observed(vec![
            container(Some("docker:web"), "c-web", &[("web_net", "172.21.0.5")]),
            container(Some("docker:web"), "c-web-2", &[("web_net", "172.21.0.9")]),
        ])
    };
    assert_eq!(
        desired(&set, &healthy(), 101),
        admitted(&["172.21.0.5", "172.21.0.9"])
    );
    // The sidecar is missing from the containers (its inspection failed),
    // only a diagnostic remains, and the outcome is Partial.
    for code in [
        docker::DiagnosticCode::InspectionFailed,
        docker::DiagnosticCode::MalformedContainer,
        docker::DiagnosticCode::CollectionError,
        docker::DiagnosticCode::TemporalInconsistency,
    ] {
        let mut gap = healthy();
        gap.outcome = docker::CollectionOutcome::Partial;
        gap.diagnostics.push(diag(code, Some("c-sidecar")));
        flushed(desired(&set, &gap, 101), "cannot be excluded");
        assert!(namespace_evidence_gap(&gap).is_some(), "{code:?}");
    }
    // Complete evidence: no gap.
    assert!(namespace_evidence_gap(&healthy()).is_none());
    // Other diagnostics are no gap (the containers are known).
    let mut identity_only = healthy();
    identity_only.outcome = docker::CollectionOutcome::Partial;
    identity_only.diagnostics.push(diag(
        docker::DiagnosticCode::IdentityUnresolved,
        Some("c-x"),
    ));
    assert!(namespace_evidence_gap(&identity_only).is_none());
}

/// A container selected by the same label whose identity Docker reports as
/// conflicting is not an established member: it counts as another identity
/// in its whole connected namespace, so everything in that namespace is
/// withheld, whatever label selected it; the unaffected replica stays.
#[test]
fn an_identity_conflict_propagates_across_the_connected_namespace() {
    let (interfaces, addresses) = links(101);
    let set = planned();
    let web = || {
        container(
            Some("docker:web"),
            "c-web-0123456789ab",
            &[("web_net", "172.21.0.5")],
        )
    };
    // A sidecar carrying the same ManyFW label (so the label alone says it
    // is web) whose Compose labels contradict it, sharing web's namespace.
    let mut sidecar = container(Some("docker:web"), "c-side", &[]);
    sidecar.network_mode = docker::NetworkMode::Container("c-web-0123456789ab".into());
    let mut docker = observed(vec![
        web(),
        sidecar,
        container(Some("docker:web"), "c-web-2", &[("web_net", "172.21.0.9")]),
    ]);
    // Established members sharing: no conflict.
    assert_eq!(
        desired_set_elements(&set, &docker, &interfaces, &addresses, &[]),
        admitted(&["172.21.0.5", "172.21.0.9"])
    );
    docker.outcome = docker::CollectionOutcome::Partial;
    docker.diagnostics.push(diag(
        docker::DiagnosticCode::IdentityConflict,
        Some("c-side"),
    ));
    let SetElements::Admit { elements, refused } =
        desired_set_elements(&set, &docker, &interfaces, &addresses, &[])
    else {
        panic!("admits the unaffected replica");
    };
    // Web (the namespace's owner) and the conflicted sidecar are both
    // withheld; the replica elsewhere stays.
    assert_eq!(
        elements,
        BTreeSet::from(["172.21.0.9".parse::<IpAddr>().unwrap()])
    );
    assert!(
        refused
            .iter()
            .any(|note| note.contains("c-web-0123456789ab shares its network namespace with container c-side (identity ambiguous)")),
        "{refused:?}"
    );
    assert!(
        refused
            .iter()
            .any(|note| note.contains("c-side has an ambiguous identity"))
    );
    // The planner refuses the same shape.
    assert!(
        plan_docker_source_sets("web", &docker, &interfaces, &addresses)
            .unwrap_err()
            .contains("ambiguous")
    );
    // A duplicate-identity diagnostic does the same.
    let mut duplicate = docker.clone();
    duplicate.diagnostics[0].code = docker::DiagnosticCode::DuplicateLogicalIdentity;
    assert!(
        desired_set_elements(&set, &duplicate, &interfaces, &addresses, &[])
            != admitted(&["172.21.0.5", "172.21.0.9"])
    );
}

/// A `container:` target resolves only when it identifies exactly one
/// container: an ambiguous prefix or replica key joins the sharer to every
/// candidate (so any admitted candidate is withheld), never to the first.
#[test]
fn an_ambiguous_container_target_withholds_every_candidate() {
    let (interfaces, addresses) = links(101);
    let set = planned();
    let a = || container(Some("docker:web"), "abcd1111", &[("web_net", "172.21.0.5")]);
    let b = || container(Some("docker:web"), "abcd2222", &[("web_net", "172.21.0.9")]);
    let mut sidecar = container(Some("docker:proxy"), "c-side", &[]);
    sidecar.network_mode = docker::NetworkMode::Container("abcd".into());
    let docker = observed(vec![a(), b(), sidecar.clone()]);
    // Both could be its namespace: both withheld, and no plan.
    assert_eq!(
        desired_set_elements(&set, &docker, &interfaces, &addresses, &[]),
        SetElements::Admit {
            elements: BTreeSet::new(),
            refused: vec![
                "container abcd1111 shares its network namespace with container c-side (docker:proxy): not admitted".into(),
                "container abcd2222 shares its network namespace with container c-side (docker:proxy): not admitted".into(),
            ]
        }
    );
    assert!(plan_docker_source_sets("web", &docker, &interfaces, &addresses).is_err());
    // A unique prefix identifies the one container: only it is shared; the
    // other replica stays admitted.
    sidecar.network_mode = docker::NetworkMode::Container("abcd1".into());
    let docker = observed(vec![a(), b(), sidecar.clone()]);
    let SetElements::Admit { elements, .. } =
        desired_set_elements(&set, &docker, &interfaces, &addresses, &[])
    else {
        panic!("admits");
    };
    assert_eq!(
        elements,
        BTreeSet::from(["172.21.0.9".parse::<IpAddr>().unwrap()])
    );
    // An exact ID wins over a longer id that merely starts with it.
    let mut prefixed = container(
        Some("docker:web"),
        "abcd11112",
        &[("web_net", "172.21.0.7")],
    );
    prefixed.instance.replica_key = "abcd11112".into();
    sidecar.network_mode = docker::NetworkMode::Container("abcd1111".into());
    let docker = observed(vec![a(), prefixed, sidecar]);
    let SetElements::Admit { elements, .. } =
        desired_set_elements(&set, &docker, &interfaces, &addresses, &[])
    else {
        panic!("admits");
    };
    assert_eq!(
        elements,
        BTreeSet::from(["172.21.0.7".parse::<IpAddr>().unwrap()])
    );
}

fn named(
    mut container: docker::ContainerObservation,
    names: &[&str],
) -> docker::ContainerObservation {
    container.names = names.iter().map(|name| (*name).to_owned()).collect();
    container
}

/// `container:<target>` resolves as Docker resolves a container reference:
/// an exact ID, else an exact name, else an ID prefix; never a service label
/// or a replica key (#65 stage-5 re-audit).
#[test]
fn a_container_target_is_an_id_or_a_name_never_a_label_or_replica_key() {
    let (interfaces, addresses) = links(101);
    let set = planned();
    // web's container is named `web-main` (its service label says `web`).
    let web = || {
        let mut web = named(
            container(
                Some("docker:web"),
                "aaaa1111bbbb",
                &[("web_net", "172.21.0.5")],
            ),
            &["web-main"],
        );
        web.instance.replica_key = "web".into();
        web
    };
    let other = || {
        let mut other = named(
            container(
                Some("docker:web"),
                "cccc2222dddd",
                &[("web_net", "172.21.0.9")],
            ),
            &["web-2"],
        );
        other.instance.replica_key = "web".into();
        other
    };
    let sidecar = |target: &str| {
        let mut sidecar = named(
            container(Some("docker:proxy"), "eeee3333ffff", &[]),
            &["proxy"],
        );
        sidecar.network_mode = docker::NetworkMode::Container(target.into());
        sidecar
    };
    let admitted_of = |docker: &docker::DockerDiscoveryResult| match desired_set_elements(
        &set,
        docker,
        &interfaces,
        &addresses,
        &[],
    ) {
        SetElements::Admit { elements, .. } => elements,
        other => panic!("{other:?}"),
    };
    // By name: a name distinct from the service label binds the sidecar to the
    // one container that bears it, and only that one is withheld.
    let by_name = observed(vec![web(), other(), sidecar("web-main")]);
    assert_eq!(
        admitted_of(&by_name),
        BTreeSet::from(["172.21.0.9".parse::<IpAddr>().unwrap()])
    );
    assert!(plan_docker_source_sets("web", &by_name, &interfaces, &addresses).is_err());
    // A leading slash is not part of a name, and a target never matches one.
    assert_eq!(
        admitted_of(&observed(vec![web(), other(), sidecar("web-2")])),
        BTreeSet::from(["172.21.0.5".parse::<IpAddr>().unwrap()])
    );
    // By exact id, and by unique id prefix.
    for target in ["aaaa1111bbbb", "aaaa1"] {
        assert_eq!(
            admitted_of(&observed(vec![web(), other(), sidecar(target)])),
            BTreeSet::from(["172.21.0.9".parse::<IpAddr>().unwrap()]),
            "{target}"
        );
    }
    // A misleading label: `web` is both containers' service label and replica
    // key but the name of neither, so the sidecar is bound to neither: a
    // running sharer whose target is not a container that currently holds a
    // namespace is missing evidence (the target may be a stopped, renamed, or
    // removed container whose namespace the sharer still sits in), so every
    // container of the identity is withheld, whatever names were reported.
    let misleading = observed(vec![web(), other(), sidecar("web")]);
    assert!(admitted_of(&misleading).is_empty());
    assert!(
        plan_docker_source_sets("web", &misleading, &interfaces, &addresses)
            .unwrap_err()
            .contains("currently holds a network namespace")
    );
    // The same with a snapshot that carries no names.
    let mut nameless = misleading.clone();
    for container in &mut nameless.containers {
        container.names.clear();
    }
    assert!(admitted_of(&nameless).is_empty());
    assert!(plan_docker_source_sets("web", &nameless, &interfaces, &addresses).is_err());
    // A full-length id that no observed container has is no exception: it may
    // be a removed container's, and the sharer still in its namespace.
    let absent = "0".repeat(64);
    let absent_target = observed(vec![web(), other(), sidecar(&absent)]);
    assert!(admitted_of(&absent_target).is_empty());
    // Docker's precedence: an exact id beats a name that is also an id prefix.
    let mut tricky = web();
    tricky.names = vec!["cccc2222".into()];
    let docker = observed(vec![tricky, other(), sidecar("cccc2222dddd")]);
    assert_eq!(
        admitted_of(&docker),
        BTreeSet::from(["172.21.0.5".parse::<IpAddr>().unwrap()])
    );
}

/// A paused container in the middle of a chain keeps its namespace and joins
/// its ends: the owner of a namespace shared through it is withheld.
#[test]
fn a_paused_intermediate_node_stays_in_the_namespace_graph() {
    let (interfaces, addresses) = links(101);
    let set = planned();
    let web = named(
        container(
            Some("docker:web"),
            "aaaa1111bbbb",
            &[("web_net", "172.21.0.5")],
        ),
        &["web-main"],
    );
    // M (paused, another identity) joins web's namespace; S joins M's.
    let mut middle = named(container(Some("docker:tools"), "mmmm0000", &[]), &["tools"]);
    middle.network_mode = docker::NetworkMode::Container("web-main".into());
    let mut end = named(
        container(Some("docker:proxy"), "eeee3333ffff", &[]),
        &["proxy"],
    );
    end.network_mode = docker::NetworkMode::Container("tools".into());
    for lifecycle in [
        docker::LifecycleState::Running,
        docker::LifecycleState::Paused,
        docker::LifecycleState::Restarting,
    ] {
        let mut paused = middle.clone();
        paused.lifecycle = lifecycle;
        paused.operational_status = match lifecycle {
            docker::LifecycleState::Running => docker::OperationalStatus::Running,
            docker::LifecycleState::Paused => docker::OperationalStatus::Paused,
            _ => docker::OperationalStatus::Restarting,
        };
        let docker = observed(vec![web.clone(), paused, end.clone()]);
        let SetElements::Admit { elements, refused } =
            desired_set_elements(&set, &docker, &interfaces, &addresses, &[])
        else {
            panic!("admits");
        };
        assert!(elements.is_empty(), "{lifecycle:?}: {refused:?}");
        assert!(
            plan_docker_source_sets("web", &docker, &interfaces, &addresses).is_err(),
            "{lifecycle:?}"
        );
    }
    // A STOPPED intermediate does not cut the chain: Docker joins a target
    // through the target's process, so S (container:M) stays in web's
    // namespace after M stops. A running sharer whose target is not a
    // container that currently holds a namespace is missing evidence, so web
    // is withheld, in the full discovery (M listed as exited) ...
    let mut stopped = middle.clone();
    stopped.lifecycle = docker::LifecycleState::Exited;
    stopped.operational_status = docker::OperationalStatus::Stopped;
    let docker = observed(vec![web.clone(), stopped, end.clone()]);
    let SetElements::Admit { elements, refused } =
        desired_set_elements(&set, &docker, &interfaces, &addresses, &[])
    else {
        panic!("admits");
    };
    assert!(elements.is_empty(), "{refused:?}");
    assert!(
        refused
            .iter()
            .any(|reason| reason.contains("currently holds a network namespace"))
    );
    assert!(plan_docker_source_sets("web", &docker, &interfaces, &addresses).is_err());
    // ... and in docker-sync's filtered listing (M not listed at all): the
    // same result, never "the target is provably not ours".
    let filtered = observed(vec![web, end]);
    let SetElements::Admit { elements, .. } =
        desired_set_elements(&set, &filtered, &interfaces, &addresses, &[])
    else {
        panic!("admits");
    };
    assert!(elements.is_empty());
}

/// Both output bounds of a `docker:` source's FORWARD allow (the negative
/// `oifname != { bridges }` list and a destination zone's positive outputs)
/// are checked against the live bridges for their own form: a zone-only allow
/// is no longer read as an empty exclusion list (which every bridge violates),
/// and a zone naming a Docker bridge now is a violation.
#[test]
fn the_two_forward_output_bounds_are_checked_in_their_own_form() {
    let set = planned();
    let (interfaces, addresses) = links(101);
    let docker = || {
        let mut docker = observed(vec![container(
            Some("docker:web"),
            "c-web",
            &[("web_net", "172.21.0.5")],
        )]);
        docker.networks.as_mut().unwrap().networks.push(network(
            "bridge",
            "docker0",
            "172.20.0.0/16",
            "172.20.0.1",
        ));
        docker
    };
    let zone = ForwardOutputBound::OnlyOutputs(vec!["eth1".into()]);
    let list = ForwardOutputBound::ExcludesBridges(vec![BRIDGE.into(), "docker0".into()]);
    // Positive zone only: the live Docker bridges (docker0 and the planned
    // one) are not in its outputs: admitted.
    assert_eq!(
        desired_set_elements(
            &set,
            &docker(),
            &interfaces,
            &addresses,
            std::slice::from_ref(&zone)
        ),
        admitted(&["172.21.0.5"])
    );
    assert!(
        forward_bound_violations(&zone, &docker())
            .unwrap()
            .is_empty()
    );
    // Zone and CIDR sharing the set: both bounds hold.
    assert_eq!(
        desired_set_elements(
            &set,
            &docker(),
            &interfaces,
            &addresses,
            &[zone.clone(), list.clone()]
        ),
        admitted(&["172.21.0.5"])
    );
    // A zone that names a Docker bridge now (docker0 was added to its
    // interfaces, or a network took the name): container-to-container.
    let naming = ForwardOutputBound::OnlyOutputs(vec!["eth1".into(), "docker0".into()]);
    assert_eq!(
        forward_bound_violations(&naming, &docker()).unwrap(),
        vec!["docker0".to_owned()]
    );
    flushed(
        desired_set_elements(&set, &docker(), &interfaces, &addresses, &[naming]),
        "now named by the destination zone's output interfaces",
    );
    // The negative list still catches a bridge it lacks, even beside a zone.
    let short = ForwardOutputBound::ExcludesBridges(vec![BRIDGE.into()]);
    flushed(
        desired_set_elements(&set, &docker(), &interfaces, &addresses, &[zone, short]),
        "appeared after planning",
    );
}

// ---- Exact namespace grouping by the namespace's own identity (round 6). ----

fn in_namespace(
    mut container: docker::ContainerObservation,
    dev: u64,
    ino: u64,
) -> docker::ContainerObservation {
    container.netns = Some(docker::NetnsIdentity { dev, ino });
    container
}

/// Two containers whose namespaces have the same inode are sharers, whatever
/// their network modes say (here both claim a bridge network: no `container:`
/// hint at all): web of one identity and a sidecar of another in one
/// namespace are refused and withheld. Different inodes: not sharers.
#[test]
fn containers_in_one_namespace_are_sharers_without_any_network_mode_hint() {
    let (interfaces, addresses) = links(101);
    let set = planned();
    let web = in_namespace(
        named(
            container(
                Some("docker:web"),
                "aaaa1111bbbb",
                &[("web_net", "172.21.0.5")],
            ),
            &["web-main"],
        ),
        4,
        4026532001,
    );
    let sidecar = |ino: u64| {
        in_namespace(
            named(
                container(Some("docker:proxy"), "eeee3333ffff", &[]),
                &["proxy"],
            ),
            4,
            ino,
        )
    };
    let admitted_with = |docker: &docker::DockerDiscoveryResult| match desired_set_elements(
        &set,
        docker,
        &interfaces,
        &addresses,
        &[],
    ) {
        SetElements::Admit { elements, .. } => elements,
        other => panic!("{other:?}"),
    };
    // Same inode, no hint: withheld, and the plan refuses the source.
    let shared = observed(vec![web.clone(), sidecar(4026532001)]);
    assert!(admitted_with(&shared).is_empty());
    let reason = plan_docker_source_sets("web", &shared, &interfaces, &addresses).unwrap_err();
    assert!(reason.contains("shares its network namespace"), "{reason}");
    // Another inode: not a sharer.
    let apart = observed(vec![web.clone(), sidecar(4026532002)]);
    assert_eq!(
        admitted_with(&apart),
        BTreeSet::from(["172.21.0.5".parse::<IpAddr>().unwrap()])
    );
    assert!(plan_docker_source_sets("web", &apart, &interfaces, &addresses).is_ok());
    // Same inode on another device is another namespace.
    let mut other_device = sidecar(4026532001);
    other_device.netns = Some(docker::NetnsIdentity {
        dev: 5,
        ino: 4026532001,
    });
    assert_eq!(
        admitted_with(&observed(vec![web.clone(), other_device])).len(),
        1
    );
    // A sharer of the same identity is no conflict.
    let mut twin = in_namespace(
        named(
            container(Some("docker:web"), "cccc2222dddd", &[]),
            &["web-twin"],
        ),
        4,
        4026532001,
    );
    twin.addresses.clear();
    assert_eq!(admitted_with(&observed(vec![web.clone(), twin])).len(), 1);
    // Host-network containers all share the host's namespace and say nothing
    // about each other: they are not sharers, and not an owner's conflict.
    let host = |id: &str, identity: &str| {
        let mut host = in_namespace(
            named(container(Some(identity), id, &[]), &[id]),
            4,
            4026531840,
        );
        host.network_mode = docker::NetworkMode::Host;
        host
    };
    let hosts = observed(vec![
        web,
        host("hhhh1111", "docker:agent"),
        host("hhhh2222", "docker:web"),
    ]);
    assert_eq!(admitted_with(&hosts).len(), 1);
}

/// web <- M (container:web) <- S (container:M, another identity), then M
/// stops: S remains in web's namespace (the inode shows it, with M gone from
/// the listing, renamed, or removed), and every variant withholds web.
#[test]
fn a_sharer_that_outlives_its_target_stays_in_the_namespace_the_inode_shows() {
    let (interfaces, addresses) = links(101);
    let set = planned();
    let ns = 4026532001;
    let web = in_namespace(
        named(
            container(
                Some("docker:web"),
                "aaaa1111bbbb",
                &[("web_net", "172.21.0.5")],
            ),
            &["web-main"],
        ),
        4,
        ns,
    );
    let sharer = |target: &str| {
        let mut sharer = in_namespace(
            named(
                container(Some("docker:proxy"), "eeee3333ffff", &[]),
                &["proxy"],
            ),
            4,
            ns,
        );
        sharer.network_mode = docker::NetworkMode::Container(target.into());
        sharer
    };
    let admitted_with = |docker: &docker::DockerDiscoveryResult| match desired_set_elements(
        &set,
        docker,
        &interfaces,
        &addresses,
        &[],
    ) {
        SetElements::Admit { elements, .. } => elements,
        other => panic!("{other:?}"),
    };
    // M removed (never listed), renamed (the sharer still names the old
    // name), or listed stopped: all withheld.
    for (label, containers) in [
        ("M removed", vec![web.clone(), sharer("tools")]),
        (
            "target renamed",
            vec![web.clone(), sharer("tools-old-name")],
        ),
    ] {
        assert!(admitted_with(&observed(containers)).is_empty(), "{label}");
    }
    // The inode alone withholds it too: a sharer naming a target that DOES
    // resolve (another container) but sitting in web's namespace.
    let mut elsewhere = in_namespace(
        named(container(Some("docker:tools"), "tttt0000", &[]), &["tools"]),
        4,
        4026532077,
    );
    elsewhere.addresses.clear();
    let mismatch = observed(vec![web.clone(), elsewhere, sharer("tools")]);
    assert!(admitted_with(&mismatch).is_empty());
    let reason = plan_docker_source_sets("web", &mismatch, &interfaces, &addresses).unwrap_err();
    assert!(reason.contains("shares its network namespace"), "{reason}");
    // The disagreement is also an evidence gap on its own.
    let gap = shared_namespace_gap("docker:web", &mismatch).unwrap();
    assert!(gap.contains("Docker's claim and /proc disagree"), "{gap}");
    // A running sharer whose target is a container that holds a namespace and
    // whose own namespace is that target's is the ordinary case: grouped.
    let mut tools = in_namespace(
        named(container(Some("docker:tools"), "tttt0000", &[]), &["tools"]),
        4,
        ns,
    );
    tools.network_mode = docker::NetworkMode::Container("web-main".into());
    tools.addresses.clear();
    let chain = observed(vec![web, tools, sharer("tools")]);
    assert!(admitted_with(&chain).is_empty());
}

/// A running or paused container whose namespace could not be identified
/// (`netns_gap`) is an evidence gap for the whole observation: docker-sync
/// withholds, and Apply's admission and forward-check refuse or say `unknown`
/// through the same gap as an uninspectable container.
#[test]
fn a_container_whose_namespace_could_not_be_identified_is_an_evidence_gap() {
    let (interfaces, addresses) = links(101);
    let set = planned();
    let web = named(
        container(
            Some("docker:web"),
            "aaaa1111bbbb",
            &[("web_net", "172.21.0.5")],
        ),
        &["web-main"],
    );
    let mut unreadable = named(container(Some("docker:other"), "oooo9999", &[]), &["other"]);
    unreadable.netns_gap = Some("/proc/4242/ns/net is unreadable: Permission denied".into());
    let docker = observed(vec![web.clone(), unreadable]);
    let reason = namespace_evidence_gap(&docker).unwrap();
    assert!(
        reason.contains("oooo9999") && reason.contains("Permission denied"),
        "{reason}"
    );
    assert!(namespace_evidence_gap(&observed(vec![web.clone()])).is_none());
    let SetElements::Withhold { reason } =
        desired_set_elements(&set, &docker, &interfaces, &addresses, &[])
    else {
        panic!("withholds");
    };
    assert!(reason.contains("could not be identified"), "{reason}");
    // Planning reads proven sharing only (as for an uninspectable container);
    // Apply's admission and docker-sync refuse or withhold on the gap.
}

/// With the kernel's namespace identity of both ends known the grouping is
/// exact, so what the graph cannot settle concerns only the identities that
/// could be in the affected namespace: a sharer whose own namespace is
/// identified is placed by that identity whatever its (unresolved or
/// contradicted) claim says; one whose own is unknown still withholds
/// every identity host-wide (round 7).
#[test]
fn a_gap_concerns_only_the_identities_that_could_share_the_affected_namespace() {
    let (interfaces, addresses) = links(101);
    let set = planned();
    let (ns_web, ns_other, ns_third) = (4026532001, 4026532077, 4026532099);
    let web_in = |ns: Option<u64>| {
        let web = named(
            container(
                Some("docker:web"),
                "aaaa1111bbbb",
                &[("web_net", "172.21.0.5")],
            ),
            &["web-main"],
        );
        match ns {
            Some(ino) => in_namespace(web, 4, ino),
            None => web,
        }
    };
    let proxy = |target: &str, ns: Option<u64>| {
        let mut proxy = named(
            container(Some("docker:proxy"), "eeee3333ffff", &[]),
            &["proxy"],
        );
        proxy.network_mode = docker::NetworkMode::Container(target.into());
        match ns {
            Some(ino) => in_namespace(proxy, 4, ino),
            None => proxy,
        }
    };
    let admitted = |docker: &docker::DockerDiscoveryResult| match desired_set_elements(
        &set,
        docker,
        &interfaces,
        &addresses,
        &[],
    ) {
        SetElements::Admit { elements, .. } => elements.len(),
        other => panic!("{other:?}"),
    };
    // 1. An unresolved target, the sharer's own namespace identified and not
    // web's: web is not affected (no gap, planning and Apply are not held up,
    // its address is admitted).
    let apart = observed(vec![web_in(Some(ns_web)), proxy("gone", Some(ns_other))]);
    assert_eq!(admitted(&apart), 1);
    assert_eq!(shared_namespace_gap("docker:web", &apart), None);
    assert!(plan_docker_source_sets("web", &apart, &interfaces, &addresses).is_ok());
    // ... the same sharer in web's namespace is a proven sharer, by inode ...
    let together = observed(vec![web_in(Some(ns_web)), proxy("gone", Some(ns_web))]);
    assert_eq!(admitted(&together), 0);
    assert!(
        shared_namespace_conflicts("docker:web", &together)
            .values()
            .any(|reason| reason.contains("shares its network namespace"))
    );
    // ... and one whose own namespace is unknown may be anywhere: host-wide,
    // however far web's namespace is from it, and web with no identity of its
    // own is held back by it as well.
    for web in [web_in(Some(ns_web)), web_in(None)] {
        let unknown = observed(vec![web, proxy("gone", None)]);
        assert_eq!(admitted(&unknown), 0);
        assert!(
            shared_namespace_gap("docker:web", &unknown)
                .unwrap()
                .contains("currently holds a network namespace")
        );
    }
    // 2. A claim the kernel contradicts (proxy says container:tools but sits in
    // another namespace) concerns the two namespaces involved, only.
    let tools = |ns: u64| {
        let mut tools = in_namespace(
            named(container(Some("docker:tools"), "tttt0000", &[]), &["tools"]),
            4,
            ns,
        );
        tools.addresses.clear();
        tools
    };
    // (web elsewhere entirely: unaffected, admitted, no gap)
    let unaffected = observed(vec![
        web_in(Some(ns_web)),
        tools(ns_other),
        proxy("tools", Some(ns_third)),
    ]);
    assert_eq!(admitted(&unaffected), 1);
    assert_eq!(shared_namespace_gap("docker:web", &unaffected), None);
    // (web in the sharer's namespace: a proven sharer; web in the target's
    // namespace, or with no identity: held back by the disagreement)
    for (label, web) in [
        ("web in the sharer's namespace", web_in(Some(ns_third))),
        ("web in the target's namespace", web_in(Some(ns_other))),
        ("web with no identified namespace", web_in(None)),
    ] {
        let affected = observed(vec![web, tools(ns_other), proxy("tools", Some(ns_third))]);
        assert_eq!(admitted(&affected), 0, "{label}");
    }
    let target_side = observed(vec![
        web_in(Some(ns_other)),
        tools(ns_other),
        proxy("tools", Some(ns_third)),
    ]);
    assert!(
        shared_namespace_gap("docker:web", &target_side)
            .unwrap()
            .contains("Docker's claim and /proc disagree")
    );
    // 3. A container whose own namespace could not be identified at all is
    // host-wide (`namespace_evidence_gap`), as before.
    let mut unidentified = proxy("gone", None);
    unidentified.netns_gap = Some("/proc/9/ns/net is unreadable (Permission denied)".into());
    let host_wide = observed(vec![web_in(Some(ns_web)), unidentified]);
    assert!(namespace_evidence_gap(&host_wide).is_some());
}

/// A crash-looping sidecar (restarting: no process now, so no namespace and no
/// packet) whose `container:` target was removed holds no namespace and does
/// not block other identities; once it runs again with a namespace that cannot
/// be established it is a gap again (round 8).
#[test]
fn a_restarting_sharer_with_a_removed_target_blocks_nobody_until_it_runs() {
    let (interfaces, addresses) = links(101);
    let set = planned();
    let web = in_namespace(
        named(
            container(
                Some("docker:web"),
                "aaaa1111bbbb",
                &[("web_net", "172.21.0.5")],
            ),
            &["web-main"],
        ),
        4,
        4026532001,
    );
    let sidecar = |lifecycle: docker::LifecycleState| {
        let mut sidecar = named(
            container(Some("docker:proxy"), "eeee3333ffff", &[]),
            &["proxy"],
        );
        sidecar.network_mode = docker::NetworkMode::Container("removed-target".into());
        sidecar.lifecycle = lifecycle;
        sidecar
    };
    let admitted = |docker: &docker::DockerDiscoveryResult| match desired_set_elements(
        &set,
        docker,
        &interfaces,
        &addresses,
        &[],
    ) {
        SetElements::Admit { elements, .. } => elements.len(),
        other => panic!("{other:?}"),
    };
    // Restarting, no process, target removed: web is admitted, no gap anywhere.
    let looping = observed(vec![
        web.clone(),
        sidecar(docker::LifecycleState::Restarting),
    ]);
    assert_eq!(admitted(&looping), 1);
    assert_eq!(shared_namespace_gap("docker:web", &looping), None);
    assert!(namespace_evidence_gap(&looping).is_none());
    assert!(plan_docker_source_sets("web", &looping, &interfaces, &addresses).is_ok());
    // The same sidecar once running with no established namespace: host-wide.
    let running = observed(vec![web.clone(), sidecar(docker::LifecycleState::Running)]);
    assert_eq!(admitted(&running), 0);
    assert!(
        shared_namespace_gap("docker:web", &running)
            .unwrap()
            .contains("currently holds a network namespace")
    );
    // Paused is a process too (it holds its namespace): a gap as well.
    let paused = observed(vec![web.clone(), sidecar(docker::LifecycleState::Paused)]);
    assert_eq!(admitted(&paused), 0);
    // A restarting sidecar whose target DOES resolve to a running container
    // still joins that container (it may be the one it restarts into): its
    // claim edge stays, so a target in web's own namespace is a sharer.
    let mut resolved = sidecar(docker::LifecycleState::Restarting);
    resolved.network_mode = docker::NetworkMode::Container("web-main".into());
    let joining = observed(vec![web.clone(), resolved]);
    assert_eq!(admitted(&joining), 0);
    // Running with an identified namespace elsewhere is unaffected, as before.
    let elsewhere = observed(vec![
        web,
        in_namespace(sidecar(docker::LifecycleState::Running), 4, 4026532077),
    ]);
    assert_eq!(admitted(&elsewhere), 1);
}

// Re-correlation across a reboot (#68): the kernel gives the bridge a new
// ifindex, so the planned one proves nothing any more and the network's
// identity is proven again from everything else the plan bound.

/// `web_net` as after a reboot: the same network, its bridge at ifindex 7.
fn rebooted() -> (
    docker::DockerDiscoveryResult,
    Vec<NetworkInterface>,
    Vec<InterfaceAddress>,
) {
    let docker = observed(vec![container(
        Some("docker:web"),
        "c-web",
        &[("web_net", "172.21.0.5")],
    )]);
    let (interfaces, addresses) = links(7);
    (docker, interfaces, addresses)
}

fn prove(
    set: &DockerSourceSet,
    docker: &docker::DockerDiscoveryResult,
    interfaces: &[NetworkInterface],
    addresses: &[InterfaceAddress],
) -> Result<u32, String> {
    prove_docker_source_link(
        std::slice::from_ref(set),
        "web_net",
        docker,
        interfaces,
        addresses,
    )
    .map_err(Unproven::into_reason)
}

/// What docker-sync would write after a reboot with whatever the proof said.
fn desired_after_reboot(
    set: &DockerSourceSet,
    docker: &docker::DockerDiscoveryResult,
    interfaces: &[NetworkInterface],
    addresses: &[InterfaceAddress],
) -> SetElements {
    let proof = prove(set, docker, interfaces, addresses);
    let proof = proof.map_err(Unproven::Mismatch);
    let links = SourceLinks::Rebooted([("web_net".to_owned(), proof)].into());
    desired_set_elements_in(set, &links, docker, interfaces, addresses, &[])
}

fn assert_withheld(result: SetElements, expected: &str) {
    match result {
        SetElements::Withhold { reason } => assert!(reason.contains(expected), "{reason}"),
        other => panic!("{expected}: {other:?}"),
    }
}

#[test]
fn the_same_network_after_a_reboot_is_proven_and_refilled() {
    let set = planned();
    let (docker, interfaces, addresses) = rebooted();
    // Without a proof the planned ifindex stands: withheld, as within a boot.
    assert_withheld(
        desired_set_elements(&set, &docker, &interfaces, &addresses, &[]),
        "the network or its bridge was recreated",
    );
    assert_eq!(prove(&set, &docker, &interfaces, &addresses), Ok(7));
    assert_eq!(
        desired_after_reboot(&set, &docker, &interfaces, &addresses),
        admitted(&["172.21.0.5"])
    );
    // The set keeps its planned name: it is what the restored rules name.
    assert_eq!(set.networks[0].bridge.ifindex, 101);
    assert!(set.is_well_formed());
}

#[test]
fn after_a_reboot_a_network_that_is_not_the_planned_one_is_never_proven() {
    type Change = fn(&mut docker::NetworkObservation);
    let cases: [(&str, Change, &str); 5] = [
        (
            "the bridge name reused by another network",
            |network| network.id = Some("other-id".into()),
            "has ID other-id now",
        ),
        (
            "no ID observed",
            |network| network.id = None,
            "was not observed",
        ),
        (
            "another driver",
            |network| network.driver = "overlay".into(),
            "driver",
        ),
        (
            "another bridge name",
            |network| network.bridge = docker::NetworkBridge::Interface("br-other".into()),
            "br-other",
        ),
        (
            "the same ID, another subnet",
            |network| {
                network.subnets = vec!["172.21.0.0/24".parse().unwrap()];
            },
            "subnets",
        ),
    ];
    for (label, change, expected) in cases {
        let set = planned();
        let (mut docker, mut interfaces, mut addresses) = rebooted();
        change(&mut docker.networks.as_mut().unwrap().networks[0]);
        // The links of whatever the network now says stay correlatable, so
        // only the change under test decides.
        interfaces.push(link("br-other", 8));
        addresses.push(address(8, "br-other", "172.29.0.1", 16));
        if label == "another bridge name" {
            addresses = vec![address(8, "br-other", "172.21.0.1", 16)];
        }
        if label == "the same ID, another subnet" {
            addresses = vec![address(7, BRIDGE, "172.21.0.1", 24)];
        }
        let reason = prove(&set, &docker, &interfaces, &addresses).expect_err(label);
        assert!(reason.contains(expected), "{label}: {reason}");
        assert_withheld(
            desired_after_reboot(&set, &docker, &interfaces, &addresses),
            "",
        );
    }
}

#[test]
fn after_a_reboot_the_live_link_must_be_that_network_s_bridge() {
    let set = planned();
    let (docker, interfaces, addresses) = rebooted();
    let refused = |interfaces: &[NetworkInterface], addresses: &[InterfaceAddress], expected| {
        let reason = prove(&set, &docker, interfaces, addresses).expect_err(expected);
        assert!(reason.contains(expected), "{reason}");
        assert_withheld(
            desired_after_reboot(&set, &docker, interfaces, addresses),
            expected,
        );
    };
    let mut dummy = interfaces.clone();
    dummy[0].kind = Some("dummy".into());
    refused(&dummy, &addresses, "is not a bridge link");
    let mut kindless = interfaces.clone();
    kindless[0].kind = None;
    refused(&kindless, &addresses, "is not a bridge link");
    refused(&[], &addresses, "not one link");
    refused(&interfaces, &[], "does not hold gateway");
    refused(
        &interfaces,
        &[address(7, BRIDGE, "172.21.0.2", 16)],
        "does not hold gateway",
    );
    // Ambiguous: another link holds the gateway too.
    let mut two_links = interfaces.clone();
    two_links.push(link("br-second", 8));
    let mut two_holders = addresses.clone();
    two_holders.push(address(8, "br-second", "172.21.0.1", 16));
    refused(&two_links, &two_holders, "another link");
}

#[test]
fn after_a_reboot_an_ambiguous_or_incomplete_observation_proves_nothing() {
    let set = planned();
    let (docker, interfaces, addresses) = rebooted();
    let refused = |docker: &docker::DockerDiscoveryResult, expected: &str| {
        let reason = prove(&set, docker, &interfaces, &addresses).expect_err(expected);
        assert!(reason.contains(expected), "{reason}");
    };
    let mut twice = docker.clone();
    twice.networks.as_mut().unwrap().networks.push(network(
        "other_net",
        BRIDGE,
        "172.29.0.0/16",
        "172.29.0.1",
    ));
    refused(&twice, "other_net");
    let mut no_gateway = docker.clone();
    no_gateway.networks.as_mut().unwrap().networks[0]
        .gateways
        .clear();
    refused(&no_gateway, "reports no gateway");
    let mut partial = docker.clone();
    partial.networks.as_mut().unwrap().outcome = docker::CollectionOutcome::Partial;
    refused(&partial, "Partial");
    let mut unobserved = docker.clone();
    unobserved.networks = None;
    refused(&unobserved, "not observed");
    let mut gone = docker.clone();
    gone.networks.as_mut().unwrap().networks.clear();
    refused(&gone, "not observed exactly once");
    // A network the plan never named cannot be proven.
    let reason = prove_docker_source_link(
        std::slice::from_ref(&set),
        "other_net",
        &docker,
        &interfaces,
        &addresses,
    )
    .unwrap_err()
    .into_reason();
    assert!(reason.contains("not planned"), "{reason}");
}

/// The default `bridge` network is recreated, with another ID, when the
/// Docker daemon starts: it is refused by its ID like any recreated network,
/// never accepted by its name or `docker0`.
#[test]
fn a_default_bridge_network_with_another_id_after_a_reboot_is_refused() {
    let default_bridge = |id: &str| {
        let mut observation = observed(vec![container(
            Some("docker:web"),
            "c-web",
            &[("bridge", "172.17.0.5")],
        )]);
        let mut network = network("bridge", "docker0", "172.17.0.0/16", "172.17.0.1");
        network.id = Some(id.into());
        observation.networks.as_mut().unwrap().networks = vec![network];
        observation
    };
    let at = |index| {
        (
            vec![link("docker0", index)],
            vec![address(index, "docker0", "172.17.0.1", 16)],
        )
    };
    let (interfaces, addresses) = at(3);
    let sets = plan_docker_source_sets("web", &default_bridge("boot-one"), &interfaces, &addresses)
        .unwrap();
    let (interfaces, addresses) = at(4);
    let reason = prove_docker_source_link(
        &sets,
        "bridge",
        &default_bridge("boot-two"),
        &interfaces,
        &addresses,
    )
    .unwrap_err()
    .into_reason();
    assert!(reason.contains("has ID boot-two now"), "{reason}");
    // With an unchanged ID (a daemon that kept it) the same proof holds.
    assert_eq!(
        prove_docker_source_link(
            &sets,
            "bridge",
            &default_bridge("boot-one"),
            &interfaces,
            &addresses
        ),
        Ok(4)
    );
}

#[test]
fn a_dual_stack_network_is_proven_only_with_all_its_subnets_and_gateways() {
    let dual = || {
        let mut observation = observed(vec![container(
            Some("docker:web"),
            "c-web",
            &[("web_net", "172.21.0.5"), ("web_net", "fd00:21::5")],
        )]);
        let network = &mut observation.networks.as_mut().unwrap().networks[0];
        network.subnets.push("fd00:21::/64".parse().unwrap());
        network.gateways.push("fd00:21::1".parse().unwrap());
        observation
    };
    let at = |index| {
        let (interfaces, mut addresses) = links(index);
        addresses.push(address(index, BRIDGE, "fd00:21::1", 64));
        (interfaces, addresses)
    };
    let (interfaces, addresses) = at(101);
    let sets = plan_docker_source_sets("web", &dual(), &interfaces, &addresses).unwrap();
    assert_eq!(sets.len(), 2, "{sets:?}");
    let (interfaces, addresses) = at(7);
    let proof = prove_docker_source_link(&sets, "web_net", &dual(), &interfaces, &addresses);
    assert_eq!(proof, Ok(7));
    let source = SourceLinks::Rebooted([("web_net".to_owned(), proof)].into());
    for set in &sets {
        let expected = match set.family {
            AddressFamily::Ipv4 => "172.21.0.5",
            AddressFamily::Ipv6 => "fd00:21::5",
        };
        assert_eq!(
            desired_set_elements_in(set, &source, &dual(), &interfaces, &addresses, &[]),
            admitted(&[expected])
        );
    }
    // The IPv6 subnet gone (Docker reports IPv4 only), or changed, refuses
    // the whole network, IPv4 included.
    for change in [None, Some("fd00:22::/64")] {
        let mut other = dual();
        let network = &mut other.networks.as_mut().unwrap().networks[0];
        network.subnets.truncate(1);
        network.gateways.truncate(1);
        if let Some(subnet) = change {
            network.subnets.push(subnet.parse().unwrap());
        }
        let reason = prove_docker_source_link(&sets, "web_net", &other, &interfaces, &addresses)
            .unwrap_err()
            .into_reason();
        assert!(reason.contains("subnets"), "{reason}");
    }
    // The IPv6 gateway not on the bridge.
    let (interfaces, addresses) = links(7);
    let reason = prove_docker_source_link(&sets, "web_net", &dual(), &interfaces, &addresses)
        .unwrap_err()
        .into_reason();
    assert!(reason.contains("fd00:21::1"), "{reason}");
}

/// Once proven, the new ifindex is as authoritative as the planned one was:
/// another change in the same boot is withheld, and so is a refused or
/// unmentioned network even when the planned ifindex happens to match.
#[test]
fn a_correlated_ifindex_is_authoritative_and_an_unproven_network_is_withheld() {
    let set = planned();
    let (docker, _, _) = rebooted();
    let recorded = SourceLinks::Rebooted([("web_net".to_owned(), Ok(7))].into());
    let at = |index| links(index);
    let (interfaces, addresses) = at(7);
    assert_eq!(
        desired_set_elements_in(&set, &recorded, &docker, &interfaces, &addresses, &[]),
        admitted(&["172.21.0.5"])
    );
    for index in [8, 101] {
        let (interfaces, addresses) = at(index);
        assert_withheld(
            desired_set_elements_in(&set, &recorded, &docker, &interfaces, &addresses, &[]),
            "the network or its bridge was recreated",
        );
    }
    for source in [
        SourceLinks::Rebooted(Default::default()),
        SourceLinks::Rebooted(
            [(
                "web_net".to_owned(),
                Err(Unproven::Mismatch("not proven".to_owned())),
            )]
            .into(),
        ),
    ] {
        let (interfaces, addresses) = at(101);
        assert_withheld(
            desired_set_elements_in(&set, &source, &docker, &interfaces, &addresses, &[]),
            "rebooted",
        );
    }
    let (interfaces, addresses) = at(101);
    assert_eq!(
        check_docker_source_networks_in(
            &set,
            &SourceLinks::AsPlanned,
            &docker,
            &interfaces,
            &addresses
        ),
        Ok(())
    );
}

fn kind(
    set: &DockerSourceSet,
    docker: &docker::DockerDiscoveryResult,
    interfaces: &[NetworkInterface],
    addresses: &[InterfaceAddress],
) -> &'static str {
    match prove_docker_source_link(
        std::slice::from_ref(set),
        "web_net",
        docker,
        interfaces,
        addresses,
    ) {
        Ok(_) => "proven",
        Err(Unproven::Mismatch(_)) => "mismatch",
        Err(Unproven::EvidenceGap(_)) => "gap",
    }
}

/// What could not be observed is not proof that anything differs.
#[test]
fn a_proof_tells_missing_evidence_from_a_mismatch() {
    let set = planned();
    let (docker, interfaces, addresses) = rebooted();
    let with = |change: fn(&mut docker::DockerDiscoveryResult)| {
        let mut changed = docker.clone();
        change(&mut changed);
        kind(&set, &changed, &interfaces, &addresses)
    };
    assert_eq!(with(|_| {}), "proven");
    assert_eq!(
        with(|docker| docker.outcome = docker::CollectionOutcome::Unavailable),
        "gap"
    );
    assert_eq!(with(|docker| docker.networks = None), "gap");
    assert_eq!(
        with(|docker| {
            docker.networks.as_mut().unwrap().outcome = docker::CollectionOutcome::Partial
        }),
        "gap"
    );
    assert_eq!(
        with(|docker| docker.networks.as_mut().unwrap().networks[0].id = None),
        "gap"
    );
    assert_eq!(
        with(|docker| {
            docker.networks.as_mut().unwrap().networks[0].id = Some("other-id".into())
        }),
        "mismatch"
    );
    assert_eq!(
        with(|docker| docker.networks.as_mut().unwrap().networks.clear()),
        "mismatch"
    );
    assert_eq!(kind(&set, &docker, &[], &addresses), "mismatch");
}

#[test]
fn a_missing_ifindex_never_hides_a_mismatch() {
    let set = planned();
    let (docker, interfaces, addresses) = rebooted();
    let gap = SourceLinks::Rebooted(
        [(
            "web_net".to_owned(),
            Err(Unproven::EvidenceGap("no boot ID".to_owned())),
        )]
        .into(),
    );
    let check = |docker: &docker::DockerDiscoveryResult| {
        check_docker_source_networks_in(&set, &gap, docker, &interfaces, &addresses)
    };
    assert!(matches!(check(&docker), Err(Unproven::EvidenceGap(_))));
    let mut changed = docker.clone();
    changed.networks.as_mut().unwrap().networks[0].subnets = vec![
        "172.21.0.0/16".parse().unwrap(),
        "172.22.0.0/16".parse().unwrap(),
    ];
    assert!(matches!(check(&changed), Err(Unproven::Mismatch(_))));
}

#[test]
fn an_ipv6_only_network_is_proven_at_a_new_ifindex() {
    let observation = || {
        let mut observation = observed(vec![container(
            Some("docker:web"),
            "c-web",
            &[("web_net", "fd00:21::5")],
        )]);
        let network = &mut observation.networks.as_mut().unwrap().networks[0];
        network.subnets = vec!["fd00:21::/64".parse().unwrap()];
        network.gateways = vec!["fd00:21::1".parse().unwrap()];
        observation
    };
    let at = |index| {
        (
            vec![link(BRIDGE, index)],
            vec![address(index, BRIDGE, "fd00:21::1", 64)],
        )
    };
    let (interfaces, addresses) = at(101);
    let sets = plan_docker_source_sets("web", &observation(), &interfaces, &addresses).unwrap();
    let [set] = sets.as_slice() else {
        panic!("{sets:?}");
    };
    assert_eq!(set.family, AddressFamily::Ipv6);
    let (interfaces, addresses) = at(7);
    let proof = prove_docker_source_link(&sets, "web_net", &observation(), &interfaces, &addresses);
    assert_eq!(proof, Ok(7));
    assert_eq!(
        desired_set_elements_in(
            set,
            &SourceLinks::Rebooted([("web_net".to_owned(), proof)].into()),
            &observation(),
            &interfaces,
            &addresses,
            &[]
        ),
        admitted(&["fd00:21::5"])
    );
}

/// `web_net` with 172.21.0.0/16 and fd00:21::/64, one container on both.
fn dual_stack() -> docker::DockerDiscoveryResult {
    let mut observation = observed(vec![container(
        Some("docker:web"),
        "c-web",
        &[("web_net", "172.21.0.5"), ("web_net", "fd00:21::5")],
    )]);
    let network = &mut observation.networks.as_mut().unwrap().networks[0];
    network.subnets.push("fd00:21::/64".parse().unwrap());
    network.gateways.push("fd00:21::1".parse().unwrap());
    observation
}

fn dual_stack_links(index: u32) -> (Vec<NetworkInterface>, Vec<InterfaceAddress>) {
    let (interfaces, mut addresses) = links(index);
    addresses.push(address(index, BRIDGE, "fd00:21::1", 64));
    (interfaces, addresses)
}

/// The sets a plan whose rules use one family only holds.
fn planned_of(family: AddressFamily) -> Vec<DockerSourceSet> {
    let (interfaces, addresses) = dual_stack_links(101);
    let mut sets = plan_docker_source_sets("web", &dual_stack(), &interfaces, &addresses).unwrap();
    sets.retain(|set| set.family == family);
    assert_eq!(sets.len(), 1);
    sets
}

/// A dual-stack network only one family of which the rules use is proven after
/// a reboot, as it stands in the boot of the Apply: only the subnets of the
/// planned families are compared. Every gateway Docker reports, of both, must
/// still be on the one link.
#[test]
fn a_dual_stack_network_used_by_one_family_is_proven_after_a_reboot() {
    for (family, unused_subnet, admitted_address) in [
        (AddressFamily::Ipv4, "fd00:22::/64", "172.21.0.5"),
        (AddressFamily::Ipv6, "172.22.0.0/16", "fd00:21::5"),
    ] {
        let sets = planned_of(family);
        let (interfaces, addresses) = dual_stack_links(7);
        let prove = |docker: &docker::DockerDiscoveryResult| {
            prove_docker_source_link(&sets, "web_net", docker, &interfaces, &addresses)
        };
        let proof = prove(&dual_stack());
        assert_eq!(proof, Ok(7), "{family:?}");
        let source = SourceLinks::Rebooted([("web_net".to_owned(), proof)].into());
        assert_eq!(
            desired_set_elements_in(
                &sets[0],
                &source,
                &dual_stack(),
                &interfaces,
                &addresses,
                &[]
            ),
            admitted(&[admitted_address])
        );
        let subnet_of = |docker: &mut docker::DockerDiscoveryResult, v4: bool, subnet: &str| {
            let network = &mut docker.networks.as_mut().unwrap().networks[0];
            let index = usize::from(!v4);
            network.subnets[index] = subnet.parse().unwrap();
        };
        // The planned family's subnet changed (the gateway stays inside it):
        // refused.
        let v4 = family == AddressFamily::Ipv4;
        let mut changed = dual_stack();
        subnet_of(
            &mut changed,
            v4,
            if v4 { "172.21.0.0/17" } else { "fd00:21::/80" },
        );
        let (interfaces, mut addresses) = dual_stack_links(7);
        for address in &mut addresses {
            if address.address.is_ipv4() == v4 {
                address.prefix_length = Some(if v4 { 17 } else { 80 });
            }
        }
        let reason = prove_docker_source_link(&sets, "web_net", &changed, &interfaces, &addresses);
        assert!(
            matches!(&reason, Err(Unproven::Mismatch(reason)) if reason.contains("subnets")),
            "{family:?}: {reason:?}"
        );
        // The unused family's subnet is not part of the plan.
        let mut unused = dual_stack();
        let network = &mut unused.networks.as_mut().unwrap().networks[0];
        network.subnets.push(unused_subnet.parse().unwrap());
        assert_eq!(prove(&unused), Ok(7), "{family:?}");
    }
    // The unused family's gateway not on the bridge refuses all the same.
    let sets = planned_of(AddressFamily::Ipv4);
    let (interfaces, addresses) = links(7);
    let reason = prove_docker_source_link(&sets, "web_net", &dual_stack(), &interfaces, &addresses)
        .unwrap_err()
        .into_reason();
    assert!(reason.contains("fd00:21::1"), "{reason}");
}

/// A network whose ID, or whose list, was not observed is a gap in the same
/// boot's check too, not proof of another network; a mismatch elsewhere still
/// is one.
#[test]
fn an_unobserved_network_is_a_gap_to_the_check_as_to_the_proof() {
    let set = planned();
    let (interfaces, addresses) = links(101);
    let check = |docker: &docker::DockerDiscoveryResult| {
        check_docker_source_networks_in(
            &set,
            &SourceLinks::AsPlanned,
            docker,
            &interfaces,
            &addresses,
        )
    };
    let running = observed(vec![]);
    assert_eq!(check(&running), Ok(()));
    let mut no_id = running.clone();
    no_id.networks.as_mut().unwrap().networks[0].id = None;
    let mut partial = running.clone();
    partial.networks.as_mut().unwrap().outcome = docker::CollectionOutcome::Partial;
    for docker in [&no_id, &partial] {
        assert!(
            matches!(check(docker), Err(Unproven::EvidenceGap(_))),
            "{:?}",
            check(docker)
        );
    }
    let mut removed = running.clone();
    removed.networks.as_mut().unwrap().networks.clear();
    assert!(matches!(check(&removed), Err(Unproven::Mismatch(_))));
    // A gap on one network does not hide a mismatch on another.
    let mut two = set.clone();
    let mut second = two.networks[0].clone();
    second.name = "db_net".into();
    second.id = "db_net-id".into();
    two.networks.push(second);
    let mut mixed = no_id;
    let mut recreated = network("db_net", BRIDGE, "172.21.0.0/16", "172.21.0.1");
    recreated.id = Some("recreated-id".into());
    mixed.networks.as_mut().unwrap().networks.push(recreated);
    assert!(matches!(
        check_docker_source_networks_in(
            &two,
            &SourceLinks::AsPlanned,
            &mixed,
            &interfaces,
            &addresses
        ),
        Err(Unproven::Mismatch(_))
    ));
}
