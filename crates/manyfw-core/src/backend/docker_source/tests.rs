use super::*;
use crate::host::{AddressScope, InterfaceAddress, InterfaceState, NetworkInterface};

const BRIDGE: &str = "br-0123456789ab";

fn network(name: &str, bridge: &str, subnet: &str, gateway: &str) -> docker::NetworkObservation {
    docker::NetworkObservation {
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
    desired_set_elements(set, docker, &interfaces, &addresses)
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
        desired_set_elements(&set, &running(), &interfaces, &addresses),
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
        desired_set_elements(&set, &readdressed, &moved.0, &moved.1),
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
