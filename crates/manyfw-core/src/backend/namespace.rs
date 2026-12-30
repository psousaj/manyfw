//! Which network namespace a container's traffic is in, and what that means
//! for a plan's drops of `docker:` services.

use std::collections::BTreeSet;

use super::{
    AddressFamily, PacketPath, PlanOperation, docker_source::resolve_container_target,
    endpoint_protocol_matches,
};
use crate::{Action, PortScope, Protocol, Selector, docker};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkNamespace {
    /// The host's: its ports are this host's ports.
    Host,
    /// One of its own, or of another container that has its own.
    Own,
    /// Not told: an unread network mode, a `container:` chain that does not
    /// resolve or comes back to itself, or one `/proc` contradicts.
    Unknown,
}

/// The namespace of `container`, following `container:` targets through
/// every observed container, stopped ones included.
pub(crate) fn network_namespace(
    container: &docker::ContainerObservation,
    containers: &[docker::ContainerObservation],
) -> NetworkNamespace {
    follow(
        container,
        &containers.iter().collect::<Vec<_>>(),
        &mut Vec::new(),
    )
}

fn follow<'a>(
    container: &'a docker::ContainerObservation,
    all: &[&'a docker::ContainerObservation],
    path: &mut Vec<&'a str>,
) -> NetworkNamespace {
    let target = match &container.network_mode {
        docker::NetworkMode::Host => return NetworkNamespace::Host,
        docker::NetworkMode::Bridge | docker::NetworkMode::None => return NetworkNamespace::Own,
        // The Engine adapter reports a mode it did not read as `unknown`.
        docker::NetworkMode::Custom(name) if name != "unknown" => return NetworkNamespace::Own,
        docker::NetworkMode::Custom(_) | docker::NetworkMode::Unknown(_) => {
            return NetworkNamespace::Unknown;
        }
        docker::NetworkMode::Container(target) => target,
    };
    path.push(&container.instance.id);
    let found = resolve_container_target(target, all)
        .into_iter()
        .map(|index| {
            let next = all[index];
            let disagrees = matches!(
                (container.netns, next.netns),
                (Some(own), Some(theirs)) if own != theirs
            );
            if disagrees || path.contains(&next.instance.id.as_str()) {
                NetworkNamespace::Unknown
            } else {
                follow(next, all, path)
            }
        })
        .collect::<Vec<_>>();
    path.pop();
    // An ambiguous target may be any of its candidates.
    if found.contains(&NetworkNamespace::Host) {
        NetworkNamespace::Host
    } else if found.is_empty() || found.contains(&NetworkNamespace::Unknown) {
        NetworkNamespace::Unknown
    } else {
        NetworkNamespace::Own
    }
}

/// Not proven stopped: it runs, or holds its place to run again (paused,
/// restarting, a state Docker did not name).
fn may_run(container: &docker::ContainerObservation) -> bool {
    !matches!(
        container.lifecycle,
        docker::LifecycleState::Exited
            | docker::LifecycleState::Created
            | docker::LifecycleState::Dead
    )
}

fn runs_as(container: &docker::ContainerObservation, selector: &str) -> bool {
    container.logical_identity.as_ref().is_some_and(|identity| {
        identity.value == selector || identity.value == format!("docker:{selector}")
    })
}

/// The containers of `docker:selector` that may run in `namespace`.
fn replicas<'a>(
    selector: &'a str,
    containers: &'a [docker::ContainerObservation],
    namespace: NetworkNamespace,
) -> impl Iterator<Item = &'a docker::ContainerObservation> {
    containers.iter().filter(move |container| {
        may_run(container)
            && runs_as(container, selector)
            && network_namespace(container, containers) == namespace
    })
}

/// Whether a container of `docker:selector` may run in the host's namespace.
pub(crate) fn runs_in_host_network(
    selector: &str,
    containers: &[docker::ContainerObservation],
) -> bool {
    replicas(selector, containers, NetworkNamespace::Host)
        .next()
        .is_some()
}

/// Why `docker:selector` cannot be placed: one of its containers may be
/// anywhere, this host's namespace included.
pub(crate) fn unplaced_replica(
    selector: &str,
    containers: &[docker::ContainerObservation],
) -> Option<String> {
    replicas(selector, containers, NetworkNamespace::Unknown)
        .next()
        .map(|container| {
            format!(
                "the network namespace of container {} of docker:{selector} cannot be told (its network mode is unread, or its container: chain is unresolved, cycles, or disagrees with /proc)",
                container.instance.id
            )
        })
}

/// What a plan's drops of `docker:` services no longer cover in `docker`,
/// which must have been observed completely: `Ok(Some)` is drift, an error
/// that it cannot be told.
///
/// A container in the host's namespace needs the rule's INPUT drop. A rule
/// that planned one (or any other INPUT operation) matches no publication
/// there, so every publication it names must have an operation of its own.
pub fn docker_drop_drift(
    operations: &[PlanOperation],
    docker: &docker::DockerDiscoveryResult,
) -> Result<Option<String>, String> {
    struct Drop<'a> {
        rule_id: &'a str,
        selector: &'a str,
        protocol: Protocol,
        ports: &'a PortScope,
        path: PacketPath,
        family: AddressFamily,
        /// Whether it matches this host's own listening ports.
        host_listeners: bool,
        host_port: Option<u16>,
        host_address: Option<std::net::IpAddr>,
    }
    let drops = operations
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::EnsureRule {
                rule_id,
                destination: Selector::Docker(selector),
                action,
                protocol,
                ports,
                path,
                family,
                publication,
                host_port,
                host_address,
                ..
            } if *action != Action::Allow => Some(Drop {
                rule_id,
                selector,
                protocol: *protocol,
                ports,
                path: *path,
                family: *family,
                host_listeners: *path == PacketPath::Input && publication.is_none(),
                host_port: *host_port,
                host_address: (**host_address).filter(|address| !address.is_unspecified()),
            }),
            _ => None,
        })
        .collect::<Vec<_>>();
    let replan = "rediscover, re-plan, bind, and Apply";
    for rule in drops
        .iter()
        .map(|drop| drop.rule_id)
        .collect::<BTreeSet<_>>()
    {
        let of_rule = drops
            .iter()
            .filter(|drop| drop.rule_id == rule)
            .collect::<Vec<_>>();
        let selector = of_rule[0].selector;
        if let Some(reason) = unplaced_replica(selector, &docker.containers) {
            return Err(format!("rule {rule}: {reason}"));
        }
        let families = of_rule
            .iter()
            .map(|drop| drop.family)
            .collect::<BTreeSet<_>>();
        let uncovered = families.iter().any(|family| {
            !of_rule
                .iter()
                .any(|drop| drop.host_listeners && drop.family == *family)
        });
        let host_replica = replicas(selector, &docker.containers, NetworkNamespace::Host).next();
        if let Some(container) = host_replica.filter(|_| uncovered) {
            return Ok(Some(format!(
                "container {} of docker:{selector} now runs in the host network namespace, and rule {rule} has no INPUT drop for it; {replan}",
                container.instance.id
            )));
        }
        if of_rule.iter().all(|drop| drop.path != PacketPath::Input) {
            continue;
        }
        let protocol = of_rule[0].protocol;
        let ports = of_rule[0].ports;
        let named = |endpoint: &docker::ObservedPublishedEndpoint| {
            endpoint_protocol_matches(protocol, endpoint.protocol)
                && match ports {
                    PortScope::Any => true,
                    PortScope::Specific(ranges) => ranges
                        .iter()
                        .any(|range| (range.start..=range.end).contains(&endpoint.container_port)),
                    PortScope::NotApplicable => false,
                }
        };
        let endpoints = docker
            .containers
            .iter()
            .filter(|container| may_run(container) && runs_as(container, selector))
            .flat_map(|container| &container.observed_endpoints)
            .filter(|endpoint| {
                endpoint.network_mode != docker::NetworkMode::Host && named(endpoint)
            });
        for endpoint in endpoints {
            let of_family = |family: &AddressFamily| {
                let ipv4 = *family == AddressFamily::Ipv4;
                match endpoint.family {
                    docker::IpFamily::Ipv4 => ipv4,
                    docker::IpFamily::Ipv6 => !ipv4,
                    docker::IpFamily::Unspecified => endpoint
                        .host
                        .address
                        .is_none_or(|address| address.is_ipv4() == ipv4),
                }
            };
            let uncovered = families
                .iter()
                .filter(|family| of_family(family))
                .any(|family| {
                    !of_rule.iter().any(|drop| {
                        drop.family == *family
                            && drop.host_port == Some(endpoint.host.port)
                            && (drop.host_address.is_none()
                                || drop.host_address == endpoint.host.address)
                    })
                });
            if uncovered {
                return Ok(Some(format!(
                    "docker:{selector} now publishes host port {}, which no drop of rule {rule} covers; {replan}",
                    endpoint.host.port
                )));
            }
        }
    }
    Ok(None)
}
