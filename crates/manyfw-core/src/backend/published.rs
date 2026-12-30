//! `host:published`, `docker:*`, and the Docker bridge ingress form (ADR-0007,
//! 2026-12-30): what ManyFW admits without naming a container, a network, or a
//! service, so that no ordinary Docker lifecycle event needs a re-apply.

use super::{AddressFamily, PacketPath, PlanOperation, VerifiedDnat, correlate_container_bridges};
use crate::host::{
    CollectionOutcome, Completeness, HostNetworkObservation, NetworkInterface, NetworkRoute,
    RouteType,
};
use crate::{
    Action, InterfaceSelector, NormalizedPolicy, PortScope, Protocol, Selector, docker,
    is_host_published, is_private_network, listed_ports_only,
};
use std::collections::BTreeSet;
use std::net::IpAddr;

/// The name Docker's default bridge network gives its link.
pub const DEFAULT_DOCKER_BRIDGE: &str = "docker0";

/// The input interface patterns that stand for Docker's own bridge names
/// (`br-` and twelve hexadecimal digits, from the network's ID). nft matches
/// only a trailing `*`, so this is wider than the names Docker writes: any
/// name starting `br-` and one lowercase hexadecimal digit. Each rule that
/// uses one also requires a link of kind `bridge`.
pub const DOCKER_BRIDGE_PATTERNS: [&str; 16] = [
    "br-0*", "br-1*", "br-2*", "br-3*", "br-4*", "br-5*", "br-6*", "br-7*", "br-8*", "br-9*",
    "br-a*", "br-b*", "br-c*", "br-d*", "br-e*", "br-f*",
];

/// Whether one of [`DOCKER_BRIDGE_PATTERNS`] matches `name`.
pub fn matches_docker_bridge_pattern(name: &str) -> bool {
    name.strip_prefix("br-")
        .and_then(|rest| rest.bytes().next())
        .is_some_and(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Carrier-grade NAT space: Tailscale's addresses. A `docker:*` rule excludes
/// it, so Tailscale's own drop of CGNAT sources arriving on another
/// interface cannot concern it; a container network inside it is not admitted.
pub fn docker_star_excluded_sources() -> ipnet::IpNet {
    ipnet::IpNet::V4(
        ipnet::Ipv4Net::new(std::net::Ipv4Addr::new(100, 64, 0, 0), 10)
            .expect("a /10 is a valid prefix"),
    )
}

/// Whether the `host:published` operation `operation` matches every address
/// of its family: no interface and no subnet (`any`), or the family's `/0`
/// (a source open to the internet). On IPv4 it excludes
/// [`docker_star_excluded_sources`], which is never the internet and which
/// Tailscale drops on every interface but its own.
pub fn published_every_address(operation: &PlanOperation) -> bool {
    matches!(operation, PlanOperation::EnsureRule {
        destination, source_interfaces, source_subnets, ..
    } if is_host_published(destination)
        && match source_subnets.as_slice() {
            [] => source_interfaces.is_empty(),
            [network] => network.prefix_len() == 0,
            _ => false,
        })
}

/// What a `host:published` allow of every address leaves of a `host:self`
/// allow on the ports both name: IPv4 sources in
/// [`docker_star_excluded_sources`], which no other `host:published` allow
/// admits either. Docker translates a published port away from this host, so
/// they do not reach its container.
pub(super) fn shared_remainder_warnings(operations: &[PlanOperation]) -> Vec<String> {
    let shared = docker_star_excluded_sources();
    let may_be_shared = |networks: &[ipnet::IpNet]| {
        networks.is_empty()
            || networks
                .iter()
                .any(|network| shared.contains(network) || network.contains(&shared))
    };
    let admits_interfaces = |published: &[InterfaceSelector], own: &[InterfaceSelector]| {
        published.is_empty()
            || (!own.is_empty() && own.iter().all(|interface| published.contains(interface)))
    };
    let mut warnings = std::collections::BTreeSet::new();
    for own in operations {
        let PlanOperation::EnsureRule {
            rule_id,
            destination: Selector::Host(host),
            path: PacketPath::Input,
            action: Action::Allow,
            family: AddressFamily::Ipv4,
            protocol,
            ports,
            source_interfaces,
            source_subnets,
            ..
        } = own
        else {
            continue;
        };
        if host != "self" || !may_be_shared(source_subnets) {
            continue;
        }
        let forwards = |any_interface: bool| {
            operations
                .iter()
                .filter_map(move |operation| match operation {
                    PlanOperation::EnsureRule {
                        rule_id: published,
                        family: AddressFamily::Ipv4,
                        protocol: published_protocol,
                        ports: published_ports,
                        source_interfaces: published_interfaces,
                        source_subnets: published_subnets,
                        ..
                    } if is_published_forward(operation)
                        && published_protocol == protocol
                        && (any_interface
                            || admits_interfaces(published_interfaces, source_interfaces)) =>
                    {
                        Some((operation, published, published_ports, published_subnets))
                    }
                    _ => None,
                })
        };
        for (operation, published, published_ports, _) in forwards(false) {
            if !published_every_address(operation) {
                continue;
            }
            // A public source names listed ports only.
            let PortScope::Specific(ranges) = published_ports else {
                continue;
            };
            let left = ranges
                .iter()
                .flat_map(|range| range.start..=range.end)
                .filter(|&port| port_in(ports, port))
                .filter(|&port| {
                    !forwards(false).any(|(other, _, other_ports, other_subnets)| {
                        admits_shared(other, other_ports, other_subnets, port)
                    })
                })
                .collect::<Vec<_>>();
            if left.is_empty() {
                continue;
            }
            // Rules that admit them on the interfaces they name only.
            let partly = forwards(true)
                .filter(|(other, _, other_ports, other_subnets)| {
                    left.iter()
                        .any(|&port| admits_shared(other, other_ports, other_subnets, port))
                })
                .map(|(_, rule, ..)| rule.as_str())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            let partly = if partly.is_empty() {
                "add a host:published rule for them (for example source = \"zone:<tailnet>\")"
                    .to_owned()
            } else {
                format!(
                    "rule {} admits them on its own interfaces only",
                    partly.join(", ")
                )
            };
            warnings.insert(format!(
                "rule {rule_id}: IPv4 sources in {shared} (Tailscale's range) do not reach port(s) {} of a published container through rule {published}, and Docker translates the port away from this host; {partly}",
                left.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    warnings.into_iter().collect()
}

/// Whether the `host:published` allow `operation`, which names its sources,
/// admits every address of the CGNAT range to `port`.
fn admits_shared(
    operation: &PlanOperation,
    ports: &PortScope,
    subnets: &[ipnet::IpNet],
    port: u16,
) -> bool {
    !published_every_address(operation)
        && port_in(ports, port)
        && (subnets.is_empty()
            || subnets
                .iter()
                .any(|network| network.contains(&docker_star_excluded_sources())))
}

/// Whether `ports` holds `port`.
pub fn port_in(ports: &PortScope, port: u16) -> bool {
    match ports {
        PortScope::Any => true,
        PortScope::Specific(ranges) => ranges
            .iter()
            .any(|range| range.start <= port && port <= range.end),
        PortScope::NotApplicable => false,
    }
}

/// Whether a `host:published` operation of `operations` names `port` of
/// `family` and `protocol`.
pub fn publishes_port(
    operations: &[PlanOperation],
    family: AddressFamily,
    protocol: Protocol,
    port: u16,
) -> bool {
    operations.iter().any(|operation| {
        matches!(operation, PlanOperation::EnsureRule {
            destination, family: rule_family, protocol: rule_protocol, ports, ..
        } if is_host_published(destination)
            && *rule_family == family
            && *rule_protocol == protocol
            && port_in(ports, port))
    })
}

/// Whether the plan has a `host:published` operation.
pub fn has_published_operations(operations: &[PlanOperation]) -> bool {
    operations.iter().any(|operation| {
        matches!(operation, PlanOperation::EnsureRule { destination, .. }
            if is_host_published(destination))
    })
}

/// The exact names a container ingress needs besides the patterns: Docker's
/// default bridge, and every bridge a network names that Docker did not name
/// itself.
fn exact_bridge_names<'a>(bridges: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut names = bridges
        .into_iter()
        .filter(|name| !super::looks_like_docker_bridge(name))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    names.insert(DEFAULT_DOCKER_BRIDGE.to_owned());
    names.into_iter().collect()
}

/// The interfaces of the main table's default routes: what reaches the
/// Internet. A default route is a `/0` or any route shorter than `/8` (IPv4)
/// or `/16` (IPv6), as a VPN's two halves or a provider's `2000::/3` are,
/// unless it lies wholly in a private range. Routes of other tables (policy
/// routing) are not counted. A route that states no interface refuses, as
/// does an incomplete observation.
pub fn default_route_interfaces(routes: &[NetworkRoute]) -> Result<BTreeSet<String>, String> {
    const MAIN_TABLE: u32 = 254;
    routes
        .iter()
        .filter(|route| {
            reaches_widely(route)
                && route.route_type == RouteType::Unicast
                && route.table.is_none_or(|table| table == MAIN_TABLE)
        })
        .map(|route| {
            route
                .interface_name
                .clone()
                .ok_or_else(|| "a default route of the main table names no interface".to_owned())
        })
        .collect()
}

/// Whether the destination of `route` is wide enough to be a default route.
fn reaches_widely(route: &NetworkRoute) -> bool {
    let shortest = if route.destination.is_ipv4() { 8 } else { 16 };
    route.prefix_length == 0
        || (route.prefix_length < shortest
            && !ipnet::IpNet::new(route.destination, route.prefix_length)
                .is_ok_and(|network| is_private_network(&network)))
}

/// [`default_route_interfaces`] of a host observation whose routes are
/// complete.
pub(super) fn observed_default_route_interfaces(
    host: &HostNetworkObservation,
) -> Result<BTreeSet<String>, String> {
    if host.routes.completeness != Completeness::Complete
        || host.routes.outcome != CollectionOutcome::Complete
    {
        return Err("the host's routes are not observed completely".into());
    }
    default_route_interfaces(&host.routes.records)
}

/// The bridge names of Docker's networks, all resolved.
fn network_bridges(docker: &docker::DockerDiscoveryResult) -> Result<Vec<String>, String> {
    let networks = docker
        .networks
        .as_ref()
        .filter(|networks| networks.outcome == docker::CollectionOutcome::Complete)
        .ok_or_else(|| "Docker's networks are not observed completely".to_owned())?;
    networks.bridges()
}

/// Why the container ingress of `exact` names and [`DOCKER_BRIDGE_PATTERNS`]
/// would take in a link that is not Docker's, or the uplink.
fn foreign_ingress(
    exact: &[String],
    docker_bridges: &[String],
    interfaces: &[NetworkInterface],
    default_routes: &BTreeSet<String>,
) -> Option<String> {
    for link in interfaces {
        let patterned =
            link.kind.as_deref() == Some("bridge") && matches_docker_bridge_pattern(&link.name);
        let named = exact.contains(&link.name);
        if !patterned && !named {
            continue;
        }
        if !docker_bridges.contains(&link.name) && !super::looks_like_docker_bridge(&link.name) {
            return Some(format!(
                "link {} is not a Docker bridge but would be admitted as one (Docker bridges are admitted as {} and, by name, {}); rename it",
                link.name,
                "br-[0-9a-f]* links of kind bridge",
                exact.join(", ")
            ));
        }
        if default_routes.contains(&link.name) {
            return Some(format!(
                "link {} carries a default route, so it is an uplink and cannot be admitted as a container bridge",
                link.name
            ));
        }
    }
    None
}

/// The exact names of the container ingress to plan beside
/// [`DOCKER_BRIDGE_PATTERNS`]: Docker's networks observed, every bridge
/// correlated with its link, and no foreign link admitted.
pub fn plan_container_ingress(
    docker: &docker::DockerDiscoveryResult,
    host: &HostNetworkObservation,
) -> Result<Vec<String>, String> {
    let bridges = network_bridges(docker)?;
    let (interfaces, addresses) = super::host_links(host)?;
    let networks = docker.networks.as_ref().expect("checked above");
    correlate_container_bridges(networks, interfaces, addresses)?;
    let exact = exact_bridge_names(bridges.iter().map(String::as_str));
    let default_routes = observed_default_route_interfaces(host)?;
    match foreign_ingress(&exact, &bridges, interfaces, &default_routes) {
        Some(reason) => Err(reason),
        None => Ok(exact),
    }
}

/// Whether the container ingress planned with the exact names `planned` still
/// holds: `Some` is drift. A bridge Docker created or removed since is not:
/// only a bridge the ingress does not admit, or a foreign link it would.
pub fn container_ingress_drift(
    planned: &[String],
    docker: &docker::DockerDiscoveryResult,
    interfaces: &[NetworkInterface],
    default_routes: &BTreeSet<String>,
) -> Result<Option<String>, String> {
    let bridges = network_bridges(docker)?;
    if let Some(uncovered) = bridges
        .iter()
        .find(|bridge| !matches_docker_bridge_pattern(bridge) && !planned.contains(bridge))
    {
        return Ok(Some(format!(
            "Docker bridge {uncovered} has a custom name the confirmed plan does not admit, so its containers are not admitted. Re-plan and Apply"
        )));
    }
    Ok(foreign_ingress(
        planned,
        &bridges,
        interfaces,
        default_routes,
    ))
}

/// Whether the source of the `host:published` rule `rule` is open to the
/// internet on this host, and why. A zone of interfaces is when one carries a
/// default route of the main table, or when that cannot be told, unless its
/// subnets are all private.
pub(super) fn public_source(
    policy: &NormalizedPolicy,
    rule: &crate::Rule,
    host: &HostNetworkObservation,
) -> Option<String> {
    let key = crate::selector_key(&rule.source);
    match crate::policy_v2::public_by_address(&rule.source, &policy.zones) {
        Some(true) => Some(format!("source {key} holds public addresses")),
        Some(false) => None,
        None => {
            let Selector::Zone(name) = &rule.source else {
                return None;
            };
            let zone = policy.zones.get(name)?;
            let uplinks = match observed_default_route_interfaces(host) {
                Ok(uplinks) => uplinks,
                Err(reason) => {
                    return Some(format!(
                        "whether zone {name} is the uplink cannot be told ({reason}), so it is taken to be"
                    ));
                }
            };
            zone.interfaces
                .iter()
                .find_map(|interface| match interface {
                    InterfaceSelector::Exact(link) if uplinks.contains(link) => Some(format!(
                        "zone {name} is the uplink ({link} carries a default route)"
                    )),
                    _ => None,
                })
        }
    }
}

/// The warnings a plan carries about what `policy` opens widely: ports the
/// internet reaches, and every port for every container.
pub(super) fn exposure_warnings(
    policy: &NormalizedPolicy,
    host: &HostNetworkObservation,
) -> Vec<String> {
    if policy.version != 2 {
        return Vec::new();
    }
    policy
        .rules
        .iter()
        .flat_map(|rule| {
            let public = (rule.action == Action::Allow
                && is_host_published(&rule.destination)
                && listed_ports_only(&rule.ports)
                && public_source(policy, rule, host).is_some())
            .then(|| crate::policy_v2::public_warning(rule, &policy.zones));
            public
                .into_iter()
                .chain(crate::policy_v2::every_container_warning(rule))
        })
        .collect()
}

/// Why a `host:published` allow of `operations` that names more than listed
/// ports became open to the internet: an interface it names carries a default
/// route now, and no private subnet limits it. `Some` is drift.
pub fn published_uplink_drift(
    operations: &[PlanOperation],
    default_routes: &BTreeSet<String>,
) -> Option<String> {
    operations.iter().find_map(|operation| {
        let PlanOperation::EnsureRule {
            rule_id,
            destination,
            ports,
            source_interfaces,
            source_subnets,
            ..
        } = operation
        else {
            return None;
        };
        if !is_host_published(destination)
            || listed_ports_only(ports)
            || (!source_subnets.is_empty() && source_subnets.iter().all(is_private_network))
        {
            return None;
        }
        source_interfaces.iter().find_map(|interface| match interface {
            InterfaceSelector::Exact(link) if default_routes.contains(link) => Some(format!(
                "allow rule {rule_id}: {link} carries a default route now, so its host:published ports are open to the internet, and more than individually listed ones; re-plan and Apply"
            )),
            _ => None,
        })
    })
}

/// Why a DNAT of a published port is not a container's: every one `verified`
/// must translate local destinations only, to an address a running container
/// publishes that port from.
pub fn published_target_refusal(
    operations: &[PlanOperation],
    verified: &[VerifiedDnat],
    docker: &docker::DockerDiscoveryResult,
) -> Option<String> {
    let published = verified
        .iter()
        .filter(|dnat| publishes_port(operations, dnat.family, dnat.protocol, dnat.host_port));
    for dnat in published {
        let publication = format!(
            "port {} is translated to {} port {}",
            dnat.host_port,
            dnat.targets
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            dnat.container_port
        );
        if !dnat.local_only && dnat.host_address.is_none() {
            return Some(format!(
                "{publication} for destinations that are not this host's; a host:published rule admits only translations of its own addresses"
            ));
        }
        if docker.completeness != docker::Completeness::Complete
            && !super::docker_complete_except_identities(docker)
        {
            return Some(format!(
                "{publication}, and Docker is not observed completely, so it cannot be shown to be a container"
            ));
        }
        let serves = |target: &IpAddr| {
            docker.containers.iter().any(|container| {
                serves_its_ports(container)
                    && container.observed_endpoints.iter().any(|endpoint| {
                        endpoint.host.port == dnat.host_port
                            && endpoint.container_port == dnat.container_port
                            && (endpoint.protocol == docker::TransportProtocol::Udp)
                                == (dnat.protocol == Protocol::Udp)
                            && endpoint
                                .container_addresses
                                .iter()
                                .any(|address| address.address == *target)
                    })
            })
        };
        if dnat.targets.is_empty() || !dnat.targets.iter().all(serves) {
            return Some(format!(
                "{publication}, which is no running or paused container publishing it; a host:published rule would admit the forwarded connection to it"
            ));
        }
    }
    None
}

/// Whether Docker's translations of `container`'s published ports are still
/// its own: running, or paused (`docker pause` freezes its processes and
/// keeps its network and its ports).
fn serves_its_ports(container: &docker::ContainerObservation) -> bool {
    matches!(
        container.lifecycle,
        docker::LifecycleState::Running | docker::LifecycleState::Paused
    )
}

/// Whether `operation` is the FORWARD half of a `host:published` allow.
pub fn is_published_forward(operation: &PlanOperation) -> bool {
    matches!(operation, PlanOperation::EnsureRule {
        destination, path: PacketPath::Forward, ..
    } if is_host_published(destination))
}

/// What the plan says about `host:published`, `docker:*`, and the Docker
/// bridge ingress form.
pub(super) fn explanations(operations: &[PlanOperation], verified: &[VerifiedDnat]) -> Vec<String> {
    let mut lines = Vec::new();
    if has_published_operations(operations) {
        lines.push(
            "host:published rules admit connections to host ports, whoever serves them: a container behind Docker's DNAT, docker-proxy, or a host program. No loopback destination, so a publication on loopback only stays closed. A container, published port, or network added, moved, or removed later needs no re-plan; a translation of such a port to anything but a container is refused at Apply and is drift in forward-check"
                .to_owned(),
        );
    }
    let mut unproven = BTreeSet::new();
    for operation in operations {
        let PlanOperation::EnsureRule {
            rule_id,
            family,
            protocol,
            ports,
            ..
        } = operation
        else {
            continue;
        };
        if is_published_forward(operation)
            && !verified.iter().any(|dnat| {
                dnat.family == *family
                    && dnat.protocol == *protocol
                    && port_in(ports, dnat.host_port)
                    && !dnat
                        .host_address
                        .is_some_and(|address| address.is_loopback())
            })
        {
            unproven.insert(format!(
                "host:published rule {rule_id} ({family:?}, {protocol:?}): prepared, not proved: no container publishes a port it names through a DNAT now, so no forwarded connection could be followed"
            ));
        }
    }
    lines.extend(unproven);
    let patterned = operations.iter().any(|operation| {
        matches!(
            operation,
            PlanOperation::ForwardIngressExemption {
                docker_bridges: true,
                ..
            }
        ) || matches!(operation, PlanOperation::EnsureRule { source, .. }
                if crate::is_any_container(source))
    });
    if patterned {
        lines.push(
            "Docker bridges are admitted by name form: docker0, the custom bridge names Docker lists now, and every link of kind bridge whose name starts `br-` and one hexadecimal digit (Docker writes `br-` and twelve). A network created later needs no re-plan; a link of that form that is not Docker's, or carries a default route, is refused now and is drift in forward-check"
                .to_owned(),
        );
    }
    if operations.iter().any(|operation| {
        matches!(operation, PlanOperation::EnsureRule { source, .. } if crate::is_any_container(source))
    }) {
        lines.push(
            "docker:* rules admit connections arriving from those bridges, whatever container sends them; IPv4 sources in 100.64.0.0/10 are not admitted (Tailscale drops them on other interfaces)"
                .to_owned(),
        );
    }
    lines
}

/// Who serves each port a `host:published` rule of `operations` admits
/// through a verified translation, as Docker reports it: information, never
/// a decision.
pub fn published_services(
    operations: &[PlanOperation],
    verified: &[VerifiedDnat],
    docker: &docker::DockerDiscoveryResult,
) -> Vec<String> {
    let mut lines = BTreeSet::new();
    for dnat in verified {
        if !publishes_port(operations, dnat.family, dnat.protocol, dnat.host_port)
            || dnat
                .host_address
                .is_some_and(|address| address.is_loopback())
        {
            continue;
        }
        for target in &dnat.targets {
            let served = docker
                .containers
                .iter()
                .find(|container| {
                    serves_its_ports(container)
                        && container.observed_endpoints.iter().any(|endpoint| {
                            endpoint.host.port == dnat.host_port
                                && endpoint
                                    .container_addresses
                                    .iter()
                                    .any(|address| address.address == *target)
                        })
                })
                .map_or_else(
                    || "no running or paused container Docker reports".to_owned(),
                    |container| {
                        container.logical_identity.as_ref().map_or_else(
                            || "an unnamed container".to_owned(),
                            |identity| identity.value.clone(),
                        )
                    },
                );
            lines.insert((
                dnat.host_port,
                format!(
                    "published {} port {} ({:?}) is served by {served} ({target} port {})",
                    match dnat.protocol {
                        Protocol::Udp => "udp",
                        _ => "tcp",
                    },
                    dnat.host_port,
                    dnat.family,
                    dnat.container_port
                ),
            ));
        }
    }
    lines.into_iter().map(|(_, line)| line).collect()
}
