//! Schema v2 `docker:` sources (ADR-0007 4.6, #65 stage 5).
//!
//! A `docker:` identity used as a source is matched by an owned nftables set
//! per address family in `inet manyfw` (`docker_src_<digest>_v4`/`_v6`) and
//! by the bridges of the planned Docker networks (`iifname`). The rule also
//! matches the planned networks' subnets (`saddr`), so the set can only
//! narrow what the reviewed plan admits. The set's declaration is owned
//! state; its elements are volatile, maintained by `manyfw docker-sync`,
//! which may only add or delete addresses of the identity's running
//! containers on the planned networks and inside their subnets, and
//! flushes the set (nobody admitted) whenever it cannot prove that.
//!
//! Everything here is pure: the planner, Apply's revalidation,
//! `forward-check`, and docker-sync share these decisions.

use super::{AddressFamily, BridgeLink, correlate_container_bridges};
use crate::docker;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::IpAddr;

/// Every owned `docker:` source set's name starts with this.
pub const DOCKER_SOURCE_SET_PREFIX: &str = "docker_src_";

/// The owned set of one `docker:` identity used as a source, for one
/// address family, with the networks the plan bound it to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DockerSourceSet {
    /// `docker_src_<digest>_v4` or `_v6` (see [`docker_source_set_name`]).
    pub name: String,
    /// The identity, `docker:<id>`.
    pub identity: String,
    pub family: AddressFamily,
    /// The planned Docker networks the identity's containers are on, in
    /// name order.
    pub networks: Vec<DockerSourceNetwork>,
}

/// One planned Docker network of a `docker:` source.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DockerSourceNetwork {
    /// The Docker network name.
    pub name: String,
    /// Its bridge, as correlated with its link at planning (name and
    /// ifindex): a network deleted and recreated gets a new link.
    pub bridge: BridgeLink,
    /// Its IPAM subnets of the set's family: no element may lie outside
    /// them, and the rule matches them besides the set.
    pub subnets: Vec<ipnet::IpNet>,
}

impl DockerSourceSet {
    /// The bridges of the planned networks, sorted, deduplicated.
    pub fn bridges(&self) -> Vec<String> {
        self.networks
            .iter()
            .map(|network| network.bridge.name.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// The planned networks' subnets, sorted, deduplicated.
    pub fn subnets(&self) -> Vec<ipnet::IpNet> {
        self.networks
            .iter()
            .flat_map(|network| network.subnets.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Whether the set is internally consistent: its name is the digest of
    /// its identity, family, and networks; it names at least one network,
    /// each with a correlated bridge and subnets of the family.
    pub fn is_well_formed(&self) -> bool {
        !self.networks.is_empty()
            && self.identity.starts_with("docker:")
            && self.identity.len() > "docker:".len()
            && self
                .networks
                .windows(2)
                .all(|pair| pair[0].name < pair[1].name)
            && self.networks.iter().all(|network| {
                !network.name.is_empty()
                    && network.bridge.ifindex > 0
                    && docker::valid_bridge_name(&network.bridge.name)
                    && !network.subnets.is_empty()
                    && network
                        .subnets
                        .iter()
                        .all(|subnet| family_of(&subnet.addr()) == self.family)
            })
            && self.name == docker_source_set_name(&self.identity, self.family, &self.networks)
    }
}

fn family_of(address: &IpAddr) -> AddressFamily {
    if address.is_ipv4() {
        AddressFamily::Ipv4
    } else {
        AddressFamily::Ipv6
    }
}

/// `docker:<id>` for a selector written with or without the prefix.
pub fn docker_source_identity(selector: &str) -> String {
    format!(
        "docker:{}",
        selector.strip_prefix("docker:").unwrap_or(selector)
    )
}

/// The set's name: `docker_src_`, the first 16 hex digits of the SHA-256 of
/// its identity, family, and networks (names, bridges and their ifindexes,
/// subnets), and `_v4` or `_v6`. A re-plan against other networks (a
/// network recreated, readdressed, or added) names another set.
pub fn docker_source_set_name(
    identity: &str,
    family: AddressFamily,
    networks: &[DockerSourceNetwork],
) -> String {
    let encoded = serde_json::to_string(&(identity, family, networks))
        .expect("docker source set key serializes");
    let digest = Sha256::digest(encoded.as_bytes());
    let mut hex = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        let _ = write!(hex, "{byte:02x}");
    }
    format!(
        "{DOCKER_SOURCE_SET_PREFIX}{hex}_{}",
        match family {
            AddressFamily::Ipv4 => "v4",
            AddressFamily::Ipv6 => "v6",
        }
    )
}

/// The family of a well-formed owned set name (`docker_src_` and 16
/// lower-case hex digits, then `_v4` or `_v6`); `None` for any other name.
pub fn docker_source_set_family(name: &str) -> Option<AddressFamily> {
    let rest = name.strip_prefix(DOCKER_SOURCE_SET_PREFIX)?;
    let (digest, family) = rest.split_once('_')?;
    if digest.len() != 16
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    match family {
        "v4" => Some(AddressFamily::Ipv4),
        "v6" => Some(AddressFamily::Ipv6),
        _ => None,
    }
}

/// Whether `container` is a running container of `identity`.
fn runs_identity(container: &docker::ContainerObservation, identity: &str) -> bool {
    container.operational_status == docker::OperationalStatus::Running
        && container.lifecycle == docker::LifecycleState::Running
        && container
            .logical_identity
            .as_ref()
            .is_some_and(|observed| docker_source_identity(&observed.value) == identity)
}

/// The one observed network named `name`, its bridge correlated with its
/// link (the planner's rule for container bridges, applied to this network
/// alone, so an unrelated network does not decide it).
fn correlated_network(
    networks: &docker::NetworkDiscovery,
    name: &str,
    interfaces: &[crate::host::NetworkInterface],
    addresses: &[crate::host::InterfaceAddress],
) -> Result<(docker::NetworkObservation, BridgeLink), String> {
    if networks.outcome != docker::CollectionOutcome::Complete {
        return Err(format!(
            "the Docker network observation is {:?}",
            networks.outcome
        ));
    }
    let matching = networks
        .networks
        .iter()
        .filter(|network| network.name == name)
        .collect::<Vec<_>>();
    let [network] = matching.as_slice() else {
        return Err(format!(
            "Docker network {name} is not observed exactly once (it may have been removed)"
        ));
    };
    if !matches!(network.bridge, docker::NetworkBridge::Interface(_)) {
        return Err(format!(
            "Docker network {name} has no host bridge (driver {}), so its containers' traffic cannot be matched by its bridge",
            network.driver
        ));
    }
    let only = docker::NetworkDiscovery {
        outcome: docker::CollectionOutcome::Complete,
        networks: vec![(*network).clone()],
    };
    let links = correlate_container_bridges(&only, interfaces, addresses)?;
    let [link] = links.as_slice() else {
        return Err(format!("Docker network {name} has no correlated bridge"));
    };
    Ok(((*network).clone(), link.clone()))
}

/// The owned sets of `selector` (a `docker:` source) for every family its
/// planned networks have subnets of, from the observation: every running
/// container of the identity, none in the host network namespace, each
/// attached only to bridge networks whose bridge correlates with its link
/// and whose subnets hold its address. `Err` says why the source cannot be
/// planned.
pub fn plan_docker_source_sets(
    selector: &str,
    docker: &docker::DockerDiscoveryResult,
    interfaces: &[crate::host::NetworkInterface],
    addresses: &[crate::host::InterfaceAddress],
) -> Result<Vec<DockerSourceSet>, String> {
    let identity = docker_source_identity(selector);
    let Some(networks) = docker.networks.as_ref() else {
        return Err("Docker's networks were not observed".into());
    };
    let containers = docker
        .containers
        .iter()
        .filter(|container| runs_identity(container, &identity))
        .collect::<Vec<_>>();
    if containers.is_empty() {
        return Err(format!(
            "no running container of {identity} is observed, so the networks its traffic comes from cannot be planned"
        ));
    }
    let mut planned = std::collections::BTreeMap::new();
    for container in &containers {
        if container.network_mode == docker::NetworkMode::Host {
            return Err(format!(
                "a container of {identity} runs in the host network namespace: its traffic is this host's own and has no bridge to match; name host:self as the source instead"
            ));
        }
        if container.addresses.is_empty() {
            return Err(format!(
                "a running container of {identity} has no observed network address"
            ));
        }
        for attachment in &container.addresses {
            if !planned.contains_key(&attachment.network) {
                let correlated =
                    correlated_network(networks, &attachment.network, interfaces, addresses)
                        .map_err(|reason| format!("{identity}: {reason}"))?;
                planned.insert(attachment.network.clone(), correlated);
            }
            let (network, _) = &planned[&attachment.network];
            if !network
                .subnets
                .iter()
                .any(|subnet| subnet.contains(&attachment.address))
            {
                return Err(format!(
                    "{identity}: the address {} on Docker network {} is outside the network's subnets",
                    attachment.address, network.name
                ));
            }
        }
    }
    let mut sets = Vec::new();
    for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
        let networks = planned
            .iter()
            .filter_map(|(name, (network, link))| {
                let subnets = network
                    .subnets
                    .iter()
                    .filter(|subnet| family_of(&subnet.addr()) == family)
                    .copied()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>();
                (!subnets.is_empty()).then(|| DockerSourceNetwork {
                    name: name.clone(),
                    bridge: link.clone(),
                    subnets,
                })
            })
            .collect::<Vec<_>>();
        if networks.is_empty() {
            continue;
        }
        sets.push(DockerSourceSet {
            name: docker_source_set_name(&identity, family, &networks),
            identity: identity.clone(),
            family,
            networks,
        });
    }
    if sets.is_empty() {
        return Err(format!(
            "the Docker networks of {identity} report no subnet, so no address can be admitted"
        ));
    }
    Ok(sets)
}

/// Whether the planned networks of `set` still stand as planned: each
/// observed exactly once, its bridge the planned link (same name and
/// ifindex) correlated with it, and its subnets of the set's family the
/// planned ones. A network removed or recreated, or a bridge that
/// disappeared, is `Err` with the reason.
pub fn check_docker_source_networks(
    set: &DockerSourceSet,
    docker: &docker::DockerDiscoveryResult,
    interfaces: &[crate::host::NetworkInterface],
    addresses: &[crate::host::InterfaceAddress],
) -> Result<(), String> {
    let Some(networks) = docker.networks.as_ref() else {
        return Err("Docker's networks are not observed".into());
    };
    for planned in &set.networks {
        let (network, link) = correlated_network(networks, &planned.name, interfaces, addresses)?;
        if link != planned.bridge {
            return Err(format!(
                "the bridge of Docker network {} is {} (ifindex {}), not the planned {} (ifindex {}): the network or its bridge was recreated",
                planned.name, link.name, link.ifindex, planned.bridge.name, planned.bridge.ifindex
            ));
        }
        let subnets = network
            .subnets
            .iter()
            .filter(|subnet| family_of(&subnet.addr()) == set.family)
            .copied()
            .collect::<BTreeSet<_>>();
        if subnets != planned.subnets.iter().copied().collect::<BTreeSet<_>>() {
            return Err(format!(
                "the subnets of Docker network {} changed since planning",
                planned.name
            ));
        }
    }
    Ok(())
}

/// What a set should hold now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetElements {
    /// Exactly these addresses (possibly none: no container of the identity
    /// runs). `refused` names every address of a container of the identity
    /// that was not admitted because it lies outside the planned subnets.
    Admit {
        elements: BTreeSet<IpAddr>,
        refused: Vec<String>,
    },
    /// Nothing can be admitted: the reason (Docker not observed completely,
    /// a planned network removed or recreated, a bridge gone).
    Flush { reason: String },
}

/// The elements `set` should hold for the observation (see [`SetElements`]):
/// the addresses, on the planned networks, of the running containers of
/// the set's identity that lie inside the planned subnets of its family.
/// A container in the host network namespace contributes nothing.
pub fn desired_set_elements(
    set: &DockerSourceSet,
    docker: &docker::DockerDiscoveryResult,
    interfaces: &[crate::host::NetworkInterface],
    addresses: &[crate::host::InterfaceAddress],
) -> SetElements {
    if !set.is_well_formed() {
        return SetElements::Flush {
            reason: format!("set {} is not a well-formed docker: source set", set.name),
        };
    }
    // A container that failed inspection is not admitted (fail closed);
    // every other partial observation still reads the observed ones.
    if !matches!(
        docker.outcome,
        docker::CollectionOutcome::Complete | docker::CollectionOutcome::Partial
    ) {
        return SetElements::Flush {
            reason: format!("the Docker observation is {:?}", docker.outcome),
        };
    }
    if let Err(reason) = check_docker_source_networks(set, docker, interfaces, addresses) {
        return SetElements::Flush { reason };
    }
    // An instance whose identity Docker's labels contradict (ManyFW and
    // Compose labels naming different identities, or one instance resolved
    // to conflicting ones, or returned twice) is not admitted: its identity
    // is not established. A diagnostic that names no instance cannot be
    // attributed, so nothing is admitted.
    let mut ambiguous = BTreeSet::new();
    for diagnostic in docker.diagnostics.iter().filter(|diagnostic| {
        matches!(
            diagnostic.code,
            docker::DiagnosticCode::IdentityConflict
                | docker::DiagnosticCode::DuplicateLogicalIdentity
        )
    }) {
        match diagnostic.instance_id.as_deref() {
            Some(instance) => {
                ambiguous.insert(instance);
            }
            None => {
                return SetElements::Flush {
                    reason: format!(
                        "Docker reported an identity diagnostic ({:?}) for no instance",
                        diagnostic.code
                    ),
                };
            }
        }
    }
    let mut elements = BTreeSet::new();
    let mut refused = Vec::new();
    for container in docker
        .containers
        .iter()
        .filter(|container| runs_identity(container, &set.identity))
        .filter(|container| container.network_mode != docker::NetworkMode::Host)
    {
        if ambiguous.contains(container.instance.id.as_str()) {
            refused.push(format!(
                "container {} has an ambiguous identity (Docker reported conflicting or duplicate identity diagnostics for it)",
                container.instance.id
            ));
            continue;
        }
        for attachment in &container.addresses {
            if family_of(&attachment.address) != set.family {
                continue;
            }
            let Some(network) = set
                .networks
                .iter()
                .find(|network| network.name == attachment.network)
            else {
                // Another network than the planned ones: not admitted (a
                // re-plan binds it).
                continue;
            };
            if network
                .subnets
                .iter()
                .any(|subnet| subnet.contains(&attachment.address))
            {
                elements.insert(attachment.address);
            } else {
                refused.push(format!(
                    "{} on Docker network {} is outside its planned subnets",
                    attachment.address, network.name
                ));
            }
        }
    }
    SetElements::Admit { elements, refused }
}

#[cfg(test)]
mod tests;
