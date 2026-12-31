//! The product's DNAT enrichment (#65 stage 6): Docker's Engine API reports
//! a published endpoint's host binding but cannot tell a DNAT from a
//! userland proxy, so discovery leaves its mechanism `Unknown`. The harness
//! producers verified the DNAT rule in the live listing and set `Nat` on the
//! endpoint themselves; the product does the same, in two passes:
//!
//! 1. a scratch copy of the snapshot in which every `Unknown` endpoint of a
//!    bridged or custom network is tentatively `Nat` is planned, only to
//!    learn which DNAT mappings the plan's FORWARD operations to published
//!    Docker services need (Apply's own derivation, shared with it:
//!    `nft_apply::allow_nat_mapping` and `drop_nat_mapping`);
//! 2. each mapping is verified on the SAME capture the backend was observed
//!    from, with the verifier Apply uses (the located identities for a v2
//!    allow, the evidence for a drop; a wildcard publication also needs the
//!    local-destination proof). An endpoint becomes `Nat` only if ALL the
//!    mappings that concern it verify; otherwise it stays `Unknown` with
//!    the reason in its mechanism (`dnat unverified: ...`), so the planner's
//!    block reasons show it.
//!
//! The scratch plan is never reported: the caller plans the returned
//! snapshot for real.

use super::ObserveError;
use crate::nft_apply::{
    UNVERIFIED_NAT_SHAPE, allow_nat_mapping, describe_nat_mapping, drop_nat_mapping,
    verify_docker_dnat_candidates,
};
use manyfw_core::NormalizedPolicy;
use manyfw_core::Selector;
use manyfw_core::backend::{
    AddressFamily, BackendCapabilityObservation, PlanOperation, Planner, PlannerInput, VerifiedDnat,
};
use manyfw_core::docker::{
    DockerDiscoveryResult, IpFamily, NetworkDiscovery, NetworkMode, ObservedPublishedEndpoint,
    PublicationMechanism, TransportProtocol,
};
use manyfw_core::snapshot::ObservationSnapshot;
use manyfw_linux::{
    CapturedFirewall, DockerNatMapping, OwnTranslation, conflicting_port_translations_captured,
    verify_docker_nat_captured, verify_docker_nat_evidence_captured,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// The prefix of the reason an endpoint stays `Unknown` with.
pub(crate) const UNVERIFIED_PREFIX: &str = manyfw_core::docker::UNVERIFIED_DNAT_PREFIX;

/// An endpoint of one container, as an operation names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EndpointKey {
    instance: String,
    udp: bool,
    host_port: u16,
    container_port: u16,
    family: IpFamily,
    host_address: Option<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Allow,
    Drop,
}

/// Whether discovery left this endpoint's mechanism for the verifier to
/// decide: unknown, on a bridged or custom network, and not already refused.
fn is_tentative(endpoint: &ObservedPublishedEndpoint) -> bool {
    matches!(&endpoint.mechanism, PublicationMechanism::Unknown(reason)
        if !reason.starts_with(UNVERIFIED_PREFIX))
        && matches!(
            endpoint.network_mode,
            NetworkMode::Bridge | NetworkMode::Custom(_)
        )
}

fn key_of(endpoint: &ObservedPublishedEndpoint) -> EndpointKey {
    EndpointKey {
        instance: endpoint.instance_id.clone(),
        udp: endpoint.protocol == TransportProtocol::Udp,
        host_port: endpoint.host.port,
        container_port: endpoint.container_port,
        family: endpoint.family,
        host_address: endpoint
            .host
            .address
            .filter(|address| !address.is_unspecified()),
    }
}

/// Verifies one mapping: the located DNAT identities of an allow, or a
/// drop's evidence.
fn verify_mapping(
    mapping: &DockerNatMapping,
    kind: Kind,
    captured: &CapturedFirewall,
) -> Result<Vec<VerifiedDnat>, String> {
    let publication = describe_nat_mapping(mapping);
    let unreadable = |error| format!("{publication} could not be verified: {error:?}");
    // A wildcard publication (no host address) is verified only by a DNAT
    // proven to translate local destinations only, which the identity
    // verifier requires; so is every allow, whose located identities the
    // planner needs.
    if kind == Kind::Allow || mapping.host_address.is_none() {
        return match verify_docker_nat_captured(mapping, captured) {
            Ok(Some(identities)) if !identities.is_empty() => Ok(identities),
            Ok(_) if mapping.host_address.is_none() => Err(format!(
                "{publication} on every address {UNVERIFIED_NAT_SHAPE}, or is not proven to translate local destinations only"
            )),
            Ok(_) => Err(format!("{publication} {UNVERIFIED_NAT_SHAPE}")),
            Err(error) => Err(unreadable(error)),
        };
    }
    match verify_docker_nat_evidence_captured(mapping, captured) {
        Ok(Some(_)) => Ok(Vec::new()),
        Ok(None) => Err(format!("{publication} {UNVERIFIED_NAT_SHAPE}")),
        Err(error) => Err(unreadable(error)),
    }
}

/// The one address Docker's DNAT sends a publication to, among the
/// `candidates` its container holds on several networks: exactly one must
/// pass the full verification, and no destination translation of its
/// protocol and port may lead anywhere else.
fn locate_target(
    endpoint: &ObservedPublishedEndpoint,
    candidates: &BTreeSet<IpAddr>,
    networks: Option<&NetworkDiscovery>,
    captured: &CapturedFirewall,
) -> Result<IpAddr, String> {
    let listed = candidates
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let mapping = |address: IpAddr| DockerNatMapping {
        // Docker excludes the target network's own bridge as ingress.
        own_bridge: endpoint
            .container_addresses
            .iter()
            .find(|candidate| candidate.address == address)
            .and_then(|candidate| networks?.bridge_of(&candidate.network)),
        host_address: endpoint
            .host
            .address
            .filter(|address| !address.is_unspecified()),
        host_port: endpoint.host.port,
        protocol: endpoint.protocol,
        container_port: endpoint.container_port,
        source_subnets: Vec::new(),
        targets: vec![address],
        // Only which address the translation names is asked here; each
        // allow is then verified with its own sources.
        link_local_to_input: true,
    };
    let publication = format!(
        "the publication of port {} to container port {} of {listed}",
        endpoint.host.port, endpoint.container_port
    );
    let mut verified = Vec::new();
    for address in candidates {
        match verify_docker_nat_captured(&mapping(*address), captured) {
            Ok(Some(identities)) if !identities.is_empty() => verified.push(*address),
            Ok(_) => {}
            Err(error) => return Err(format!("{publication} could not be verified: {error:?}")),
        }
    }
    let [address] = verified.as_slice() else {
        return Err(format!(
            "{publication}: {} of those addresses have a verified DNAT of Docker's shape, not exactly one",
            verified.len()
        ));
    };
    let family = if address.is_ipv4() {
        AddressFamily::Ipv4
    } else {
        AddressFamily::Ipv6
    };
    let elsewhere = conflicting_port_translations_captured(
        family,
        &mapping(*address),
        OwnTranslation::Target,
        captured,
    )
    .map_err(|error| format!("{publication} could not be verified: {error:?}"))?;
    if !elsewhere.is_empty() {
        return Err(format!(
            "{publication}: DNAT sends it to {address}, but another translation of the port may apply: {}",
            elsewhere.join("; ")
        ));
    }
    Ok(*address)
}

/// `docker` with each publication of a container on several networks narrowed
/// to the address its DNAT rule names (ADR-0007, 2026-12-30): Docker reports
/// every attachment for a binding but translates to one. The other addresses
/// are not publications. Where no single one can be proven, the endpoint
/// keeps them all and carries the reason, so whatever needs it refuses. The
/// planner and every live revalidation read Docker through this, over the
/// same rules.
pub(crate) fn locate_publication_targets(
    mut docker: DockerDiscoveryResult,
    captured: &CapturedFirewall,
) -> DockerDiscoveryResult {
    let networks = docker.networks.clone();
    for endpoint in docker
        .containers
        .iter_mut()
        .flat_map(|container| container.observed_endpoints.iter_mut())
        .filter(|endpoint| is_tentative(endpoint))
    {
        let Some(ipv4) = family_is_ipv4(endpoint.family) else {
            continue;
        };
        let Some(candidates) = one_per_network(endpoint, ipv4) else {
            continue;
        };
        match locate_target(endpoint, &candidates, networks.as_ref(), captured) {
            Ok(target) => endpoint.container_addresses.retain(|candidate| {
                candidate.address == target || candidate.address.is_ipv4() != ipv4
            }),
            Err(reason) => {
                endpoint.mechanism =
                    PublicationMechanism::Unknown(format!("{UNVERIFIED_PREFIX}{reason}"));
            }
        }
    }
    docker
}

/// Whether some publication has several candidate addresses, so that reading
/// the live rules can narrow it.
pub(crate) fn needs_publication_targets(docker: &DockerDiscoveryResult) -> bool {
    docker
        .containers
        .iter()
        .flat_map(|container| &container.observed_endpoints)
        .filter(|endpoint| is_tentative(endpoint))
        .any(|endpoint| {
            family_is_ipv4(endpoint.family)
                .is_some_and(|ipv4| one_per_network(endpoint, ipv4).is_some())
        })
}

/// The endpoint's addresses of one family, when it holds several and each is
/// on a network of its own, as Docker attaches a container: only then is one
/// DNAT expected to choose among them.
fn one_per_network(endpoint: &ObservedPublishedEndpoint, ipv4: bool) -> Option<BTreeSet<IpAddr>> {
    let candidates = endpoint
        .container_addresses
        .iter()
        .filter(|candidate| candidate.address.is_ipv4() == ipv4);
    let addresses = candidates
        .clone()
        .map(|candidate| candidate.address)
        .collect::<BTreeSet<_>>();
    let networks = candidates
        .map(|candidate| candidate.network.as_str())
        .collect::<BTreeSet<_>>();
    (addresses.len() > 1 && networks.len() == addresses.len()).then_some(addresses)
}

fn family_is_ipv4(family: IpFamily) -> Option<bool> {
    match family {
        IpFamily::Ipv4 => Some(true),
        IpFamily::Ipv6 => Some(false),
        IpFamily::Unspecified => None,
    }
}

/// The snapshot with every endpoint whose DNAT verified set to `Nat` and
/// every other tentative endpoint a plan needs left `Unknown` with its
/// reason. For a v2 allow the located DNAT rules become the backend's
/// `verified_dnat` (only when the v2 constructs were probed, as for the
/// producers).
pub(crate) fn enrich_docker_nat(
    policy: &NormalizedPolicy,
    snapshot: &ObservationSnapshot,
    backend: &mut BackendCapabilityObservation,
    captured: &CapturedFirewall,
    v2_probe: bool,
) -> Result<(ObservationSnapshot, Vec<String>), ObserveError> {
    let observed = snapshot.docker();
    let docker = locate_publication_targets(observed.clone(), captured);
    // `host:published` and `docker:*` name no container: every translation
    // of Docker's shape in the capture is verified, as admission does. One
    // that cannot be verified is left to the analysis, which refuses what it
    // may affect; a failure to read them is the planner's failure, as Apply's.
    let (mut published, unverified) = if v2_probe && reads_published(policy) {
        let host = snapshot.host();
        verify_docker_dnat_candidates(
            captured,
            |_| true,
            || {
                Ok((
                    host.interfaces.records.clone(),
                    host.addresses.records.clone(),
                ))
            },
        )
        .map_err(|error| ObserveError(error.to_string()))?
    } else {
        Default::default()
    };
    if !docker
        .containers
        .iter()
        .flat_map(|container| &container.observed_endpoints)
        .any(is_tentative)
    {
        record_verified(backend, published);
        let snapshot = if docker == observed {
            snapshot.clone()
        } else {
            ObservationSnapshot::compose(docker, snapshot.host())
        };
        return Ok((snapshot, unverified));
    }
    // Pass 1: the scratch plan, every tentative endpoint a NAT.
    let mut scratch = docker.clone();
    for endpoint in scratch
        .containers
        .iter_mut()
        .flat_map(|container| container.observed_endpoints.iter_mut())
        .filter(|endpoint| is_tentative(endpoint))
    {
        endpoint.mechanism = PublicationMechanism::Nat;
    }
    let plan = Planner::plan(&PlannerInput {
        policy: policy.clone(),
        observation: ObservationSnapshot::compose(scratch, snapshot.host()),
        backend: backend.clone(),
    });
    // The mappings of each endpoint the plan's FORWARD operations to
    // published services concern.
    let mut concerned: BTreeMap<EndpointKey, Vec<(Kind, DockerNatMapping)>> = BTreeMap::new();
    for operation in &plan.operations {
        let (kind, mapping) = if let Some(mapping) = allow_nat_mapping(operation) {
            (Kind::Allow, mapping)
        } else if let Some(mapping) = drop_nat_mapping(operation) {
            (Kind::Drop, mapping)
        } else {
            continue;
        };
        let PlanOperation::EnsureRule {
            destination: Selector::Docker(selector),
            family,
            host_address,
            ..
        } = operation
        else {
            continue;
        };
        let planned_address = (**host_address).filter(|address| !address.is_unspecified());
        for container in docker.containers.iter().filter(|container| {
            container.logical_identity.as_ref().is_some_and(|identity| {
                identity.value == *selector || identity.value == format!("docker:{selector}")
            })
        }) {
            for endpoint in container
                .observed_endpoints
                .iter()
                .filter(|endpoint| endpoint.instance_id == container.instance.id)
                .filter(|endpoint| is_tentative(endpoint))
            {
                let key = key_of(endpoint);
                let same_tuple = key.host_port == mapping.host_port
                    && key.container_port == mapping.container_port
                    && key.udp == (mapping.protocol == TransportProtocol::Udp)
                    && key.host_address == planned_address
                    && match family {
                        manyfw_core::backend::AddressFamily::Ipv4 => key.family == IpFamily::Ipv4,
                        manyfw_core::backend::AddressFamily::Ipv6 => key.family == IpFamily::Ipv6,
                    };
                if same_tuple {
                    let entry = concerned.entry(key).or_default();
                    if !entry
                        .iter()
                        .any(|(other, existing)| *other == kind && *existing == mapping)
                    {
                        entry.push((kind, mapping.clone()));
                    }
                }
            }
        }
    }
    // Pass 2: verify every mapping of an endpoint on the same capture.
    let mut outcome: BTreeMap<EndpointKey, Result<Vec<VerifiedDnat>, String>> = BTreeMap::new();
    for (key, mappings) in concerned {
        let mut identities = Vec::new();
        let mut reasons = Vec::new();
        for (kind, mapping) in &mappings {
            match verify_mapping(mapping, *kind, captured) {
                Ok(found) => identities.extend(found),
                Err(reason) => reasons.push(reason),
            }
        }
        outcome.insert(
            key,
            if reasons.is_empty() {
                Ok(identities)
            } else {
                Err(format!("{UNVERIFIED_PREFIX}{}", reasons.join("; ")))
            },
        );
    }
    let mut enriched = docker;
    let mut verified: Vec<VerifiedDnat> = Vec::new();
    for endpoint in enriched
        .containers
        .iter_mut()
        .flat_map(|container| container.observed_endpoints.iter_mut())
        .filter(|endpoint| is_tentative(endpoint))
    {
        match outcome.get(&key_of(endpoint)) {
            Some(Ok(identities)) => {
                endpoint.mechanism = PublicationMechanism::Nat;
                for identity in identities {
                    if !verified.contains(identity) {
                        verified.push(identity.clone());
                    }
                }
            }
            Some(Err(reason)) => endpoint.mechanism = PublicationMechanism::Unknown(reason.clone()),
            None => {}
        }
    }
    published.retain(|identity| !verified.contains(identity));
    if v2_probe {
        verified.extend(published);
        record_verified(backend, verified);
    }
    Ok((
        ObservationSnapshot::compose(enriched, snapshot.host()),
        unverified,
    ))
}

/// Whether a rule of `policy` admits connections Docker translates without
/// naming its containers.
fn reads_published(policy: &NormalizedPolicy) -> bool {
    policy.rules.iter().any(|rule| {
        manyfw_core::is_host_published(&rule.destination)
            || manyfw_core::is_any_container(&rule.source)
    })
}

/// The verified DNAT rules, as the backend observation carries them.
fn record_verified(backend: &mut BackendCapabilityObservation, verified: Vec<VerifiedDnat>) {
    if verified.is_empty() {
        return;
    }
    if let Some(ruleset) = backend.observation.ruleset.as_mut() {
        ruleset.verified_dnat = verified;
    }
}

#[cfg(test)]
mod tests;
