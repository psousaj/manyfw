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

use crate::nft_apply::{
    UNVERIFIED_NAT_SHAPE, allow_nat_mapping, describe_nat_mapping, drop_nat_mapping,
};
use manyfw_core::NormalizedPolicy;
use manyfw_core::Selector;
use manyfw_core::backend::{
    BackendCapabilityObservation, PlanOperation, Planner, PlannerInput, VerifiedDnat,
};
use manyfw_core::docker::{
    IpFamily, NetworkMode, ObservedPublishedEndpoint, PublicationMechanism, TransportProtocol,
};
use manyfw_core::snapshot::ObservationSnapshot;
use manyfw_linux::{
    CapturedFirewall, DockerNatMapping, verify_docker_nat_captured,
    verify_docker_nat_evidence_captured,
};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// The prefix of the reason an endpoint stays `Unknown` with.
pub(crate) const UNVERIFIED_PREFIX: &str = "dnat unverified: ";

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
/// decide: unknown, on a bridged or custom network.
fn is_tentative(endpoint: &ObservedPublishedEndpoint) -> bool {
    matches!(endpoint.mechanism, PublicationMechanism::Unknown(_))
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
) -> ObservationSnapshot {
    let docker = snapshot.docker();
    if !docker
        .containers
        .iter()
        .flat_map(|container| &container.observed_endpoints)
        .any(is_tentative)
    {
        return snapshot.clone();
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
    if v2_probe && !verified.is_empty() {
        if let Some(ruleset) = backend.observation.ruleset.as_mut() {
            ruleset.verified_dnat = verified;
        }
    }
    ObservationSnapshot::compose(enriched, snapshot.host())
}

#[cfg(test)]
mod tests;
