//! The product's live observation (#65 stage 6, ADR-0007 3.1): the planner
//! input's observation and capabilities established from live evidence
//! instead of declared by a harness producer. It reproduces the KVM harness
//! producers' pipeline (`docker-forward-bundle`, `nat-bundle`, ...) with the
//! product's code, in the same order, so a producer's facts and the
//! product's are the same facts.
//!
//! Read-only: nothing here writes the firewall. The one command that is not
//! a read is the capability probe, an `nft --check` of a throwaway
//! `inet manyfw_probe_<digits>` table that never commits.
//!
//! The pipeline, in order:
//!
//! 1. refuse a caller that is not root (ManyFW never elevates itself);
//! 2. read the digest of the live owned table FIRST, so the binding dates
//!    the observation (Apply re-checks it under the lock);
//! 3. one consistent firewall capture (the nftables listing, the iptables
//!    frontend and legacy dumps, the NAT dumps), from which everything
//!    firewall-related below is derived;
//! 4. the nft runtime gate (nft and kernel versions);
//! 5. the owned table: absent in every family, or the marked `inet manyfw`
//!    table verified, and the same table the binding of step 2 dated;
//!    anything else, a `manyfw` table of another family included, refuses;
//! 6. the capability probe of the constructs the plan needs;
//! 7. Docker (as root) and the host's network;
//! 8. the projection of the proved facts onto the backend observation,
//!    including the hooks with no foreign base chain.

mod dnat;
pub(crate) use dnat::{locate_publication_targets, needs_publication_targets};

use crate::nft_apply;
use manyfw_core::backend::{
    BackendCapabilityObservation, BackendKind, NftRuntimeCapability, OwnedTableState,
};
use manyfw_core::snapshot::ObservationSnapshot;
use manyfw_linux::nft_probe::{
    NftRunner, ProbeScope, ProcessNftRunner, probe_table_name, verify_capabilities_with,
};
use manyfw_linux::{
    CaptureScope, CapturedFirewall, ObservedFacts, ProvedFacts, hooks_without_foreign_chains,
    observe_captured_firewall, project_observed_facts,
};
use std::collections::BTreeSet;

/// Why the observation was refused, for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObserveError(pub String);

impl std::fmt::Display for ObserveError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ObserveError {}

/// What a refused capability probe's message starts with.
const PROBE_PREFIX: &str = "capability probe: ";

impl ObserveError {
    /// The operator's diagnostic, naming the step that failed: the
    /// capability probe, or the observation.
    pub(crate) fn diagnostic(&self) -> String {
        if self.0.starts_with(PROBE_PREFIX) {
            self.0.clone()
        } else {
            format!("observation: {}", self.0)
        }
    }
}

impl From<manyfw_core::transaction::TransactionError> for ObserveError {
    fn from(error: manyfw_core::transaction::TransactionError) -> Self {
        Self(error.to_string())
    }
}

/// Everything the observation reads. Production reads the host
/// ([`LiveSources`]); tests inject fakes, so no test touches a firewall.
pub(crate) trait ObserveSources {
    /// Whether the effective user is root.
    fn is_root(&self) -> bool;
    /// The digest of the live owned table (`absent`, or its SHA-256): read
    /// before anything else.
    fn owned_state_binding(&self) -> Result<String, ObserveError>;
    /// One consistent firewall capture.
    fn capture(&self, scope: CaptureScope) -> Result<CapturedFirewall, ObserveError>;
    /// The check-only capability probe of `scope` (never commits).
    fn probe(&self, scope: ProbeScope) -> Result<(), ObserveError>;
    /// Docker's discovery (root).
    fn docker(&self) -> manyfw_core::docker::DockerDiscoveryResult;
    /// The host's network observation.
    fn host(&self) -> manyfw_core::host::HostNetworkObservation;
}

/// What the observation established.
pub(crate) struct HostObservation {
    /// The owned-table digest read before the observation.
    pub owned_state_binding: String,
    pub snapshot: ObservationSnapshot,
    /// The nftables backend observation with the proved facts projected.
    pub backend: BackendCapabilityObservation,
    pub facts: ObservedFacts,
    /// The capture the backend was observed from (the NAT verifier of a later
    /// stage reads the same one).
    pub captured: CapturedFirewall,
}

/// The ownership refusal of a table named `manyfw` in another family: the
/// planner's per-family resource names would be ambiguous.
const FOREIGN_FAMILY_TABLE: &str = "another nftables family has a table named manyfw";

/// Observes this host. `probes` is the set of constructs the plan needs
/// proved by `nft --check` (the forward chain always is); a probe `nft`
/// rejects refuses the observation.
pub(crate) fn observe(
    sources: &dyn ObserveSources,
    probes: ProbeScope,
) -> Result<HostObservation, ObserveError> {
    if !sources.is_root() {
        return Err(ObserveError(nft_apply::ROOT_REQUIRED.into()));
    }
    // The owned state is read before the observation, so the binding dates
    // it; Apply re-checks it under the lock.
    let owned_state_binding = sources.owned_state_binding()?;
    let captured = sources.capture(CaptureScope {
        nat: true,
        observation: true,
    })?;
    let mut backend = observe_captured_firewall(&captured)
        .capability_observations()
        .into_iter()
        .find(|candidate| candidate.observation.backend == BackendKind::Nftables)
        .ok_or_else(|| ObserveError("live nftables backend observation is unavailable".into()))?;
    runtime_gate(backend.nft_runtime.as_ref())?;
    let listing = captured
        .listing()
        .map_err(|error| ObserveError(format!("captured listing: {error:?}")))?;
    if foreign_family_manyfw_table(&listing) {
        return Err(ObserveError(FOREIGN_FAMILY_TABLE.into()));
    }
    let owned_table = owned_table_state(&listing, &owned_state_binding)?;
    sources
        .probe(probes)
        .map_err(|error| ObserveError(format!("{PROBE_PREFIX}{}", error.0)))?;
    let snapshot = ObservationSnapshot::compose(sources.docker(), sources.host());
    let facts = ObservedFacts {
        proved: ProvedFacts {
            owned_chains: match &owned_table {
                OwnedTableState::Absent => BTreeSet::new(),
                OwnedTableState::Verified { chains } => chains.clone(),
            },
            // The forward chain is the base of every probe.
            forward_probe: true,
            v2_probe: probes.v2,
            // The located Docker DNAT is enriched by a later stage.
            verified_dnat: Vec::new(),
        },
        owned_table,
        bare_hooks: hooks_without_foreign_chains(
            &backend.observation,
            &listing,
            captured.legacy().limitations.is_empty(),
            probes,
        ),
        input_probe: probes.input,
    };
    project_observed_facts(&mut backend, &facts);
    Ok(HostObservation {
        owned_state_binding,
        snapshot,
        backend,
        facts,
        captured,
    })
}

/// The constructs a policy's plan needs proved by `nft --check`: the input
/// chain (every plan writes it) and the forward chain, plus the schema v2
/// constructs, the output chain for a `host:` source, the nat chains for a
/// `[[nat]]` entry, and the owned sets for a `docker:` source.
pub(crate) fn probe_scope(policy: &manyfw_core::NormalizedPolicy) -> ProbeScope {
    ProbeScope {
        input: true,
        v2: policy.version == 2,
        output: policy
            .rules
            .iter()
            .any(|rule| matches!(rule.source, manyfw_core::Selector::Host(_))),
        nat: !policy.nat.is_empty(),
        docker_sources: policy.rules.iter().any(|rule| {
            matches!(rule.source, manyfw_core::Selector::Docker(_))
                && !manyfw_core::is_any_container(&rule.source)
        }),
        published: policy.rules.iter().any(|rule| {
            manyfw_core::is_host_published(&rule.destination)
                || manyfw_core::is_any_container(&rule.source)
        }),
    }
}

/// A policy planned against the observed host.
pub(crate) struct ObservedPlan {
    pub input: manyfw_core::backend::PlannerInput,
    pub plan: manyfw_core::backend::DiagnosticPlan,
    /// The owned-table digest read before the observation.
    pub binding: String,
    /// Why each Docker translation read for `host:published` and `docker:*`
    /// was not verified.
    pub unverified: Vec<String>,
}

impl ObservedPlan {
    /// The versioned planner bundle (`plan --input` prints the same shape).
    pub(crate) fn bundle(&self) -> serde_json::Value {
        serde_json::json!({"input": self.input, "plan": self.plan})
    }

    /// Why the plan cannot become a transaction (empty: it can).
    pub(crate) fn refusal_reasons(&self) -> Vec<String> {
        let mut reasons =
            manyfw_core::transaction::TransactionPlan::planner_refusal_reasons(&self.input);
        if !reasons.is_empty() && !self.unverified.is_empty() {
            reasons.push(format!("not verified: {}", self.unverified.join("; ")));
        }
        reasons
    }
}

/// The whole observation of `policy`: [`observe`], the Docker DNAT
/// enrichment on the same capture, and the plan. The scratch plan of the
/// enrichment is never reported.
pub(crate) fn plan_policy(
    sources: &dyn ObserveSources,
    policy: manyfw_core::NormalizedPolicy,
) -> Result<ObservedPlan, ObserveError> {
    let scope = probe_scope(&policy);
    let mut observed = observe(sources, scope)?;
    let (snapshot, unverified) = dnat::enrich_docker_nat(
        &policy,
        &observed.snapshot,
        &mut observed.backend,
        &observed.captured,
        observed.facts.proved.v2_probe,
    )?;
    let input = manyfw_core::backend::PlannerInput {
        policy,
        observation: snapshot,
        backend: observed.backend,
    };
    let plan = manyfw_core::backend::Planner::plan(&input);
    Ok(ObservedPlan {
        input,
        plan,
        binding: observed.owned_state_binding,
        unverified,
    })
}

/// The nft runtime gate (nft >= 1.0.9, kernel >= 5.10), on the capture's own
/// reads.
fn runtime_gate(runtime: Option<&NftRuntimeCapability>) -> Result<(), ObserveError> {
    match runtime.map(NftRuntimeCapability::blocking_diagnostics) {
        Some(diagnostics) if diagnostics.is_empty() => Ok(()),
        Some(diagnostics) => Err(ObserveError(format!(
            "live nftables runtime capability is incomplete: {}",
            diagnostics.join("; ")
        ))),
        None => Err(ObserveError(
            "live nftables runtime capability is incomplete: it was not observed".into(),
        )),
    }
}

/// Whether a table named `manyfw` exists in a family other than `inet`.
fn foreign_family_manyfw_table(listing: &serde_json::Value) -> bool {
    listing
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("table"))
        .filter(|table| table.get("name").and_then(serde_json::Value::as_str) == Some("manyfw"))
        .any(|table| table.get("family").and_then(serde_json::Value::as_str) != Some("inet"))
}

/// The state of ManyFW's own table in `listing`: no object of `inet manyfw`
/// at all is `Absent`; the marked table that passes the product's ownership
/// verification is `Verified`; anything else (an orphan object, a table that
/// fails the verification) refuses. The table must also be the one the
/// binding (read before the capture) dated.
fn owned_table_state(
    listing: &serde_json::Value,
    binding: &str,
) -> Result<OwnedTableState, ObserveError> {
    let owned = listing
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| ObserveError("the nftables listing lacks its object list".into()))?
        .iter()
        .filter(|entry| nft_apply::is_owned_object(entry))
        .cloned()
        .collect::<Vec<_>>();
    let (state, dated) = if owned.is_empty() {
        (
            OwnedTableState::Absent,
            nft_apply::OWNED_STATE_ABSENT.to_owned(),
        )
    } else {
        let document = serde_json::json!({ "nftables": owned });
        nft_apply::verify_owned_table_json(&document).map_err(|error| {
            ObserveError(format!(
                "the live ManyFW table failed ownership verification: {error}"
            ))
        })?;
        let chains = owned
            .iter()
            .filter_map(|entry| entry.get("chain"))
            .filter_map(|chain| chain.get("name").and_then(serde_json::Value::as_str))
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        let table = nft_apply::owned_table_in_ruleset(listing)?.ok_or_else(|| {
            ObserveError("the live ManyFW table vanished from its own listing".into())
        })?;
        (
            OwnedTableState::Verified { chains },
            nft_apply::owned_state_binding(Some(&table.canonical))?,
        )
    };
    if dated != binding {
        return Err(ObserveError(
            "ManyFW-owned state (inet manyfw) changed while it was observed; observe again".into(),
        ));
    }
    Ok(state)
}

/// The host, read for real.
pub(crate) struct LiveSources {
    runner: Box<dyn NftRunner>,
}

impl LiveSources {
    pub(crate) fn new() -> Self {
        Self {
            runner: Box::new(ProcessNftRunner),
        }
    }

    /// With `runner` for the probe's `nft` invocations (tests record them).
    #[cfg(test)]
    pub(crate) fn with_runner(runner: Box<dyn NftRunner>) -> Self {
        Self { runner }
    }
}

impl ObserveSources for LiveSources {
    fn is_root(&self) -> bool {
        // SAFETY: geteuid reads the calling process' effective UID.
        unsafe { libc::geteuid() == 0 }
    }

    fn owned_state_binding(&self) -> Result<String, ObserveError> {
        Ok(nft_apply::NftBackend.live_owned_state_binding()?)
    }

    fn capture(&self, scope: CaptureScope) -> Result<CapturedFirewall, ObserveError> {
        Ok(nft_apply::capture(scope)?)
    }

    fn probe(&self, scope: ProbeScope) -> Result<(), ObserveError> {
        verify_capabilities_with(self.runner.as_ref(), &probe_table_name(), scope)
            .map_err(|error| ObserveError(error.to_string()))
    }

    fn docker(&self) -> manyfw_core::docker::DockerDiscoveryResult {
        manyfw_core::docker::DockerDiscovery::new(
            crate::docker_engine::local_docker_transport(),
            crate::DiscoveryClock,
        )
        .collect()
    }

    fn host(&self) -> manyfw_core::host::HostNetworkObservation {
        manyfw_linux::collect()
    }
}

#[cfg(test)]
mod policy_tests;
#[cfg(test)]
pub(crate) mod tests;
